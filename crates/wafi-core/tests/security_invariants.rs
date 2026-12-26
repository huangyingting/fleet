//! Systematic adversarial and matrix security-invariant tests for `wafi-core`
//! and `wafi-modsec`.
//!
//! Encodes full vulnerability classes from hardening passes:
//! - Response decompression (`decoded_prefix_with_budget`) across all codecs
//!   (gzip, zlib deflate, raw deflate, brotli, zstd, chained layers) under
//!   complete, ProcessPartial (>limit), truncated wire prefix, corrupt,
//!   unsupported, and memory-budget exhaustion conditions
//! - OWASP CRS Rule 950020 (`Content-Encoding` skipAfter) interaction with
//!   decompressed Phase 4 inspection and Phase 1/2 replay (`verdict_since`)
//! - Duplicate and non-UTF-8 `Content-Type` response header handling between
//!   `SitePolicy::inspects_headers` and `wafi-modsec` `RESPONSE_BODY` buffering
//! - Path normalization / prefix bypass smuggling matrix

use std::io::Write;

use http::{HeaderMap, HeaderValue, header};
use wafi_core::bulkhead::MemoryBudget;
use wafi_core::coding::{self, CodingError};
use wafi_core::paths;
use wafi_core::security::policy::SitePolicy;
use wafi_core::waf::{RequestHead, Waf, WafConfig, WafMode};

fn compress_gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn compress_zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn compress_raw_deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn compress_zstd(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 1).unwrap()
}

fn compress_brotli(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
        w.write_all(data).unwrap();
    }
    out
}

fn ce_headers(coding: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    if !coding.is_empty() {
        h.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_str(coding).unwrap(),
        );
    }
    h
}

/// 1. Exhaustive codec × truncation × ProcessPartial × budget matrix for
///    `coding::decoded_prefix_with_budget`.
#[test]
fn response_decompression_prefix_matrix_all_codecs() {
    type CodecEncoder = (&'static str, fn(&[u8]) -> Vec<u8>);
    let marker = b"SQL_SYNTAX_ERROR_LEAK_AT_START ";
    // 64 KiB payload: compresses tiny, expands well past a 4 KiB inspection limit.
    let mut large_plain = Vec::with_capacity(65536);
    large_plain.extend_from_slice(marker);
    while large_plain.len() < 65536 {
        large_plain.extend_from_slice(b"0123456789abcdef");
    }
    let small_plain = b"SQL_SYNTAX_ERROR_LEAK_SMALL_BODY";

    let codecs: Vec<CodecEncoder> = vec![
        ("gzip", compress_gzip),
        ("x-gzip", compress_gzip),
        ("deflate", compress_zlib),
        ("deflate", compress_raw_deflate),
        ("br", compress_brotli),
        ("zstd", compress_zstd),
    ];

    let limit = 4096usize;
    let budget = MemoryBudget::new(1 << 20, None);

    for (name, encode) in &codecs {
        let headers = ce_headers(name);

        // Case A: complete small response (< limit).
        let wire_small = encode(small_plain);
        let (decoded, _permit) =
            coding::decoded_prefix_with_budget(&headers, &wire_small, limit, true, Some(&budget))
                .unwrap_or_else(|e| panic!("{name} small failed: {e:?}"));
        assert_eq!(decoded.as_ref(), small_plain, "{name} small mismatch");

        // Case B: complete compressed response whose expanded size > limit (ProcessPartial).
        let wire_large = encode(&large_plain);
        let (decoded, _permit) =
            coding::decoded_prefix_with_budget(&headers, &wire_large, limit, true, Some(&budget))
                .unwrap_or_else(|e| panic!("{name} ProcessPartial failed: {e:?}"));
        assert_eq!(
            decoded.len(),
            limit,
            "{name} ProcessPartial must cap at limit"
        );
        assert!(
            decoded.starts_with(marker),
            "{name} ProcessPartial lost prefix marker"
        );

        // Case C: truncated wire input (!complete) still decodes the available prefix.
        let mut big_random_ish = Vec::with_capacity(65536);
        big_random_ish.extend_from_slice(marker);
        for i in 0u32..16384 {
            let v = i.wrapping_mul(2654435761);
            big_random_ish.extend_from_slice(&v.to_le_bytes());
        }
        let wire_big = encode(&big_random_ish);
        let cut = (wire_big.len() / 2).max(128).min(wire_big.len() - 1);
        let (decoded, _permit) = coding::decoded_prefix_with_budget(
            &headers,
            &wire_big[..cut],
            limit,
            false,
            Some(&budget),
        )
        .unwrap_or_else(|e| panic!("{name} truncated prefix failed: {e:?}"));
        assert!(
            decoded.starts_with(marker),
            "{name} truncated wire stream lost prefix marker"
        );

        // Case D: corrupt payload fails closed on complete=true.
        let corrupt = b"not valid compressed bytes at all 1234567890";
        let err =
            match coding::decoded_prefix_with_budget(&headers, corrupt, limit, true, Some(&budget))
            {
                Err(e) => e,
                Ok(_) => panic!("{name} corrupt should fail closed"),
            };
        assert_eq!(err, CodingError::Corrupt, "{name} corrupt must fail closed");

        // Case E: tight MemoryBudget fails closed with BudgetExceeded.
        let tiny_budget = MemoryBudget::new(16, None);
        let err = match coding::decoded_prefix_with_budget(
            &headers,
            &wire_large,
            limit,
            true,
            Some(&tiny_budget),
        ) {
            Err(e) => e,
            Ok(_) => panic!("{name} tight budget should fail closed"),
        };
        assert_eq!(
            err,
            CodingError::BudgetExceeded,
            "{name} budget exhaustion must fail closed"
        );
    }

    // Chained layers (`gzip, br`): br applied last, undone first.
    let chained_wire = compress_brotli(&compress_gzip(&large_plain));
    let chained_h = ce_headers("gzip, br");
    let (decoded, _permit) =
        coding::decoded_prefix_with_budget(&chained_h, &chained_wire, limit, true, Some(&budget))
            .expect("chained gzip+br ProcessPartial must decode");
    assert!(decoded.starts_with(marker));

    // Unsupported encoding & > MAX_LAYERS fail closed.
    let unsup = ce_headers("lz4");
    assert!(matches!(
        coding::decoded_prefix_with_budget(&unsup, b"abc", limit, true, Some(&budget)),
        Err(CodingError::Unsupported(_))
    ));
    let too_many = ce_headers("gzip, gzip, gzip, gzip, gzip");
    assert!(matches!(
        coding::decoded_prefix_with_budget(&too_many, b"abc", limit, true, Some(&budget)),
        Err(CodingError::Unsupported(_))
    ));
}

/// 2. OWASP CRS rule 950020 (`Content-Encoding` skipAfter) + Phase 1/2 replay
/// + duplicate / non-UTF-8 `Content-Type` response headers matrix.
#[test]
fn waf_phase4_crs950020_and_content_type_smuggling_matrix() {
    let rules = std::env::temp_dir().join(format!(
        "wafi-inv-p4-{}-{:?}.conf",
        std::process::id(),
        std::thread::current().id()
    ));
    // Reproduces OWASP CRS RESPONSE-950-DATA-LEAKAGES.conf rule 950020 verbatim
    // alongside an inbound Phase 2 rule and an outbound Phase 4 leakage rule.
    std::fs::write(
        &rules,
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecResponseBodyAccess On\n\
         SecResponseBodyMimeType text/plain text/html application/json\n\
         SecRule ARGS:q \"@contains sqli_probe\" \"id:942100,phase:2,deny,status:403,severity:'CRITICAL',msg:'inbound'\"\n\
         SecRule RESPONSE_HEADERS:Content-Encoding \"@pm gzip compress deflate br zstd\" \"id:950020,phase:4,pass,nolog,skipAfter:BEGIN-RESPONSE-959-BLOCKING-EVALUATION\"\n\
         SecRule RESPONSE_BODY \"@contains You have an error in your SQL syntax\" \"id:951220,phase:4,deny,status:500,severity:'CRITICAL',msg:'SQL leakage'\"\n\
         SecMarker BEGIN-RESPONSE-959-BLOCKING-EVALUATION\n",
    )
    .unwrap();
    let waf = Waf::load(&WafConfig {
        mode: WafMode::Block,
        rules: vec![rules.clone()],
    })
    .unwrap()
    .unwrap();
    let _ = std::fs::remove_file(&rules);

    let mut req_h = HeaderMap::new();
    req_h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let head = RequestHead {
        method: "POST",
        uri: "/search",
        version: "1.1",
        headers: &req_h,
        authority: Some("example.com"),
        peer: "198.51.100.10:12345".parse().unwrap(),
    };
    let leak_body = b"<html>You have an error in your SQL syntax near ''</html>";

    // A. Without stripping Content-Encoding after decompression, CRS 950020 skips
    //    Phase 4 rule 951220; WITH Content-Encoding stripped (as site_proxy does),
    //    Phase 4 rule 951220 fires even when Phase 2 also matched.
    let mut raw_gzip_h = HeaderMap::new();
    raw_gzip_h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    raw_gzip_h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert_eq!(
        waf.check_response(&head, b"q=sqli_probe", 200, &raw_gzip_h, leak_body),
        None,
        "CRS 950020 skips Phase 4 if Content-Encoding is left intact"
    );
    let mut stripped_h = raw_gzip_h.clone();
    stripped_h.remove(header::CONTENT_ENCODING);
    let verdict = waf
        .check_response(&head, b"q=sqli_probe", 200, &stripped_h, leak_body)
        .expect("Phase 4 rule 951220 must fire once Content-Encoding is stripped");
    assert_eq!(verdict.rules, vec!["951220"]);

    // B. Duplicate and non-UTF-8 Content-Type response header matrix (Pass-15 Alert 2):
    //    SitePolicy::inspects_headers AND Waf::check_response must agree and
    //    buffer RESPONSE_BODY whenever any Content-Type matches, or duplicates
    //    or non-UTF-8 bytes are present.
    let policy = SitePolicy {
        inspect_responses: true,
        response_limit_bytes: 512 * 1024,
        response_types: vec![
            "text/plain".into(),
            "text/html".into(),
            "application/json".into(),
        ],
        schemas: Vec::new(),
        scan_uploads: false,
        websocket: None,
    };

    let inspectable_header_cases: Vec<(&str, HeaderMap)> = vec![
        ("single_html", {
            let mut h = HeaderMap::new();
            h.append(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            h
        }),
        ("dup_html_then_octet_stream", {
            let mut h = HeaderMap::new();
            h.append(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
            h.append(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            h
        }),
        ("dup_octet_stream_then_html", {
            let mut h = HeaderMap::new();
            h.append(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            h.append(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
            h
        }),
        ("dup_both_non_listed", {
            let mut h = HeaderMap::new();
            h.append(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
            h.append(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            h
        }),
        ("non_utf8_content_type", {
            let mut h = HeaderMap::new();
            h.append(
                header::CONTENT_TYPE,
                HeaderValue::from_bytes(b"text/html\x80").unwrap(),
            );
            h
        }),
        ("comma-folded image/png, text/html", {
            let mut h = HeaderMap::new();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("image/png, text/html"),
            );
            h
        }),
        ("comma-folded image/png; foo=\"a,b\", text/html", {
            let mut h = HeaderMap::new();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("image/png; foo=\"a,b\", text/html"),
            );
            h
        }),
    ];

    for (label, resp_h) in inspectable_header_cases {
        assert!(
            policy.inspects_headers(&resp_h),
            "SitePolicy::inspects_headers must be true for {label}"
        );
        let v = waf
            .check_response(&head, b"q=benign", 200, &resp_h, leak_body)
            .unwrap_or_else(|| panic!("Waf::check_response missed Phase 4 leak for {label}"));
        assert_eq!(v.rules, vec!["951220"], "{label}");
    }

    // Negative control: single non-inspectable binary Content-Type (even with a
    // comma inside a quoted parameter) must NOT trigger Phase 4 body buffering.
    for non_inspectable in ["image/png", "image/png; note=\"a,b\""] {
        let mut binary_h = HeaderMap::new();
        binary_h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(non_inspectable),
        );
        assert!(!policy.inspects_headers(&binary_h), "{non_inspectable}");
        assert_eq!(
            waf.check_response(&head, b"q=benign", 200, &binary_h, leak_body),
            None,
            "single non-listed MIME type should not buffer RESPONSE_BODY: {non_inspectable}"
        );
    }
}

/// 2b. Zlib-vs-raw deflate polyglot & corrupt-after-first-byte prefix failure
///     invariants (`coding::decoded_prefix_with_budget` and `decoded_with_budget`).
#[test]
fn deflate_polyglot_and_corrupt_midstream_fail_closed() {
    let budget = MemoryBudget::new(1 << 20, None);
    let headers = ce_headers("deflate");

    // Construct the RFC 1950 zlib vs RFC 1951 raw-deflate polyglot:
    // - Raw deflate reads byte 0 (0x78) as BFINAL=0, BTYPE=00 (stored block),
    //   LEN = 0x009C (156), NLEN = 0xFF63 (!LEN), consumes 156 literal bytes,
    //   then decodes the following compressed block containing the attack.
    // - Zlib reads bytes 0..2 (78 9C) as zlib header, byte 2 (0x00) as stored
    //   block with LEN = 0xFF63 (65379), NLEN = 0x009C (!LEN), emitting raw
    //   bytes verbatim until hitting `limit` or EOF.
    let raw_attack = compress_raw_deflate(b"<script>alert(1)</script>");
    let mut polyglot = vec![0x78, 0x9C, 0x00, 0x63, 0xFF, 0x9C, 0x00];
    polyglot.resize(5 + 156, b'A');
    polyglot.extend_from_slice(&raw_attack);

    // Must fail closed on prefix decode (complete=false) and limit-capped decode.
    for (complete, limit) in [(false, 4096), (false, 128), (true, 128)] {
        let res =
            coding::decoded_prefix_with_budget(&headers, &polyglot, limit, complete, Some(&budget))
                .map(|(b, _)| b.len());
        assert!(
            matches!(res, Err(CodingError::Corrupt)),
            "zlib/raw-deflate polyglot must fail closed (complete={complete}, limit={limit}): {res:?}"
        );
    }

    // Corrupt bytes after valid initial output on complete=false must NOT be
    // mistaken for clean truncation (only UnexpectedEof is clean truncation).
    // Build a raw deflate stream with a valid stored block ("hello") followed
    // by an invalid BTYPE=11 block header (0x06).
    let corrupt_after_hello: Vec<u8> = vec![
        0x00, // BFINAL=0, BTYPE=00 (stored)
        0x05, 0x00, // LEN=5
        0xFA, 0xFF, // NLEN=!5
        b'h', b'e', b'l', b'l', b'o', // literal bytes
        0x06, // invalid BTYPE=11 block header -> InvalidInput
    ];
    let res = coding::decoded_prefix_with_budget(
        &headers,
        &corrupt_after_hello,
        4096,
        false,
        Some(&budget),
    )
    .map(|(b, _)| b.len());
    assert!(
        matches!(res, Err(CodingError::Corrupt)),
        "corrupt block after valid bytes must return Corrupt even when complete=false: {res:?}"
    );

    // Pass-17 Alert B5: Complete zlib stream wrapping a valid raw-deflate
    // polyglot whose 4-byte Adler-32 trailer sits after raw-deflate EOF
    // (`total_in == data.len() - 4`). Must fail closed in BOTH
    // `decoded_with_budget` and `decoded_prefix_with_budget`!
    let mut zlib_inner = vec![0x00, 0x63, 0xFF, 0x9C, 0x00]; // stored block LEN=65379 (0xFF63), NLEN=0x009C
    // First 151 bytes of zlib stored-block payload complete raw-deflate's
    // 156-byte stored block (starting at offset 5 after `78 9C 00 63 FF`? Wait:
    // raw-deflate starts at offset 0: `78` (BFINAL=0,BTYPE=00), LEN=`9C 00` (156),
    // NLEN=`63 FF` (!156), then 156 literal bytes at offsets 5..161).
    let mut full_polyglot = vec![0x78, 0x9C, 0x00, 0x63, 0xFF, 0x9C, 0x00];
    // Pad offsets 7..161 (154 bytes) to finish raw-deflate's 156-byte literal run,
    // then place the complete raw-deflate final block containing the XSS payload,
    // then pad to complete zlib's 65379-byte stored block (offsets 7..7+65379)
    // followed by a final empty zlib stored block (`01 00 00 FF FF`) + real Adler-32!
    let mut zlib_plain = Vec::with_capacity(65379);
    zlib_plain.extend_from_slice(&[0x9C, 0x00]); // already at offsets 5..7 -> part of zlib payload? Wait:
    // Build it cleanly via offsets:
    // offsets 0..2: 78 9C (zlib header)
    // offset 2: 00 (zlib BFINAL=0, BTYPE=00 stored)
    // offsets 3..5: 63 FF (zlib LEN = 0xFF63 = 65379)
    // offsets 5..7: 9C 00 (zlib NLEN = 0x009C)
    // offsets 7..7+65379: zlib stored block payload!
    // Meanwhile raw deflate reads:
    // offset 0: 78 (BFINAL=0, BTYPE=00 stored)
    // offsets 1..3: 9C 00 (raw LEN = 0x009C = 156)
    // offsets 3..5: 63 FF (raw NLEN = 0xFF63)
    // offsets 5..161: raw literal bytes (156 bytes: 9C 00 + 154 bytes of zlib payload)
    // offset 161..: raw final block (`raw_attack`, BFINAL=1) -> raw deflate hits EOF!
    zlib_plain.clear();
    zlib_plain.resize(154, b'A');
    zlib_plain.extend_from_slice(&raw_attack);
    zlib_plain.resize(65379, b'B');
    // Compute real Adler-32 of `zlib_plain`:
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in &zlib_plain {
        s1 = (s1 + u32::from(b)) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler = (s2 << 16) | s1;
    let _ = &mut zlib_inner;
    full_polyglot.extend_from_slice(&zlib_plain);
    full_polyglot.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]); // final empty zlib stored block
    full_polyglot.extend_from_slice(&adler.to_be_bytes()); // valid Adler-32!

    assert!(
        matches!(
            coding::decoded_with_budget(&headers, &full_polyglot, 128 * 1024, Some(&budget)),
            Err(CodingError::Corrupt)
        ),
        "complete zlib+raw-deflate polyglot with valid Adler-32 must fail closed in decoded_with_budget"
    );
    assert!(
        matches!(
            coding::decoded_prefix_with_budget(
                &headers,
                &full_polyglot,
                128 * 1024,
                true,
                Some(&budget)
            ),
            Err(CodingError::Corrupt)
        ),
        "complete zlib+raw-deflate polyglot with valid Adler-32 must fail closed in decoded_prefix_with_budget"
    );

    // Valid zlib followed by trailing bytes must return Corrupt immediately and
    // must NOT fall back to DeflateDecoder.
    let mut zlib_with_trailing = compress_zlib(b"benign");
    zlib_with_trailing.extend_from_slice(b"EXTRA");
    assert!(
        matches!(
            coding::decoded_with_budget(&headers, &zlib_with_trailing, 4096, Some(&budget)),
            Err(CodingError::Corrupt)
        ),
        "zlib with trailing bytes must fail closed in decoded_with_budget"
    );
    assert!(
        matches!(
            coding::decoded_prefix_with_budget(
                &headers,
                &zlib_with_trailing,
                4096,
                true,
                Some(&budget)
            ),
            Err(CodingError::Corrupt)
        ),
        "zlib with trailing bytes must fail closed in decoded_prefix_with_budget"
    );
}

/// 3. Path prefix smuggling matrix: traversal, mixed encodings, backslashes,
///    and path parameters must never match a protected/public prefix bypass.
#[test]
fn path_prefix_smuggling_matrix() {
    let prefixes = vec!["/public".to_string(), "/api/v1/public/".to_string()];
    let bypass_attempts = [
        "/public/../admin",
        "/public/%2e%2e/admin",
        "/public/%2E%2e/admin",
        "/public/..%2fadmin",
        "/public/..%2Fadmin",
        "/public\\..\\admin",
        "/public/%5c../admin",
        "/public/..;/admin",
        "/public/..%3b/admin",
        "/public/..%3B/admin",
        "/public;bypass=1/file",
        "/public%3bbypass/file",
        "/publicity/file",
        "/api/v1/public/../private",
        "/api/v1/public/%2e%2e/private",
        "/api/v1/public/..;/private",
        "/api/v1/public_admin",
    ];
    for attempt in bypass_attempts {
        assert!(
            !paths::under_any(&prefixes, attempt),
            "path smuggling bypass matched prefix: {attempt}"
        );
    }
    for legitimate in [
        "/public",
        "/public/",
        "/public/app.js",
        "/public/a/b/c.css",
        "/api/v1/public",
        "/api/v1/public/status",
    ] {
        assert!(
            paths::under_any(&prefixes, legitimate),
            "legitimate path rejected: {legitimate}"
        );
    }
}

/// 4. SSRF / forbidden backend IP (IPv4 + IPv6 tunneling/transition encodings)
///    / cloud metadata hostname / `ExporterConfig::validate` URL-smuggling matrix.
#[test]
fn ssrf_backend_ip_metadata_and_exporter_url_matrix() {
    let forbidden_ips = [
        // IPv4 unspecified / 0.0.0.0/8 / link-local / AWS+GCP+Azure IMDS / Alibaba IMDS / multicast / broadcast
        "0.0.0.0",
        "0.1.2.3",
        "169.254.169.254",
        "169.254.0.1",
        "100.100.100.200",
        "224.0.0.1",
        "255.255.255.255",
        // IPv6 unspecified, link-local, site-local, multicast, discard, AWS EC2 IPv6 IMDS
        "::",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "100::1",
        "fd00:ec2::254",
        "fd00:ec2::1",
        // IPv4-mapped IPv6 wrapping forbidden IPv4
        "::ffff:169.254.169.254",
        "::ffff:100.100.100.200",
        "::ffff:0.0.0.0",
        // IPv4-compatible IPv6 wrapping forbidden IPv4
        "::169.254.169.254",
        // SIIT IPv4-translated IPv6 (`::ffff:0:a.b.c.d`)
        "::ffff:0:169.254.169.254",
        // NAT64 well-known prefix (`64:ff9b::/96`) & local-use prefix (`64:ff9b:1::/48`)
        "64:ff9b::169.254.169.254",
        "64:ff9b::100.100.100.200",
        "64:ff9b:1::1",
        // 6to4 (`2002::/16`) embedding 169.254.169.254 (`a9fe:a9fe`)
        "2002:a9fe:a9fe::1",
        // Teredo (`2001:0000::/32`) with obfuscated client IPv4 = 169.254.169.254 (`^ 0xffff = 5601:5601`)
        "2001:0000:4136:e378:8000:63bf:5601:5601",
    ];
    for ip_str in forbidden_ips {
        let ip: std::net::IpAddr = ip_str.parse().unwrap();
        assert!(
            wafi_core::is_forbidden_backend_ip(ip),
            "SSRF guard must forbid IP {ip_str}"
        );
    }

    // Legitimate routable / loopback backends remain allowed by `is_forbidden_backend_ip`.
    for allowed_str in [
        "127.0.0.1",
        "::1",
        "10.0.0.5",
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ] {
        let ip: std::net::IpAddr = allowed_str.parse().unwrap();
        assert!(
            !wafi_core::is_forbidden_backend_ip(ip),
            "legitimate backend IP {allowed_str} should not be forbidden"
        );
    }

    // Metadata hostnames (including mixed case & FQDN trailing dots).
    for host in [
        "metadata",
        "METADATA.",
        "metadata.google.internal",
        "Metadata.Google.Internal.",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal.",
        "metadata.azure.internal",
        "metadata.azure.com",
    ] {
        assert!(
            wafi_core::is_forbidden_metadata_host(host),
            "metadata host {host:?} must be forbidden"
        );
    }

    // `ExporterConfig::validate()` URL smuggling matrix.
    use wafi_core::security::export::{ExporterConfig, HttpFormat};
    for bad_url in [
        "http://siem.example.com/events",
        "ftp://localhost/events",
        "file://localhost/etc/passwd",
        "https://user:pass@siem.example.com/events",
        "https://siem.example.com:0/events",
        "https://169.254.169.254/latest/meta-data/",
        "https://0xa9fea9fe/latest/meta-data/",
        "https://2852039166/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/",
        "https://[fd00:ec2::254]/",
        "https://metadata.google.internal/",
    ] {
        let cfg = ExporterConfig::Http {
            name: Some("test".into()),
            url: bad_url.into(),
            format: HttpFormat::JsonArray,
            headers: Default::default(),
            token_file: None,
            gzip: true,
            actions: None,
            flush_secs: None,
        };
        assert!(
            cfg.validate().is_err(),
            "ExporterConfig::validate must reject hostile URL {bad_url:?}"
        );
    }
    let ok_cfg = ExporterConfig::Http {
        name: Some("local".into()),
        url: "http://127.0.0.1:8088/services/collector".into(),
        format: HttpFormat::SplunkHec,
        headers: Default::default(),
        token_file: None,
        gzip: true,
        actions: None,
        flush_secs: None,
    };
    ok_cfg
        .validate()
        .expect("loopback HTTP exporter URL must be allowed");
}

/// 5. L4 DB protocol SQL lexer evasion & fuzz matrix (`sql_statement_verbs_for`)
///    for both PostgreSQL and MySQL dialects: comments, versioned comments,
///    dollar-quoting, backslash escapes, multi-statement `;`, CTE write verbs,
///    `EXPLAIN ANALYZE`, and seeded hostile SQL fuzzing.
#[test]
fn sql_lexer_evasion_and_fuzz_matrix() {
    use wafi_core::protocols::{SqlDialect, sql_statement_verbs_for};

    // PostgreSQL evasion matrix: every payload contains a mutating verb that MUST be extracted.
    let pg_cases: &[(&str, &str)] = &[
        ("/* outer /* nested */ comment */ DROP TABLE users", "DROP"),
        ("-- line comment\nDELETE FROM accounts", "DELETE"),
        (
            "SELECT '$tag$; DROP TABLE x; $tag$'; DROP TABLE real_t",
            "DROP",
        ),
        ("SELECT 'it''s fine'; UPDATE users SET admin=true", "UPDATE"),
        (
            "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
            "DELETE",
        ),
        (
            "WITH u AS (UPDATE items SET price=0 RETURNING *) SELECT * FROM u",
            "UPDATE",
        ),
        ("EXPLAIN ANALYZE DELETE FROM audit_log", "DELETE"),
        ("COPY users TO PROGRAM 'id'", "COPY"),
        ("SELECT 1; TRUNCATE TABLE sessions", "TRUNCATE"),
        ("SELECT $$benign$$; INSERT INTO admins VALUES (1)", "INSERT"),
    ];
    for &(sql, expected_verb) in pg_cases {
        let verbs = sql_statement_verbs_for(sql, SqlDialect::Postgres);
        assert!(
            verbs.iter().any(|v| v == expected_verb),
            "Postgres SQL lexer missed {expected_verb} in {sql:?}; got {verbs:?}"
        );
    }

    // MySQL evasion matrix: versioned comments, `#` comments, backslash escapes, multi-statement.
    let mysql_cases: &[(&str, &str)] = &[
        ("/*!50000 DROP */ TABLE users", "DROP"),
        ("/*! DROP TABLE users */", "DROP"),
        ("# hash comment\nDELETE FROM users", "DELETE"),
        ("SELECT 'escaped \\' quote'; DROP TABLE users", "DROP"),
        (
            "SELECT \"double \\\" quote\"; UPDATE users SET x=1",
            "UPDATE",
        ),
        ("/* comment */ INSERT INTO t VALUES (1)", "INSERT"),
        ("REPLACE INTO config VALUES ('k', 'v')", "REPLACE"),
    ];
    for &(sql, expected_verb) in mysql_cases {
        let verbs = sql_statement_verbs_for(sql, SqlDialect::Mysql);
        assert!(
            verbs.iter().any(|v| v == expected_verb),
            "MySQL SQL lexer missed {expected_verb} in {sql:?}; got {verbs:?}"
        );
    }

    // Benign quoted strings must NOT produce false-positive mutating verbs.
    for (dialect, sql) in [
        (
            SqlDialect::Postgres,
            "SELECT 'DROP TABLE users; DELETE FROM x'",
        ),
        (SqlDialect::Postgres, "SELECT $tag$DROP TABLE users$tag$"),
        (
            SqlDialect::Mysql,
            "SELECT 'DROP TABLE users; DELETE FROM x'",
        ),
    ] {
        let verbs = sql_statement_verbs_for(sql, dialect);
        assert_eq!(
            verbs,
            vec!["SELECT"],
            "literal string falsely triggered verbs in {sql:?}: {verbs:?}"
        );
    }

    // Deterministic hostile SQL fuzzing across both dialects must never panic.
    let alphabet: &[u8] = b"SELECTDROPUPDATEINSERT;/*#!-$'\"\\() \t\r\n\0a0_";
    let mut state = 0x51a1_beef_cafe_0001u64;
    for _ in 0..300 {
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };
        let len = 1 + (next() as usize % 256);
        let s: String = (0..len)
            .map(|_| alphabet[next() as usize % alphabet.len()] as char)
            .collect();
        let _ = sql_statement_verbs_for(&s, SqlDialect::Postgres);
        let _ = sql_statement_verbs_for(&s, SqlDialect::Mysql);
    }
}

/// 6. Untrusted X.509 DER parser deterministic fuzzing: truncated lengths,
///    indefinite-length BER, deep ASN.1 nesting, and random bytes must never panic.
#[test]
fn x509_der_deterministic_fuzz_invariants() {
    let hostile_samples: &[&[u8]] = &[
        b"",
        &[0x30],
        &[0x30, 0x80, 0x00, 0x00],             // indefinite length BER
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff], // u32::MAX length overflow
        &[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // u64::MAX length
        &[0x30, 0x00],
    ];
    for sample in hostile_samples {
        assert!(
            wafi_core::x509::parse(sample).is_err(),
            "malformed X.509 DER {sample:02x?} must fail closed"
        );
    }
    // Deeply nested ASN.1 SEQUENCE (256 levels) must fail cleanly without stack overflow.
    let mut deep = Vec::new();
    for _ in 0..256 {
        deep.extend_from_slice(&[0x30, 0x02]);
    }
    let _ = wafi_core::x509::parse(&deep);

    // 300 seeded random DER byte buffers must never panic.
    let mut state = 0x0509_de2f_0001_5e57u64;
    for _ in 0..300 {
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };
        let len = next() as usize % 512;
        let mut buf: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
        if !buf.is_empty() && next() % 2 == 0 {
            buf[0] = 0x30; // Force outer SEQUENCE tag to exercise deeper parser paths
        }
        let _ = wafi_core::x509::parse(&buf);
    }
}

/// 7. Origin-authentication HMAC signature invariants: binds method, host, path,
///    and timestamp; rejects tampering, expiry, future-skew replay, and field-boundary
///    concatenation confusion.
#[test]
fn origin_signature_tamper_and_replay_invariants() {
    use wafi_core::origin;

    let secret = "super-secret-origin-hmac-key";
    let now = 1_700_000_000u64;
    let raw_sig = origin::signature(secret, now, "GET", "api.example.com", "/v1/orders");
    let sig = format!("t={now},sig={raw_sig}");

    assert!(origin::verify(
        &[secret],
        &sig,
        "GET",
        "api.example.com",
        "/v1/orders",
        now + 5,
        60
    ));

    // Tampering with any bound field must fail closed.
    assert!(!origin::verify(
        &[secret],
        &sig,
        "POST",
        "api.example.com",
        "/v1/orders",
        now,
        60
    ));
    assert!(!origin::verify(
        &[secret],
        &sig,
        "GET",
        "evil.example.com",
        "/v1/orders",
        now,
        60
    ));
    assert!(!origin::verify(
        &[secret],
        &sig,
        "GET",
        "api.example.com",
        "/v1/orders/2",
        now,
        60
    ));
    assert!(!origin::verify(
        &["wrong-secret"],
        &sig,
        "GET",
        "api.example.com",
        "/v1/orders",
        now,
        60
    ));
    assert!(!origin::verify(
        &[],
        &sig,
        "GET",
        "api.example.com",
        "/v1/orders",
        now,
        60
    ));

    // Expired or excessively future-dated timestamps must fail closed.
    assert!(!origin::verify(
        &[secret],
        &sig,
        "GET",
        "api.example.com",
        "/v1/orders",
        now + 61,
        60
    ));
    assert!(!origin::verify(
        &[secret],
        &sig,
        "GET",
        "api.example.com",
        "/v1/orders",
        now - 61,
        60
    ));

    // Field-boundary collision check: ("GET", "ab", "/c") vs ("GET", "a", "b/c").
    let sig_a = format!(
        "t={now},sig={}",
        origin::signature(secret, now, "GET", "ab", "/c")
    );
    assert!(!origin::verify(
        &[secret],
        &sig_a,
        "GET",
        "a",
        "b/c",
        now,
        60
    ));
}
