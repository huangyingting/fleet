//! wafi-modsec's digests, HTML entity decoding and XML body reader against
//! the crates they replaced (md-5 0.10.6, sha1 0.10.7, html-escape 0.2.15,
//! quick-xml 0.41.0). The digests and decoding as rules call them: `t:md5` and `t:sha1` on a value (the raw digest, as text; the
//! crates' side makes the text as the transformation did), and
//! `t:htmlEntityDecode`; the sizes /tmp/perf-io's modsecbench measured.
//! SHA-1 runs on the CPU's SHA instructions where it has them (ours and
//! sha1's); `WAFI_SIMD=portable` with `--features soft` compares the
//! portable rounds.

#[macro_use]
mod harness;

use harness::{Criterion, Throughput, black_box};
use md5::Digest as _;
use wafi_modsec::transformations::{HtmlEntityDecode, Md5, Sha1, Transformation};

/// The transformation's text of raw bytes (crates/wafi-modsec/src/
/// bytes.rs, which is the crate's own): UTF-8 runs as they are, each
/// byte of an invalid sequence as U+F700 plus the byte.
fn text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(
            chunk
                .invalid()
                .iter()
                .map(|&b| char::from_u32(0xF700 + u32::from(b)).unwrap()),
        );
    }
    out
}

fn digests(c: &mut Criterion) {
    for n in [16usize, 64, 1024, 65536] {
        let text: String = (0..n).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        let mut g = c.benchmark_group(format!("md5/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| b.iter(|| Md5.transform(black_box(&text)).len()));
        // The transformation as it was (6c09ae0): the crate's digest, as
        // text.
        g.bench_function("md-5", |b| {
            b.iter(|| self::text(&md5::Md5::digest(black_box(text.as_bytes()))).len())
        });
        g.finish();
        let mut g = c.benchmark_group(format!("sha1/{n}"));
        g.throughput(Throughput::Bytes(n as u64));
        g.bench_function("ours", |b| {
            b.iter(|| Sha1.transform(black_box(&text)).len())
        });
        g.bench_function("sha1", |b| {
            b.iter(|| self::text(&sha1::Sha1::digest(black_box(text.as_bytes()))).len())
        });
        g.finish();
    }
}

fn html(c: &mut Criterion) {
    for (name, text) in [
        (
            "no entities 1 KB",
            "<p>Plain paragraph text with no references at all, as most values are.</p> "
                .repeat(14),
        ),
        (
            "some entities",
            "a &lt; b &amp;&amp; c &gt; d &quot;quoted&quot; ".repeat(20),
        ),
        (
            "numeric",
            "&#60;&#x73;&#99;&#x72;&#105;&#x70;&#116;&#62;".repeat(20),
        ),
        (
            "query string",
            "q=1&page=2&sort=asc&lang=en&utm_source=x&utm_medium=y".repeat(10),
        ),
    ] {
        let mut g = c.benchmark_group(format!("htmlEntityDecode/{name}"));
        g.throughput(Throughput::Bytes(text.len() as u64));
        g.bench_function("ours", |b| {
            b.iter(|| HtmlEntityDecode.transform(black_box(&text)).len())
        });
        // As the transformation was (6c09ae0).
        g.bench_function("html-escape", |b| {
            b.iter(|| html_escape::decode_html_entities(black_box(&text)).len())
        });
        g.finish();
    }
}

/// Every event and attribute value of a document, as the XML body
/// processor reads them (empty elements expanded, end names checked,
/// values normalized).
fn xml(c: &mut Criterion) {
    let soap = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><m:GetOrder xmlns:m=\"urn:shop\">{}</m:GetOrder></soap:Body></soap:Envelope>",
        "<m:Item id=\"42\" kind=\"book\"><m:Name>Rust &amp; XML</m:Name><m:Price currency=\"EUR\">12.50</m:Price><m:Note><![CDATA[a < b]]></m:Note></m:Item>".repeat(12)
    );
    let orders = format!(
        "<orders>{}</orders>",
        "<order no=\"1001\" date=\"2026-12-25\"><customer>Jane Doe</customer><line sku=\"A-1\" qty=\"2\">Widget, blue</line><line sku=\"B-7\" qty=\"1\">Gadget&#32;XL</line><total>42.00</total></order>\n".repeat(330)
    );
    let attributes = format!(
        "<r>{}</r>",
        "<e a=\"1\" b=\"two words\" c=\"&lt;x&gt;\" d=\"line\nbreak\" e=\"&#65;&#x42;\"/>"
            .repeat(200)
    );
    for (name, doc) in [
        ("SOAP 2 KB", &soap),
        ("orders 64 KB", &orders),
        ("attributes", &attributes),
    ] {
        let mut g = c.benchmark_group(format!("xml/{name}"));
        g.throughput(Throughput::Bytes(doc.len() as u64));
        g.bench_function("ours", |b| {
            b.iter(|| {
                let mut reader = wafi_modsec::xml::Reader::new(black_box(doc.as_bytes()));
                let mut n = 0usize;
                loop {
                    match reader.next_event().unwrap() {
                        wafi_modsec::xml::Event::Eof => break,
                        wafi_modsec::xml::Event::Start(tag) => {
                            for attr in tag.attributes() {
                                n += attr.unwrap().normalized_value().unwrap().len();
                            }
                        }
                        wafi_modsec::xml::Event::Text(t) => {
                            n += std::str::from_utf8(t).unwrap().len()
                        }
                        _ => n += 1,
                    }
                }
                n
            })
        });
        g.bench_function("quick-xml", |b| {
            b.iter(|| {
                let mut reader = quick_xml::Reader::from_reader(black_box(doc.as_bytes()));
                reader.config_mut().check_end_names = true;
                reader.config_mut().expand_empty_elements = true;
                let mut buf = Vec::new();
                let mut n = 0usize;
                loop {
                    match reader.read_event_into(&mut buf).unwrap() {
                        quick_xml::events::Event::Eof => break,
                        quick_xml::events::Event::Start(e) => {
                            for attr in e.attributes() {
                                n += attr
                                    .unwrap()
                                    .decoded_and_normalized_value(
                                        quick_xml::XmlVersion::Implicit1_0,
                                        reader.decoder(),
                                    )
                                    .unwrap()
                                    .len();
                            }
                        }
                        quick_xml::events::Event::Text(t) => n += t.decode().unwrap().len(),
                        _ => n += 1,
                    }
                    buf.clear();
                }
                n
            })
        });
        g.finish();
    }
}

/// The WAF's prefilter as the engine runs it (crates/wafi-modsec/src/
/// engine/literals.rs): for each value, the rules whose strings occur in it
/// OR'd into a bitmask. The CRS 4.32 groups (33, 8,700 strings) and the
/// 18,252 searches the WAF head-to-head fixtures make (benches/data), all
/// in one iteration. aho-corasick 1.1.5 built as the engine built it (a DFA
/// up to 8 MB, else a contiguous NFA), ASCII case-insensitive, overlapping.
fn multi_literal(c: &mut Criterion) {
    use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
    use wafi_common::multi_literal::MultiLiteral;

    struct Group {
        words: usize,
        /// Per string: its rules' bitmask (`words` words).
        serves: Vec<u64>,
        ours: MultiLiteral,
        /// Per output of `ours`: the OR of its strings' bitmasks.
        output_serves: Vec<u64>,
        theirs: AhoCorasick,
    }
    let mut strings: Vec<Vec<(Vec<u8>, Vec<u32>)>> = Vec::new();
    for line in include_str!("data/crs-literals.tsv").lines() {
        let mut f = line.split('\t');
        let group: usize = f.next().unwrap().parse().unwrap();
        let string = wafi_common::hex::decode(f.next().unwrap().as_bytes()).unwrap();
        let slots: Vec<u32> = f
            .next()
            .unwrap()
            .split(',')
            .map(|s| s.parse().unwrap())
            .collect();
        if strings.len() <= group {
            strings.resize(group + 1, Vec::new());
        }
        strings[group].push((string, slots));
    }
    let groups: Vec<Group> = strings
        .iter()
        .map(|list| {
            let slots = list
                .iter()
                .flat_map(|(_, s)| s.iter().copied())
                .max()
                .map_or(0, |m| m + 1);
            let words = (slots as usize).div_ceil(64).max(1);
            let mut serves = vec![0u64; list.len() * words];
            for (i, (_, rules)) in list.iter().enumerate() {
                for &slot in rules {
                    serves[i * words + slot as usize / 64] |= 1 << (slot % 64);
                }
            }
            let ours = MultiLiteral::new(list.iter().map(|(s, _)| s), true);
            let mut output_serves = vec![0u64; ours.output_count() * words];
            for out in 0..ours.output_count() {
                for &id in ours.output(out as u32) {
                    for w in 0..words {
                        output_serves[out * words + w] |= serves[id as usize * words + w];
                    }
                }
            }
            let builder = |kind| {
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .kind(kind)
                    .build(list.iter().map(|(s, _)| s))
            };
            let theirs = builder(Some(AhoCorasickKind::DFA))
                .ok()
                .filter(|dfa| dfa.memory_usage() <= 8 << 20)
                .unwrap_or_else(|| builder(Some(AhoCorasickKind::ContiguousNFA)).unwrap());
            Group {
                words,
                serves,
                ours,
                output_serves,
                theirs,
            }
        })
        .collect();
    let mut searches: Vec<(usize, Vec<u8>)> = Vec::new();
    for line in include_str!("data/crs-haystacks.tsv").lines() {
        let mut f = line.split('\t');
        let group: usize = f.next().unwrap().parse().unwrap();
        let hay = wafi_common::hex::decode(f.next().unwrap().as_bytes()).unwrap();
        let count: usize = f.next().unwrap().parse().unwrap();
        for _ in 0..count {
            searches.push((group, hay.clone()));
        }
    }
    let bytes: usize = searches.iter().map(|(_, h)| h.len()).sum();
    let mut marks = vec![0u64; 64];
    let mut g = c.benchmark_group(format!(
        "multi_literal/CRS prefilter, {} searches",
        searches.len()
    ));
    g.throughput(Throughput::Bytes(bytes as u64));
    g.bench_function("ours", |b| {
        b.iter(|| {
            let mut total = 0u64;
            for (group, hay) in &searches {
                let group = &groups[*group];
                let marks = &mut marks[..group.words];
                marks.fill(0);
                let mut last = u32::MAX;
                group.ours.scan(black_box(hay), |out| {
                    // The same strings again: nothing new to OR.
                    if out == last {
                        return;
                    }
                    last = out;
                    let at = out as usize * group.words;
                    for (m, s) in marks
                        .iter_mut()
                        .zip(&group.output_serves[at..at + group.words])
                    {
                        *m |= s;
                    }
                });
                total += marks[0];
            }
            total
        })
    });
    g.bench_function("aho-corasick", |b| {
        b.iter(|| {
            let mut total = 0u64;
            for (group, hay) in &searches {
                let group = &groups[*group];
                let marks = &mut marks[..group.words];
                marks.fill(0);
                for found in group.theirs.find_overlapping_iter(black_box(hay)) {
                    let at = found.pattern().as_usize() * group.words;
                    for (m, s) in marks.iter_mut().zip(&group.serves[at..at + group.words]) {
                        *m |= s;
                    }
                }
                total += marks[0];
            }
            total
        })
    });
    g.finish();
    let ours: usize = groups.iter().map(|g| g.ours.memory_usage()).sum();
    let theirs: usize = groups.iter().map(|g| g.theirs.memory_usage()).sum();
    let dfas = groups.iter().filter(|g| g.ours.is_dfa()).count();
    eprintln!(
        "memory: ours {ours} bytes ({dfas} of {} DFAs), aho-corasick {theirs} bytes",
        groups.len()
    );
}

/// `@pm` / `@pmFromFile`: the first phrase of a CRS phrase file in each
/// value the WAF searched, and in a 64 KiB body of them; ours with the
/// operator's 1 MiB DFA budget, aho-corasick as the operator built it
/// (its default kind).
fn phrase_lists(c: &mut Criterion) {
    use aho_corasick::{AhoCorasick, MatchKind};
    use wafi_common::multi_literal::MultiLiteral;

    let mut values: Vec<Vec<u8>> = include_str!("data/crs-haystacks.tsv")
        .lines()
        .map(|line| wafi_common::hex::decode(line.split('\t').nth(1).unwrap().as_bytes()).unwrap())
        .collect();
    let mut body = Vec::new();
    while body.len() < 64 << 10 {
        for v in &values {
            body.extend_from_slice(v);
            body.push(b' ');
        }
    }
    body.truncate(64 << 10);
    values.push(body);
    let bytes: usize = values.iter().map(Vec::len).sum();
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../third_party/coreruleset/rules"
    );
    for file in [
        "sql-errors.data",
        "restricted-files.data",
        "unix-shell.data",
        "lfi-os-files.data",
        "php-errors.data",
    ] {
        let text = std::fs::read(format!("{dir}/{file}")).unwrap();
        let phrases: Vec<&[u8]> = text
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty() && !l.trim_ascii_start().starts_with(b"#"))
            .collect();
        let ours = MultiLiteral::with_budget(&phrases, true, 1 << 20);
        let theirs = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&phrases)
            .unwrap();
        eprintln!(
            "{file}: {} phrases, ours {} bytes ({}), aho-corasick {} bytes ({:?})",
            phrases.len(),
            ours.memory_usage(),
            if ours.is_dfa() { "DFA" } else { "NFA" },
            theirs.memory_usage(),
            theirs.kind()
        );
        let mut g = c.benchmark_group(format!("multi_literal/@pm {file}"));
        g.throughput(Throughput::Bytes(bytes as u64));
        g.bench_function("ours", |b| {
            b.iter(|| {
                values
                    .iter()
                    .filter_map(|v| ours.find(black_box(v)))
                    .count()
            })
        });
        g.bench_function("aho-corasick", |b| {
            b.iter(|| {
                values
                    .iter()
                    .filter_map(|v| theirs.find(black_box(v)))
                    .count()
            })
        });
        g.finish();
    }
}

bench_group!(benches, digests, html, xml, multi_literal, phrase_lists);
bench_main!(benches);
