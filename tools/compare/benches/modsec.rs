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

bench_group!(benches, digests, html, xml);
bench_main!(benches);
