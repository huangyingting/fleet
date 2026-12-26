//! wafi-core's readers of what comes from the network and from files,
//! against the crates they replaced: RESP replies (redis 1.8.5's parser),
//! DNS answers (hickory-proto 0.26.4), MaxMind lookups (maxminddb
//! 0.34.1), and wafi-guard's safetensors reader (safetensors 0.8.0). The
//! DB-IP databases (`WAFI_TEST_MMDB`) and the guard model
//! (`WAFI_TEST_GUARD_MODEL`) are used where at hand, files built here
//! otherwise.

#[macro_use]
mod harness;

use std::net::{IpAddr, Ipv4Addr};

use harness::{Criterion, Throughput, black_box};

fn resp(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let bulk = |n: usize| {
        [
            format!("${n}\r\n").into_bytes(),
            vec![b'x'; n],
            b"\r\n".to_vec(),
        ]
        .concat()
    };
    let array = |items: Vec<Vec<u8>>| {
        [format!("*{}\r\n", items.len()).into_bytes(), items.concat()].concat()
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("+OK", b"+OK\r\n".to_vec()),
        (":integer", b":1234567\r\n".to_vec()),
        ("bulk 1 KB", bulk(1024)),
        ("bulk 64 KB", bulk(65536)),
        (
            "HGETALL 50 fields",
            array((0..100).map(|i| bulk(8 + i % 24)).collect()),
        ),
        (
            "nested arrays",
            array(
                (0..10)
                    .map(|_| array((0..10).map(|_| b":7\r\n".to_vec()).collect()))
                    .collect(),
            ),
        ),
    ];
    for (name, bytes) in &cases {
        let mut g = c.benchmark_group(format!("resp/{name}"));
        g.throughput(Throughput::Bytes(bytes.len() as u64));
        g.bench_function("ours", |b| {
            b.iter(|| {
                runtime
                    .block_on(wafi_core::redis::read_replies(black_box(&bytes[..]), 1))
                    .unwrap()
            })
        });
        g.bench_function("redis", |b| {
            b.iter(|| redis::parse_redis_value(black_box(bytes)).unwrap())
        });
        g.finish();
    }
}

/// An answer to `name` A: `records` addresses, after a CNAME if `cname`.
fn dns_answer(name: &str, records: usize, cname: bool) -> Vec<u8> {
    let mut out = vec![
        0x12,
        0x34,
        0x81,
        0x80,
        0,
        1,
        0,
        (records + usize::from(cname)) as u8,
        0,
        0,
        0,
        0,
    ];
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut owner = vec![0xc0, 12];
    if cname {
        out.extend_from_slice(&owner);
        out.extend_from_slice(&[0, 5, 0, 1, 0, 0, 1, 44, 0, 17]);
        let at = out.len();
        out.extend_from_slice(b"\x03cdn\x07example\x03net\x00");
        owner = vec![0xc0, at as u8];
    }
    for i in 0..records {
        out.extend_from_slice(&owner);
        out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, i as u8]);
    }
    out
}

fn dns(c: &mut Criterion) {
    for (name, records, cname) in [
        ("1 A", 1, false),
        ("8 A", 8, false),
        ("CNAME + 4 A", 4, true),
    ] {
        let msg = dns_answer("www.example.com", records, cname);
        let mut g = c.benchmark_group(format!("dns answer/{name}"));
        g.bench_function("ours", |b| {
            b.iter(|| {
                wafi_core::dns::parse_answer(
                    black_box(&msg),
                    0x1234,
                    "www.example.com",
                    wafi_core::dns::A,
                )
                .unwrap()
            })
        });
        g.bench_function("hickory-proto", |b| {
            b.iter(|| hickory_proto::op::Message::from_vec(black_box(&msg)).unwrap())
        });
        g.finish();
    }
}

fn mmdb(c: &mut Criterion) {
    let (country, asn) = match std::env::var_os("WAFI_TEST_MMDB") {
        Some(dir) => {
            let dir = std::path::PathBuf::from(dir);
            (
                std::fs::read(dir.join("dbip-country.mmdb")).ok(),
                std::fs::read(dir.join("dbip-asn.mmdb")).ok(),
            )
        }
        None => {
            // 4000 networks.
            let entries: Vec<(String, &str, u32)> = (0..4000u32)
                .map(|i| {
                    (
                        format!(
                            "{}/20",
                            Ipv4Addr::from(i.wrapping_mul(0x9e37_79b9) & 0xffff_f000)
                        ),
                        ["SG", "US", "DE", "JP"][i as usize % 4],
                        64_500 + i % 900,
                    )
                })
                .collect();
            let refs: Vec<(&str, &str, u32)> = entries
                .iter()
                .map(|(n, c, a)| (n.as_str(), *c, *a))
                .collect();
            (Some(wafi_core::security::geo::testdb::build(&refs)), None)
        }
    };
    let ours = wafi_core::security::geo::Geo::from_bytes(country.clone(), asn.clone()).unwrap();
    let mut readers: Vec<maxminddb::Reader<Vec<u8>>> = Vec::new();
    for db in [country, asn].into_iter().flatten() {
        readers.push(maxminddb::Reader::from_source(db).unwrap());
    }
    let ips: Vec<IpAddr> = (0..1024u32)
        .map(|i| IpAddr::V4(Ipv4Addr::from(i.wrapping_mul(0x9e37_79b9))))
        .collect();
    let mut g = c.benchmark_group("mmdb/lookup country and ASN, IPv4");
    g.throughput(Throughput::Elements(ips.len() as u64));
    g.bench_function("ours", |b| {
        b.iter(|| {
            ips.iter()
                .map(|ip| ours.lookup(*ip).asn.unwrap_or(0) as u64)
                .sum::<u64>()
        })
    });
    g.bench_function("maxminddb", |b| {
        b.iter(|| {
            let country = &readers[0];
            let asn = readers.last().unwrap();
            ips.iter()
                .map(|ip| {
                    let code: Option<&str> = country
                        .lookup(*ip)
                        .ok()
                        .and_then(|r| r.decode_path(&maxminddb::path!["country", "iso_code"]).ok())
                        .flatten();
                    black_box(code);
                    asn.lookup(*ip)
                        .ok()
                        .and_then(|r| {
                            r.decode_path::<u32>(&maxminddb::path!["autonomous_system_number"])
                                .ok()
                        })
                        .flatten()
                        .unwrap_or(0) as u64
                })
                .sum::<u64>()
        })
    });
    g.finish();
}

fn safetensors(c: &mut Criterion) {
    let file = match std::env::var_os("WAFI_TEST_GUARD_MODEL") {
        Some(dir) => std::fs::read(std::path::Path::new(&dir).join("model.safetensors")).unwrap(),
        None => {
            // 400 tensors, as a base-size model has.
            let mut header = String::from("{\"__metadata__\":{\"format\":\"pt\"}");
            for i in 0..400 {
                header.push_str(&format!(",\"layer.{i}.weight\":{{\"dtype\":\"F32\",\"shape\":[4,4],\"data_offsets\":[{},{}]}}", i * 64, i * 64 + 64));
            }
            header.push('}');
            let mut f = (header.len() as u64).to_le_bytes().to_vec();
            f.extend_from_slice(header.as_bytes());
            f.extend(std::iter::repeat_n(0u8, 400 * 64));
            f
        }
    };
    let mut g = c.benchmark_group("safetensors/parse");
    g.bench_function("ours", |b| {
        b.iter(|| {
            wafi_guard::safetensors::Tensors::parse(black_box(&file))
                .unwrap()
                .names()
                .count()
        })
    });
    g.bench_function("safetensors", |b| {
        b.iter(|| {
            safetensors::SafeTensors::deserialize(black_box(&file))
                .unwrap()
                .len()
        })
    });
    g.finish();
}

/// A certificate's subject, DNS names and validity, as the gateway reads
/// them (mTLS client certificates, ACME), ours against x509-parser 0.18.
fn x509(c: &mut Criterion) {
    let mut params = rcgen::CertificateParams::new(vec![
        "api.example.com".to_string(),
        "www.example.com".to_string(),
        "*.cdn.example.com".to_string(),
    ])
    .unwrap();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CountryName, "US");
    dn.push(rcgen::DnType::OrganizationName, "Example Corp");
    dn.push(rcgen::DnType::OrganizationalUnitName, "Payments");
    dn.push(rcgen::DnType::CommonName, "client-0042");
    params.distinguished_name = dn;
    let key = rcgen::KeyPair::generate().unwrap();
    let der = params.self_signed(&key).unwrap().der().to_vec();
    let mut g = c.benchmark_group("x509/subject, names, validity");
    g.throughput(Throughput::Bytes(der.len() as u64));
    g.bench_function("ours", |b| {
        b.iter(|| {
            let cert = wafi_core::x509::parse(black_box(&der)).unwrap();
            (
                cert.subject().len(),
                cert.dns_names().unwrap().len(),
                cert.not_after,
            )
        })
    });
    g.bench_function("x509-parser", |b| {
        b.iter(|| {
            let (_, cert) = x509_parser::parse_x509_certificate(black_box(&der)).unwrap();
            let names = cert
                .subject_alternative_name()
                .ok()
                .flatten()
                .map_or(0, |s| s.value.general_names.len());
            (
                cert.subject().to_string().len(),
                names,
                cert.validity().not_after.timestamp(),
            )
        })
    });
    g.finish();
}

/// A CRS release's shape, read whole as the updater does: 200 rule and
/// data files (2–40 KB) in 10 directories, ustar with some GNU long names.
fn tar_archive(c: &mut Criterion) {
    let mut builder = ::tar::Builder::new(Vec::new());
    let mut total = 0u64;
    for d in 0..10 {
        let mut h = ::tar::Header::new_gnu();
        h.set_entry_type(::tar::EntryType::Directory);
        h.set_size(0);
        builder
            .append_data(&mut h, format!("coreruleset-4.0.0/rules-{d}/"), &[][..])
            .unwrap();
        for f in 0..20 {
            let len = 2048 + (d * 20 + f) * 190;
            let data = vec![b'a' + (f % 26) as u8; len];
            total += len as u64;
            let mut h = ::tar::Header::new_gnu();
            h.set_size(len as u64);
            let name = if f % 5 == 0 {
                format!("coreruleset-4.0.0/rules-{d}/{}-{f}.data", "LONG".repeat(30))
            } else {
                format!("coreruleset-4.0.0/rules-{d}/REQUEST-9{f:02}.conf")
            };
            builder.append_data(&mut h, name, &data[..]).unwrap();
        }
    }
    let archive = builder.into_inner().unwrap();
    let mut g = c.benchmark_group("tar/read a CRS-sized archive (200 files)");
    g.throughput(Throughput::Bytes(total));
    g.bench_function("ours", |b| {
        b.iter(|| {
            let mut archive = wafi_common::tar::Archive::new(black_box(&archive[..]));
            let mut n = 0;
            while let Some(entry) = archive.next_entry().unwrap() {
                n += entry.path.as_os_str().len() as u64;
                n += std::io::copy(&mut archive.data(), &mut std::io::sink()).unwrap();
            }
            n
        })
    });
    g.bench_function("tar", |b| {
        b.iter(|| {
            let mut archive = ::tar::Archive::new(black_box(&archive[..]));
            let mut n = 0;
            for entry in archive.entries().unwrap() {
                let mut entry = entry.unwrap();
                n += entry.path().unwrap().as_os_str().len() as u64;
                n += std::io::copy(&mut entry, &mut std::io::sink()).unwrap();
            }
            n
        })
    });
    g.finish();
}

bench_group!(benches, resp, dns, mmdb, safetensors, x509, tar_archive);
bench_main!(benches);
