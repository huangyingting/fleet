//! `wafi_core::x509` against x509-parser 0.18 (which it replaced): the
//! subject as text, the subjectAltName's DNS names, the validity and the
//! extensions' OIDs, for the system's CA certificates (many issuers,
//! string types and attribute kinds) and for generated certificates with
//! random names; and neither may panic on random edits of them.

use wafi_compare::{Rng, each, same};

fn bundle() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        let Ok(pem) = std::fs::read_to_string(path) else {
            continue;
        };
        for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
            let body: String = block
                .split("-----END CERTIFICATE-----")
                .next()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if let Ok(der) = wafi_common::codec::base64::decode(body.as_bytes()) {
                out.push(der);
            }
        }
        break;
    }
    out
}

fn compare(der: &[u8]) -> Result<(), String> {
    let ours = wafi_core::x509::parse(der);
    let theirs = x509_parser::parse_x509_certificate(der);
    let (Ok(o), Ok((_, t))) = (&ours, &theirs) else {
        return same("parses", ours.is_ok(), theirs.is_ok());
    };
    same("subject", o.subject().to_string(), t.subject().to_string())?;
    let their_names = t.subject_alternative_name().ok().flatten().map(|san| {
        san.value
            .general_names
            .iter()
            .filter_map(|n| match n {
                x509_parser::extensions::GeneralName::DNSName(d) => Some(d.to_string()),
                _ => None,
            })
            .collect::<Vec<_>>()
    });
    let our_names = o
        .dns_names()
        .map(|n| n.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    same(
        "dns names",
        our_names.unwrap_or_default(),
        their_names.unwrap_or_default(),
    )?;
    same(
        "not before",
        o.not_before,
        t.validity().not_before.timestamp(),
    )?;
    same("not after", o.not_after, t.validity().not_after.timestamp())?;
    same(
        "extensions",
        o.extension_oids().collect::<Vec<_>>(),
        t.extensions()
            .iter()
            .map(|e| e.oid.to_id_string())
            .collect::<Vec<_>>(),
    )
}

#[test]
fn system_certificates_agree() {
    let certs = bundle();
    eprintln!("x509: {} system certificates", certs.len());
    let mut failures = Vec::new();
    for (i, der) in certs.iter().enumerate() {
        if let Err(e) = compare(der) {
            failures.push(format!("#{i}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn generated(rng: &mut Rng) -> Vec<u8> {
    const VALUES: &[&str] = &[
        "example",
        "WaFi, Inc.",
        "Zürich",
        "東京",
        "a+b=c",
        " spaced ",
        "x\"y",
        "",
    ];
    let names: Vec<String> = (0..rng.usize(0..4))
        .map(|i| {
            [
                "a.example.com",
                "*.wild.test",
                "xn--bcher-kva.example",
                "localhost",
            ][i % 4]
                .to_string()
        })
        .collect();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    let mut dn = rcgen::DistinguishedName::new();
    let types = [
        rcgen::DnType::CommonName,
        rcgen::DnType::CountryName,
        rcgen::DnType::OrganizationName,
        rcgen::DnType::OrganizationalUnitName,
        rcgen::DnType::LocalityName,
        rcgen::DnType::StateOrProvinceName,
        rcgen::DnType::CustomDnType(vec![2, 5, 4, 5]),
        rcgen::DnType::CustomDnType(vec![1, 2, 3, 4, 5]),
        rcgen::DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 25]),
    ];
    for _ in 0..rng.usize(0..5) {
        let t = types[rng.usize(..types.len())].clone();
        let v = VALUES[rng.usize(..VALUES.len())];
        let value = match rng.u8(..4) {
            0 => rcgen::DnValue::PrintableString(
                rcgen::string::PrintableString::try_from("Printable").unwrap(),
            ),
            1 => rcgen::DnValue::BmpString(rcgen::string::BmpString::try_from(v).unwrap()),
            2 => rcgen::DnValue::Ia5String(rcgen::string::Ia5String::try_from("ia5").unwrap()),
            _ => rcgen::DnValue::Utf8String(v.to_string()),
        };
        dn.push(t, value);
    }
    params.distinguished_name = dn;
    params.not_before =
        rcgen::date_time_ymd(1950 + rng.i32(0..150), 1 + rng.u8(0..12), 1 + rng.u8(0..28));
    params.not_after =
        rcgen::date_time_ymd(2000 + rng.i32(0..100), 1 + rng.u8(0..12), 1 + rng.u8(0..28));
    let key = rcgen::KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().der().to_vec()
}

#[test]
fn generated_certificates_agree() {
    each(
        "x509 generated",
        2_000,
        |rng: &mut Rng, _| generated(rng),
        |der: &Vec<u8>| compare(der),
    );
}

#[test]
fn edited_certificates_do_not_panic() {
    let certs = bundle();
    if certs.is_empty() {
        return;
    }
    each(
        "x509 edited",
        20_000,
        |rng: &mut Rng, _| {
            let der = &certs[rng.usize(..certs.len())];
            wafi_compare::mutate(
                rng,
                der,
                &[0x00, 0x30, 0x31, 0x06, 0x80, 0x81, 0x82, 0xA3, 0xFF],
            )
        },
        |der: &Vec<u8>| {
            if let Ok(cert) = wafi_core::x509::parse(der) {
                let _ = (
                    cert.subject(),
                    cert.dns_names(),
                    cert.extension_oids().count(),
                );
            }
            Ok(())
        },
    );
}
