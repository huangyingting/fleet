//! wafi-core's DNS answer reader (`dns::parse_answer`, what a lookup
//! makes of an answer; built with the `test-hooks` feature) against
//! `hickory-proto` 0.26.4's message reader, with the checks a stub
//! resolver makes written out here (the answer to our ID, a response,
//! our question repeated; records of class IN; CNAMEs followed within
//! the answer): random answers (A, AAAA, CNAME chains, PTR, TXT, other
//! types, compression pointers, truncation, rcodes, authority and
//! additional records), and the same with random edits.
//!
//! Where `hickory-proto` reads an answer, ours must read it the same.
//! Ours reads only the header, the question and the answer records, so
//! damage elsewhere (an authority record cut short, an OPT record out of
//! shape, a name past 255 bytes in a record it skips) can be an answer to
//! ours and an error to `hickory-proto`: one way only (README.md).

use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use wafi_compare::{self as compare, Rng, each};
use wafi_core::dns::{self, Data};

const IN: u16 = 1;

/// A name as ours writes it (RFC 1035's `\DDD`, in decimal, for bytes
/// other than graphic ASCII, `.` and `\`; `hickory-proto` escapes more,
/// and in octal), from its labels.
fn text(name: &Name) -> String {
    let mut out = String::new();
    for label in name.iter() {
        for &b in label {
            if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
                out.push(b as char);
            } else {
                out.push_str(&format!("\\{b:03}"));
            }
        }
        out.push('.');
    }
    if out.is_empty() {
        out.push('.');
    }
    out
}

/// `hickory-proto`'s reading, with the resolver's checks.
fn theirs(msg: &[u8], id: u16, name: &str, kind: u16) -> Option<(bool, u8, Vec<Data>)> {
    let m = Message::from_vec(msg).ok()?;
    if m.metadata.id != id
        || m.metadata.message_type != MessageType::Response
        || m.queries.len() != 1
    {
        return None;
    }
    let q = &m.queries[0];
    let qname = text(q.name());
    if !qname.trim_end_matches('.').eq_ignore_ascii_case(name)
        || q.query_type() != RecordType::from(kind)
        || q.query_class() != DNSClass::IN
    {
        return None;
    }
    let mut records = Vec::new();
    for r in m.answers.iter().filter(|r| r.dns_class == DNSClass::IN) {
        let rtype = u16::from(r.record_type());
        let data = match &r.data {
            RData::A(a) => Data::A(a.0),
            RData::AAAA(a) => Data::Aaaa(a.0),
            RData::CNAME(n) => Data::Name(text(&n.0)),
            RData::PTR(n) => Data::Name(text(&n.0)),
            RData::TXT(t) => Data::Txt(t.txt_data.concat()),
            // Empty record data, which hickory-proto reads as an update's:
            // a TXT record of no strings, an address record of the wrong
            // length (which fails the whole answer, as a stub resolver
            // should take it).
            _ if rtype == dns::TXT => Data::Txt(Vec::new()),
            _ if rtype == dns::A || rtype == dns::AAAA => return None,
            _ => Data::Other,
        };
        let owner = text(&r.name);
        records.push((owner.trim_end_matches('.').to_string(), rtype, data));
    }
    Some((
        m.metadata.truncation,
        m.metadata.response_code.low(),
        follow(records, name, kind),
    ))
}

/// The resolver's CNAME following, as dns.rs has it (at most 8).
fn follow(records: Vec<(String, u16, Data)>, name: &str, kind: u16) -> Vec<Data> {
    let mut names = vec![name.to_ascii_lowercase()];
    for _ in 0..8 {
        let current = names.last().unwrap().clone();
        let next = records.iter().find_map(|(owner, k, d)| match d {
            Data::Name(t) if *k == dns::CNAME && owner.eq_ignore_ascii_case(&current) => {
                Some(t.trim_end_matches('.').to_ascii_lowercase())
            }
            _ => None,
        });
        match next {
            Some(t) if !names.contains(&t) => names.push(t),
            _ => break,
        }
    }
    records
        .into_iter()
        .filter(|(owner, k, _)| *k == kind && names.iter().any(|n| owner.eq_ignore_ascii_case(n)))
        .map(|(_, _, d)| d)
        .collect()
}

/// A name's labels written out, or as a pointer to `pointer` (an offset
/// of an earlier name).
fn write_name(out: &mut Vec<u8>, name: &str, pointer: Option<usize>) {
    if let Some(at) = pointer {
        out.extend_from_slice(&(0xc000 | at as u16).to_be_bytes());
        return;
    }
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn label(rng: &mut Rng) -> String {
    let n = rng.usize(1..12);
    String::from_utf8(compare::from_alphabet(rng, b"abcxyz019-_", n)).unwrap()
}

/// A question and an answer to it: (message, id, name, kind).
fn answer(rng: &mut Rng) -> (Vec<u8>, u16, String, u16) {
    let id = rng.u16(..);
    let name = (0..rng.usize(1..4))
        .map(|_| label(rng))
        .collect::<Vec<_>>()
        .join(".");
    let kind = [dns::A, dns::AAAA, dns::TXT, dns::PTR, dns::CNAME][rng.usize(..5)];
    let flags =
        0x8180 | if rng.u8(..6) == 0 { 0x0200 } else { 0 } | [0, 0, 0, 2, 3, 5][rng.usize(..6)];
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&(flags as u16).to_be_bytes());
    let (answers, authorities, additionals) = (rng.usize(0..6), rng.usize(0..2), rng.usize(0..2));
    for n in [1, answers, authorities, additionals] {
        out.extend_from_slice(&(n as u16).to_be_bytes());
    }
    // The question: the name, sometimes in other letter case.
    let asked = if rng.u8(..4) == 0 {
        name.to_ascii_uppercase()
    } else {
        name.clone()
    };
    write_name(&mut out, &asked, None);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&IN.to_be_bytes());
    // Answers: for the name (written out or a pointer to the question's),
    // a CNAME chain, or another name.
    let mut owner = name.clone();
    let mut owner_at = Some(12);
    for _ in 0..answers + authorities + additionals {
        let rtype = match rng.u8(..10) {
            0 => dns::CNAME,
            1 => 15, // MX
            2 => 6,  // SOA
            3 => dns::TXT,
            _ => kind,
        };
        let pointer = if rng.bool() { owner_at } else { None };
        write_name(&mut out, &owner, pointer);
        out.extend_from_slice(&rtype.to_be_bytes());
        let class = if rng.u8(..12) == 0 { 3 } else { IN };
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&rng.u32(..).to_be_bytes());
        let mut rdata = Vec::new();
        let mut next_owner = None;
        match rtype {
            dns::A => rdata.extend_from_slice(&Ipv4Addr::from(rng.u32(..)).octets()),
            dns::AAAA => rdata.extend_from_slice(&Ipv6Addr::from(rng.u128(..)).octets()),
            dns::CNAME | dns::PTR => {
                let target = (0..rng.usize(1..3))
                    .map(|_| label(rng))
                    .collect::<Vec<_>>()
                    .join(".");
                write_name(&mut rdata, &target, None);
                if rtype == dns::CNAME {
                    next_owner = Some(target);
                }
            }
            dns::TXT => {
                // (No strings at all, rarely: RFC 1035 wants one.)
                let strings = if rng.u8(..20) == 0 {
                    0
                } else {
                    rng.usize(1..4)
                };
                for _ in 0..strings {
                    let n = rng.usize(0..20);
                    rdata.push(n as u8);
                    rdata.extend(compare::bytes(rng, n));
                }
            }
            15 => {
                rdata.extend_from_slice(&10u16.to_be_bytes());
                write_name(&mut rdata, "mail.example", None);
            }
            6 => {
                write_name(&mut rdata, "ns.example", None);
                write_name(&mut rdata, "hostmaster.example", None);
                rdata.extend(compare::bytes(rng, 20));
            }
            _ => rdata.extend(compare::bytes(rng, 22)),
        }
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        let rdata_at = out.len();
        out.extend_from_slice(&rdata);
        if let Some(target) = next_owner {
            owner = target;
            owner_at = Some(rdata_at);
        }
    }
    // Asked as a resolver would: mostly what the answer is to.
    let (id, kind) = match rng.u8(..12) {
        0 => (id ^ 1, kind),
        1 => (id, dns::AAAA),
        _ => (id, kind),
    };
    (out, id, name, kind)
}

fn compare_one(
    msg: &[u8],
    id: u16,
    name: &str,
    kind: u16,
    only_ours: &mut usize,
) -> Result<(), String> {
    let ours = dns::parse_answer(msg, id, name, kind).ok();
    match (ours, theirs(msg, id, name, kind)) {
        (a, Some(b)) if a.as_ref() == Some(&b) => Ok(()),
        (None, None) => Ok(()),
        (Some(_), None) => {
            *only_ours += 1;
            if std::env::var_os("COMPARE_WHY").is_some() && *only_ours < 4 {
                eprintln!("hickory-proto: {:?}", Message::from_vec(msg).err());
            }
            Ok(())
        }
        (a, b) => Err(format!("ours {a:?}, theirs {b:?}")),
    }
}

#[test]
fn answers_agree() {
    let mut only_ours = 0;
    each(
        "dns answers",
        100_000,
        |rng, _| answer(rng),
        |(msg, id, name, kind)| compare_one(msg, *id, name, *kind, &mut only_ours),
    );
    eprintln!("dns answers: {only_ours} read by ours only");
}

#[test]
fn damaged_answers_agree() {
    let mut only_ours = 0;
    each(
        "dns damaged",
        200_000,
        |rng, _| {
            let (msg, id, name, kind) = answer(rng);
            let msg = compare::mutate(rng, &msg, &[0, 1, 0xc0, 0x0c, 0x3f, 0x40, 0x80, 0xff]);
            (msg, id, name, kind)
        },
        |(msg, id, name, kind)| compare_one(msg, *id, name, *kind, &mut only_ours),
    );
    eprintln!("dns damaged: {only_ours} read by ours only");
}
