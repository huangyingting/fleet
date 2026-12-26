//! `wafi_common::tar` against tar 0.4.47 (which it replaced for unpacking
//! CRS releases): random archives built with the tar crate (ustar, GNU and
//! old headers; GNU long names and links; pax `path`, `linkpath` and
//! `size` records, well formed or not; global headers; every type flag),
//! then mutated: header bytes changed with the checksum fixed up half the
//! time, archives cut short, zero blocks put in. Both read entry by entry
//! must agree on type, path, link, size and data, and on where an error
//! stops the archive. Deliberate security strictness differences (CVE-2025-62518
//! / TARmageddon class): ours refuses GNU sparse entries (`S`), malformed or
//! duplicate pax `path`/`linkpath`/`size` records, conflicting GNU long name
//! vs pax `path` (or `K` vs `linkpath`), non-canonical/negative base-256
//! sizes, and signed (`+`/`-`) octal fields where tar 0.4.47 silently fell
//! back or ignored errors.

use std::io::Read;
use std::os::unix::ffi::OsStrExt;

use wafi_common::tar::Kind;
use wafi_compare::{Rng, each, same};

/// An entry as the caller sees it: type flag, path, link, size, and the
/// data's length and digest if it could all be read.
type Seen = (char, String, Option<String>, u64, Option<(usize, u64)>);

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn digest(data: Vec<u8>) -> (usize, u64) {
    let hash = data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    (data.len(), hash)
}

fn flag(kind: Kind) -> u8 {
    match kind {
        Kind::Regular => b'0',
        Kind::Link => b'1',
        Kind::Symlink => b'2',
        Kind::Char => b'3',
        Kind::Block => b'4',
        Kind::Directory => b'5',
        Kind::Fifo => b'6',
        Kind::GlobalHeader => b'g',
        Kind::Other(b) => b,
    }
}

fn is_deliberate_strictness_error(msg: &str) -> bool {
    matches!(
        msg,
        "GNU sparse entries are not supported"
            | "malformed pax record"
            | "malformed pax record length"
            | "pax record missing trailing newline"
            | "empty pax record key"
            | "duplicate pax path record"
            | "duplicate pax linkpath record"
            | "duplicate pax size record"
            | "invalid pax size record"
            | "conflicting GNU long name and pax path"
            | "conflicting GNU long link and pax linkpath"
            | "invalid base-256 size"
            | "signed octal field"
    )
}

fn ours(input: &[u8]) -> (Vec<Seen>, Option<String>) {
    let mut archive = wafi_common::tar::Archive::new(input);
    let mut seen = Vec::new();
    loop {
        match archive.next_entry() {
            Ok(None) => return (seen, None),
            Err(e) => return (seen, Some(e.to_string())),
            Ok(Some(e)) => {
                let mut data = Vec::new();
                let data = archive
                    .data()
                    .read_to_end(&mut data)
                    .ok()
                    .map(|_| digest(data));
                seen.push((
                    flag(e.kind) as char,
                    text(e.path.as_os_str().as_bytes()),
                    e.link.map(|l| text(l.as_os_str().as_bytes())),
                    e.size,
                    data,
                ));
            }
        }
    }
}

fn theirs(input: &[u8]) -> (Vec<Seen>, bool) {
    let mut archive = tar::Archive::new(input);
    let Ok(entries) = archive.entries() else {
        return (Vec::new(), true);
    };
    let mut seen = Vec::new();
    for entry in entries {
        let Ok(mut e) = entry else {
            return (seen, true);
        };
        let size = e.size();
        let kind = match e.header().entry_type().as_byte() {
            b'\0' => b'0',
            b => b,
        };
        let path = text(&e.path_bytes());
        let link = e.link_name_bytes().map(|l| text(&l));
        let mut data = Vec::new();
        // tar reads a cut entry short without an error; ours reports it.
        let data = match e.read_to_end(&mut data) {
            Ok(n) if n as u64 == size => Some(digest(data)),
            _ => None,
        };
        seen.push((kind as char, path, link, size, data));
    }
    (seen, false)
}

fn name(rng: &mut Rng) -> String {
    let len = match rng.u8(..4) {
        0 => rng.usize(101..200),
        _ => rng.usize(1..30),
    };
    (0..len)
        .map(|i| match rng.u8(..12) {
            0 if i > 0 => '/',
            1 => '.',
            _ => (b'a' + rng.u8(..26)) as char,
        })
        .collect()
}

fn pax(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.usize(1..4) {
        let (key, value) = match rng.u8(..5) {
            0 => ("path", name(rng)),
            1 => ("linkpath", name(rng)),
            2 => ("size", rng.u64(..3000).to_string()),
            3 => ("size", "x1".to_string()),
            _ => ("comment", name(rng)),
        };
        let body = format!("{key}={value}\n");
        let mut len = body.len() + 2;
        if len.to_string().len() + 1 + body.len() != len {
            len += 1;
        }
        let record = match rng.u8(..10) {
            0 => format!("{} {body}", len + 1),
            _ => format!("{len} {body}"),
        };
        out.extend_from_slice(record.as_bytes());
    }
    out
}

fn archive(rng: &mut Rng) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for _ in 0..rng.usize(0..6) {
        let mut header = match rng.u8(..3) {
            0 => tar::Header::new_gnu(),
            1 => tar::Header::new_ustar(),
            _ => tar::Header::new_old(),
        };
        let data: Vec<u8> = (0..rng.usize(0..1200)).map(|_| rng.u8(..)).collect();
        match rng.u8(..10) {
            0 | 1 => {
                // A pax header for the next entry (or a global one).
                let records = pax(rng);
                let mut h = tar::Header::new_ustar();
                h.set_entry_type(if rng.u8(..4) == 0 {
                    tar::EntryType::XGlobalHeader
                } else {
                    tar::EntryType::XHeader
                });
                h.set_size(records.len() as u64);
                h.set_path("PaxHeaders/x").unwrap();
                h.set_cksum();
                builder.append(&h, &records[..]).unwrap();
                continue;
            }
            2 => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                let _ = builder.append_data(&mut header, format!("{}/", name(rng)), &[][..]);
                continue;
            }
            3 => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                let _ = builder.append_link(&mut header, name(rng), name(rng));
                continue;
            }
            4 => header.set_entry_type(tar::EntryType::new(b"0123467LKSV"[rng.usize(..11)])),
            _ => header.set_entry_type(tar::EntryType::Regular),
        }
        header.set_size(data.len() as u64);
        let _ = builder.append_data(&mut header, name(rng), &data[..]);
    }
    let mut out = builder.into_inner().unwrap();
    if rng.u8(..3) == 0 {
        out.truncate(out.len().saturating_sub(1024));
    }
    out
}

/// Mutated: a header field changed (checksum fixed half the time), cut,
/// or zero blocks inserted.
fn mutated(rng: &mut Rng, mut tar: Vec<u8>) -> Vec<u8> {
    let blocks = tar.len() / 512;
    if blocks == 0 {
        return tar;
    }
    for _ in 0..rng.usize(1..3) {
        if tar.is_empty() {
            break;
        }
        let block = rng.usize(..blocks) * 512;
        match rng.u8(..6) {
            0 => tar.truncate(rng.usize(..tar.len())),
            1 => {
                let at = block.min(tar.len());
                tar.splice(at..at, [0u8; 512]);
            }
            _ => {
                let fields: [(usize, usize); 6] = [
                    (0, 100),
                    (124, 12),
                    (156, 1),
                    (157, 100),
                    (257, 8),
                    (345, 155),
                ];
                let (start, len) = fields[rng.usize(..fields.len())];
                let i = block + start + rng.usize(..len);
                if i < tar.len() {
                    tar[i] = match rng.u8(..4) {
                        0 => 0,
                        1 => b' ',
                        2 => b"01234567xgLK5"[rng.usize(..13)],
                        _ => rng.u8(..),
                    };
                }
                if rng.bool() && block + 512 <= tar.len() {
                    let h = &mut tar[block..block + 512];
                    h[148..156].copy_from_slice(b"        ");
                    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
                    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
                }
            }
        }
    }
    tar
}

#[test]
fn entries_agree() {
    each(
        "tar entries",
        30_000,
        |rng: &mut Rng, _| {
            let tar = archive(rng);
            if rng.u8(..3) == 0 {
                tar
            } else {
                mutated(rng, tar)
            }
        },
        |tar: &Vec<u8>| {
            let (a, a_err_msg) = ours(tar);
            let a_err = a_err_msg.is_some();
            let (mut b, mut b_err) = theirs(tar);
            if let Some(i) = b.iter().position(|e| e.0 == 'S') {
                b.truncate(i);
                b_err = true;
            }
            if a_err_msg
                .as_deref()
                .is_some_and(is_deliberate_strictness_error)
                && a.len() <= b.len()
                && a == b[..a.len()]
            {
                return Ok(());
            }
            same("entries", &a, &b)?;
            same("ends in an error", a_err, b_err)
        },
    );
}
