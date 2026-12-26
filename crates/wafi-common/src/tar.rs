//! A tar reader (replacing the tar crate for unpacking CRS releases): the
//! entries of a ustar, GNU or pax archive, one at a time, as tar 0.4.47's
//! `Archive::entries` yields them. GNU long names (`L`, `K`) and pax
//! extended headers (`x`: `path`, `linkpath`, `size`) in a ustar or GNU
//! header apply to the entry after them and are not yielded; every other
//! entry is, pax global headers (`g`) included. A GNU long name wins over a
//! pax path, and a pax path over the header's. Header checksums are checked
//! (as unsigned or signed sums); the archive ends at a block of zeros or at
//! the end of the input, and extension headers with no entry after them are
//! an error. GNU sparse entries (`S`) are refused (the tar crate read
//! them).
//!
//! Nothing is written: the caller decides what to do with each entry (and
//! which paths and types to refuse), reading its data from [`Archive::data`].

use std::io::{self, Read};
use std::path::PathBuf;

const BLOCK: u64 = 512;
/// The largest pax header or GNU long name read (a name, not data). The
/// tar crate had no limit.
const MAX_META: u64 = 1024 * 1024;

/// An entry's type (the header's type flag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `0` or NUL: a file.
    Regular,
    /// `1`.
    Link,
    /// `2`.
    Symlink,
    /// `3`.
    Char,
    /// `4`.
    Block,
    /// `5`.
    Directory,
    /// `6`.
    Fifo,
    /// `g`: pax global extended header.
    GlobalHeader,
    /// Any other flag (`7`, contiguous, among them).
    Other(u8),
}

impl Kind {
    fn new(flag: u8) -> Self {
        match flag {
            b'0' | b'\0' => Self::Regular,
            b'1' => Self::Link,
            b'2' => Self::Symlink,
            b'3' => Self::Char,
            b'4' => Self::Block,
            b'5' => Self::Directory,
            b'6' => Self::Fifo,
            b'g' => Self::GlobalHeader,
            other => Self::Other(other),
        }
    }
}

/// An entry's header, as extended headers before it left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its type.
    pub kind: Kind,
    /// Its path, as written (not checked: may be absolute or hold `..`).
    pub path: PathBuf,
    /// Its link target (links), as written.
    pub link: Option<PathBuf>,
    /// The size of its data.
    pub size: u64,
}

/// A tar archive read from `R`.
pub struct Archive<R> {
    inner: R,
    /// Bytes of the current entry's data not yet read.
    left: u64,
    /// Padding after them, to the next block.
    pad: u64,
    done: bool,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn eof(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, what)
}

/// A field up to its first NUL.
fn field(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|&b| b == 0)
        .map_or(bytes, |n| &bytes[..n])
}

/// Without one trailing NUL (a GNU long name's).
fn without_nul(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    bytes
}

/// An octal field: text up to a NUL, white space around it, strictly octal
/// digits (no leading `+`/`-` signs).
fn octal(bytes: &[u8]) -> io::Result<u64> {
    let text = std::str::from_utf8(field(bytes))
        .map(str::trim)
        .map_err(|_| invalid("numeric field was not a number"))?;
    if text.starts_with('+') || text.starts_with('-') {
        return Err(invalid("signed octal field"));
    }
    if text.is_empty() || !text.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(invalid("numeric field was not a number"));
    }
    u64::from_str_radix(text, 8).map_err(|_| invalid("numeric field was not a number"))
}

/// The size field: octal, or GNU's non-negative base-256 (high bit `0x80` on
/// byte 0, bytes 1..4 zero so the value fits in `u64`, big-endian `u64` in
/// bytes 4..12).
fn size_field(bytes: &[u8; 12]) -> io::Result<u64> {
    if bytes[0] & 0x80 != 0 {
        if bytes[0] != 0x80 || bytes[1..4] != [0, 0, 0] {
            return Err(invalid("invalid base-256 size"));
        }
        let mut last = [0u8; 8];
        last.copy_from_slice(&bytes[4..]);
        return Ok(u64::from_be_bytes(last));
    }
    octal(bytes)
}

#[cfg(unix)]
fn path(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
}

#[derive(Default)]
struct PaxOverrides<'a> {
    path: Option<&'a [u8]>,
    linkpath: Option<&'a [u8]>,
    size: Option<u64>,
}

/// Parse a POSIX.1-2001 PAX extended header strictly by declared `<length>`
/// byte counts (never splitting on `\n`, which would desynchronize on
/// multi-line values). Fails closed on any malformed record, non-numeric
/// `size`, trailing garbage, or duplicate `path`/`linkpath`/`size` record
/// (CVE-2025-62518 / TARmageddon).
fn parse_pax(data: &[u8]) -> io::Result<PaxOverrides<'_>> {
    let mut overrides = PaxOverrides::default();
    let mut pos = 0usize;
    while pos < data.len() {
        let rest = &data[pos..];
        let space = rest
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| invalid("malformed pax record"))?;
        let len_bytes = &rest[..space];
        if len_bytes.is_empty() || !len_bytes.iter().all(u8::is_ascii_digit) {
            return Err(invalid("malformed pax record length"));
        }
        let len: usize = std::str::from_utf8(len_bytes)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| invalid("malformed pax record length"))?;
        // Minimum valid record is `<len> <k>=\n` (at least `space + 4` bytes).
        if len < space + 4 || len > rest.len() {
            return Err(invalid("malformed pax record length"));
        }
        let record = &rest[..len];
        if record[len - 1] != b'\n' {
            return Err(invalid("pax record missing trailing newline"));
        }
        let body = &record[space + 1..len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| invalid("malformed pax record"))?;
        let key = &body[..eq];
        if key.is_empty() {
            return Err(invalid("empty pax record key"));
        }
        let value = &body[eq + 1..];
        match key {
            b"path" => {
                if overrides.path.is_some() {
                    return Err(invalid("duplicate pax path record"));
                }
                overrides.path = Some(value);
            }
            b"linkpath" => {
                if overrides.linkpath.is_some() {
                    return Err(invalid("duplicate pax linkpath record"));
                }
                overrides.linkpath = Some(value);
            }
            b"size" => {
                if overrides.size.is_some() {
                    return Err(invalid("duplicate pax size record"));
                }
                if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                    return Err(invalid("invalid pax size record"));
                }
                let n: u64 = std::str::from_utf8(value)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| invalid("invalid pax size record"))?;
                overrides.size = Some(n);
            }
            _ => {}
        }
        pos += len;
    }
    Ok(overrides)
}

/// `size` rounded up to whole blocks.
fn blocks(size: u64) -> io::Result<u64> {
    size.checked_add(BLOCK - 1)
        .map(|n| n & !(BLOCK - 1))
        .ok_or_else(|| invalid("size overflow"))
}

impl<R: Read> Archive<R> {
    /// An archive read from `inner` (already decompressed).
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            left: 0,
            pad: 0,
            done: false,
        }
    }

    /// The reader, where the archive left it.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// The current entry's data (what is left of it).
    pub fn data(&mut self) -> impl Read + '_ {
        Data { archive: self }
    }

    /// Skip `n` bytes of input.
    fn skip(&mut self, n: u64) -> io::Result<()> {
        let skipped = io::copy(&mut (&mut self.inner).take(n), &mut io::sink())?;
        if skipped < n {
            return Err(eof("archive ends inside an entry"));
        }
        Ok(())
    }

    /// A header block; `None` at the end of the input.
    fn block(&mut self) -> io::Result<Option<[u8; BLOCK as usize]>> {
        let mut block = [0u8; BLOCK as usize];
        let mut got = 0;
        while got < block.len() {
            match self.inner.read(&mut block[got..]) {
                Ok(0) if got == 0 => return Ok(None),
                Ok(0) => return Err(eof("failed to read entire block")),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Some(block))
    }

    /// The data of a metadata entry (`size` bytes), and its padding.
    fn meta(&mut self, size: u64) -> io::Result<Vec<u8>> {
        if size > MAX_META {
            return Err(invalid("extended header too large"));
        }
        let mut data = Vec::with_capacity(size as usize);
        (&mut self.inner).take(size).read_to_end(&mut data)?;
        if (data.len() as u64) < size {
            return Err(eof("archive ends inside an entry"));
        }
        self.skip(blocks(size)? - size)?;
        Ok(data)
    }

    /// The next entry, the rest of the current one skipped; `None` at the
    /// end. After an error the archive yields nothing more.
    pub fn next_entry(&mut self) -> io::Result<Option<Entry>> {
        if self.done {
            return Ok(None);
        }
        let result = self.read_entry();
        if !matches!(result, Ok(Some(_))) {
            self.done = true;
        }
        result
    }

    fn read_entry(&mut self) -> io::Result<Option<Entry>> {
        self.skip(self.left + self.pad)?;
        (self.left, self.pad) = (0, 0);
        let mut long_name: Option<Vec<u8>> = None;
        let mut long_link: Option<Vec<u8>> = None;
        let mut pax: Option<Vec<u8>> = None;
        loop {
            let pending = long_name.is_some() || long_link.is_some() || pax.is_some();
            let block = match self.block()? {
                Some(block) if block.iter().any(|&b| b != 0) => block,
                _ if pending => {
                    return Err(invalid(
                        "members found describing a future member but no future member found",
                    ));
                }
                _ => return Ok(None),
            };
            let stored = octal(&block[148..156])? as u32;
            let rest = || block[..148].iter().chain(&block[156..]);
            let unsigned: u32 = rest().map(|&b| u32::from(b)).sum::<u32>() + 8 * 32;
            let signed: i64 = rest().map(|&b| i64::from(b as i8)).sum::<i64>() + 8 * 32;
            if unsigned != stored && signed != i64::from(stored) {
                return Err(invalid("archive header checksum mismatch"));
            }
            let flag = block[156];
            let ustar = &block[257..265] == b"ustar\x0000";
            let gnu = &block[257..265] == b"ustar  \0";
            let mut size = size_field(block[124..136].try_into().expect("12 bytes"))?;
            if flag == b'g' && pending {
                return Err(invalid(
                    "pax global extensions entry found between an extension entry and the member it describes",
                ));
            }
            if ustar || gnu {
                let slot = match flag {
                    b'L' => Some(&mut long_name),
                    b'K' => Some(&mut long_link),
                    b'x' => Some(&mut pax),
                    _ => None,
                };
                if let Some(slot) = slot {
                    if slot.is_some() {
                        return Err(invalid("two extension entries describing the same member"));
                    }
                    *slot = Some(self.meta(size)?);
                    continue;
                }
            }
            if flag == b'S' {
                // GNU sparse files (a map of holes) are not read: nothing
                // this reads them for has any, and the map is more format.
                return Err(invalid("GNU sparse entries are not supported"));
            }
            let extension = matches!(flag, b'L' | b'K' | b'x' | b'g');
            let pax_overrides = pax.as_deref().map(parse_pax).transpose()?;
            if !extension && let Some(n) = pax_overrides.as_ref().and_then(|p| p.size) {
                size = n;
            }
            let name = match (long_name, pax_overrides.as_ref().and_then(|p| p.path)) {
                (Some(gnu_name), Some(pax_path)) => {
                    let gnu_name = without_nul(gnu_name);
                    if gnu_name.as_slice() != pax_path {
                        return Err(invalid("conflicting GNU long name and pax path"));
                    }
                    gnu_name
                }
                (Some(name), None) => without_nul(name),
                (None, Some(name)) => name.to_vec(),
                (None, None) => {
                    let name = field(&block[..100]);
                    let prefix = field(&block[345..500]);
                    if ustar && !prefix.is_empty() {
                        [prefix, b"/", name].concat()
                    } else {
                        name.to_vec()
                    }
                }
            };
            let link = match (long_link, pax_overrides.as_ref().and_then(|p| p.linkpath)) {
                (Some(gnu_link), Some(pax_link)) => {
                    let gnu_link = without_nul(gnu_link);
                    if gnu_link.as_slice() != pax_link {
                        return Err(invalid("conflicting GNU long link and pax linkpath"));
                    }
                    Some(gnu_link)
                }
                (Some(link), None) => Some(without_nul(link)),
                (None, Some(link)) => Some(link.to_vec()),
                (None, None) => (block[157] != 0).then(|| field(&block[157..257]).to_vec()),
            };
            self.pad = blocks(size)? - size;
            self.left = size;
            return Ok(Some(Entry {
                kind: Kind::new(flag),
                path: path(&name),
                link: link.as_deref().map(path),
                size,
            }));
        }
    }
}

struct Data<'a, R> {
    archive: &'a mut Archive<R>,
}

impl<R: Read> Read for Data<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let a = &mut *self.archive;
        if a.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min(usize::try_from(a.left).unwrap_or(usize::MAX));
        let n = a.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "archive ends inside an entry",
            ));
        }
        a.left -= n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ustar header block.
    fn header(name: &str, flag: u8, size: u64) -> [u8; BLOCK as usize] {
        let mut b = [0u8; BLOCK as usize];
        b[..name.len()].copy_from_slice(name.as_bytes());
        b[100..107].copy_from_slice(b"0000644");
        b[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        b[156] = flag;
        b[257..263].copy_from_slice(b"ustar\0");
        b[263..265].copy_from_slice(b"00");
        b[148..156].copy_from_slice(b"        ");
        let sum: u32 = b.iter().map(|&x| u32::from(x)).sum();
        b[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        b
    }

    fn entry(out: &mut Vec<u8>, name: &str, flag: u8, data: &[u8]) {
        out.extend_from_slice(&header(name, flag, data.len() as u64));
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(BLOCK as usize), 0);
    }

    #[test]
    fn reads_entries_long_names_and_pax_paths() {
        let mut tar = Vec::new();
        entry(&mut tar, "dir/", b'5', b"");
        entry(&mut tar, "dir/a.conf", b'0', b"SecRule ...");
        let long = format!("dir/{}.data", "x".repeat(150));
        entry(
            &mut tar,
            "././@LongLink",
            b'L',
            format!("{long}\0").as_bytes(),
        );
        entry(&mut tar, "short", b'0', b"12");
        let record = "path=dir/pax-name\n";
        let record = format!("{} {record}", record.len() + 3);
        assert_eq!(record.len(), record[..2].parse::<usize>().unwrap());
        entry(&mut tar, "PaxHeaders/x", b'x', record.as_bytes());
        entry(&mut tar, "ignored", b'0', b"345");
        tar.extend_from_slice(&[0; 1024]);

        let mut archive = Archive::new(&tar[..]);
        let mut seen = Vec::new();
        while let Some(e) = archive.next_entry().unwrap() {
            let mut data = String::new();
            if e.path.ends_with("short") || e.kind == Kind::Regular {
                archive.data().read_to_string(&mut data).unwrap();
            }
            seen.push((e.kind, e.path.display().to_string(), e.size, data));
        }
        assert_eq!(
            seen,
            [
                (Kind::Directory, "dir/".into(), 0, String::new()),
                (Kind::Regular, "dir/a.conf".into(), 11, "SecRule ...".into()),
                (Kind::Regular, long, 2, "12".into()),
                (Kind::Regular, "dir/pax-name".into(), 3, "345".into()),
            ]
        );
    }

    #[test]
    fn refuses_bad_checksums_and_truncation() {
        let mut tar = Vec::new();
        entry(&mut tar, "a", b'0', b"hello");
        let mut bad = tar.clone();
        bad[0] = b'b';
        assert!(Archive::new(&bad[..]).next_entry().is_err());
        // Cut inside the data: reading it fails, as does the next entry.
        let cut = &tar[..BLOCK as usize + 2];
        let mut archive = Archive::new(cut);
        archive.next_entry().unwrap().unwrap();
        assert!(io::copy(&mut archive.data(), &mut io::sink()).is_err());
        assert!(Archive::new(&tar[..100]).next_entry().is_err());
        // An entry left unread is skipped.
        let mut two = tar.clone();
        entry(&mut two, "b", b'0', b"x");
        let mut archive = Archive::new(&two[..]);
        archive.next_entry().unwrap();
        assert_eq!(
            archive.next_entry().unwrap().map(|e| e.path),
            Some(PathBuf::from("b"))
        );
        assert_eq!(archive.next_entry().unwrap(), None);
    }

    #[test]
    fn pass17_tarmageddon_strict_pax_base256_and_octal() {
        let pax_rec = |kv: &str| -> String {
            let mut len = kv.len() + 2;
            loop {
                let s = format!("{len} {kv}\n");
                if s.len() == len {
                    return s;
                }
                len = s.len();
            }
        };

        // Valid POSIX.1-2001 PAX record containing an embedded newline inside an
        // earlier comment value must be parsed by declared byte length (not `\n`
        // splitting), so the smuggled `size=0` line inside `comment` is ignored
        // and the real `path`/`size` records apply accurately.
        let mut good_pax = Vec::new();
        let rec1 = pax_rec("comment=line1\n9 size=0");
        let rec2 = pax_rec("path=dir/real.conf");
        let rec3 = pax_rec("size=4");
        let pax_data = format!("{rec1}{rec2}{rec3}");
        entry(&mut good_pax, "PaxHeaders/x", b'x', pax_data.as_bytes());
        entry(&mut good_pax, "ignored", b'0', b"body");
        good_pax.extend_from_slice(&[0; 1024]);
        let mut ar = Archive::new(&good_pax[..]);
        let e = ar.next_entry().unwrap().unwrap();
        assert_eq!(e.path, PathBuf::from("dir/real.conf"));
        assert_eq!(e.size, 4);

        // Malformed PAX records (non-numeric size, duplicate path/size, bad length)
        // must fail closed rather than silently falling back to the USTAR header.
        for bad_pax in [
            pax_rec("size=x1"),
            format!("{}{}", pax_rec("path=a"), pax_rec("path=b")),
            format!("{}{}", pax_rec("size=1"), pax_rec("size=2")),
            "999 path=short\n".to_string(),
            "0 path=bad\n".to_string(),
        ] {
            let mut t = Vec::new();
            entry(&mut t, "PaxHeaders/x", b'x', bad_pax.as_bytes());
            entry(&mut t, "fallback", b'0', b"ok");
            assert!(
                Archive::new(&t[..]).next_entry().is_err(),
                "malformed PAX must be rejected: {bad_pax:?}"
            );
        }

        // Conflicting GNU `L` long name vs PAX `path` must be rejected.
        let mut conflict = Vec::new();
        entry(&mut conflict, "././@LongLink", b'L', b"gnu/name.conf\0");
        entry(
            &mut conflict,
            "PaxHeaders/x",
            b'x',
            pax_rec("path=pax/other.conf").as_bytes(),
        );
        entry(&mut conflict, "short", b'0', b"ok");
        assert!(Archive::new(&conflict[..]).next_entry().is_err());

        // Non-canonical / negative GNU base-256 sizes (byte 0 != 0x80 or non-zero
        // bytes 1..4) and signed octal (`+`/`-`) must be rejected.
        let mut neg_b256 = header("neg", b'0', 0);
        neg_b256[124..136].copy_from_slice(&[0xff; 12]);
        neg_b256[148..156].copy_from_slice(b"        ");
        let sum: u32 = neg_b256.iter().map(|&x| u32::from(x)).sum();
        neg_b256[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        assert!(Archive::new(&neg_b256[..]).next_entry().is_err());

        let mut signed_oct = header("plus", b'0', 0);
        signed_oct[124..136].copy_from_slice(b"+0000000004\0");
        signed_oct[148..156].copy_from_slice(b"        ");
        let sum: u32 = signed_oct.iter().map(|&x| u32::from(x)).sum();
        signed_oct[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        assert!(Archive::new(&signed_oct[..]).next_entry().is_err());
    }
}
