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

/// An octal field: text up to a NUL, white space around it.
fn octal(bytes: &[u8]) -> io::Result<u64> {
    std::str::from_utf8(field(bytes))
        .ok()
        .and_then(|text| u64::from_str_radix(text.trim(), 8).ok())
        .ok_or_else(|| invalid("numeric field was not a number"))
}

/// The size field: octal, or GNU's base-256 (high bit of the first byte
/// set; the last 8 bytes).
fn size_field(bytes: &[u8; 12]) -> io::Result<u64> {
    if bytes[0] & 0x80 != 0 {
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

/// The records of a pax header (`<length> <key>=<value>`, a line each),
/// to the first empty line; `None` for a malformed one.
fn pax_records(data: &[u8]) -> impl Iterator<Item = Option<(&[u8], &[u8])>> {
    data.split(|&b| b == b'\n')
        .take_while(|line| !line.is_empty())
        .map(|line| {
            let space = line.iter().position(|&b| b == b' ')?;
            let len: usize = std::str::from_utf8(&line[..space]).ok()?.parse().ok()?;
            if line.len() + 1 != len {
                return None;
            }
            let record = &line[space + 1..];
            let eq = record.iter().position(|&b| b == b'=')?;
            Some((&record[..eq], &record[eq + 1..]))
        })
}

/// The first well-formed `key` record's value.
fn pax_value<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    pax_records(data)
        .flatten()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

/// The `size` record's, if it and every record before it are well formed.
fn pax_size(data: &[u8]) -> Option<u64> {
    for record in pax_records(data) {
        let (key, value) = record?;
        if key == b"size" {
            return std::str::from_utf8(value).ok()?.parse().ok();
        }
    }
    None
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
            if let Some(n) = pax.as_deref().filter(|_| !extension).and_then(pax_size) {
                size = n;
            }
            let name = match long_name {
                Some(name) => without_nul(name),
                None => match pax.as_deref().and_then(|p| pax_value(p, b"path")) {
                    Some(name) => name.to_vec(),
                    None => {
                        let name = field(&block[..100]);
                        let prefix = field(&block[345..500]);
                        if ustar && !prefix.is_empty() {
                            [prefix, b"/", name].concat()
                        } else {
                            name.to_vec()
                        }
                    }
                },
            };
            let link = match long_link {
                Some(link) => Some(without_nul(link)),
                None => pax
                    .as_deref()
                    .and_then(|p| pax_value(p, b"linkpath"))
                    .map(<[u8]>::to_vec)
                    .or_else(|| (block[157] != 0).then(|| field(&block[157..257]).to_vec())),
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
}
