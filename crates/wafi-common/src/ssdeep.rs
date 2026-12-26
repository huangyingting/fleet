//! ssdeep's context-triggered piecewise hashes (Kornblum, 2006, after
//! Tridgell's spamsum), as ModSecurity v3's `@fuzzyHash` computes and
//! compares them with libfuzzy: [`hash`] is `fuzzy_hash_buf`, [`compare`]
//! is `fuzzy_compare`, digest for digest and score for score (written from
//! the algorithm; checked against libfuzzy in `tests` below, built by
//! `scripts/testdata/ssdeep-ref.sh`, and against the ModSecurity suite's
//! case).
//!
//! A digest is `blocksize:hash1:hash2`. A rolling hash over a window of 7
//! bytes marks the ends of pieces: where it is -1 modulo the block size;
//! each piece adds one base64 character of a 6-bit FNV hash of its bytes.
//! The block size is the smallest `3 * 2^n` that gives at most 64
//! characters (hash 1); hash 2 is at twice it, cut to 32. Two digests of
//! the same or doubled block size compare by the weighted edit distance
//! of their hashes, scaled to 0 (unrelated) .. 100 (the same).

/// Bytes in the rolling window.
const WINDOW: usize = 7;
/// The smallest block size.
const MIN_BLOCKSIZE: u32 = 3;
/// Characters a hash holds at most.
const SPAMSUM_LENGTH: usize = 64;
/// Block sizes kept at once: `3 << 0` .. `3 << 30`.
const NUM_BLOCKHASHES: usize = 31;
/// The 6-bit FNV hash's start (the low bits of spamsum's 0x28021967).
const HASH_INIT: u8 = 0x27;
/// FNV-1's 32-bit prime.
const FNV_PRIME: u32 = 0x0100_0193;
/// The largest input: 64 pieces of the largest block size.
const MAX_INPUT: u64 = ((MIN_BLOCKSIZE as u64) << (NUM_BLOCKHASHES - 1)) * SPAMSUM_LENGTH as u64;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The block size of index `i`.
fn block_size(i: usize) -> u64 {
    u64::from(MIN_BLOCKSIZE) << i
}

/// One step of the 6-bit FNV hash: only the low six bits of the state and
/// of the byte matter to the low six bits of the result.
fn sum_hash(c: u8, h: u8) -> u8 {
    ((u32::from(h).wrapping_mul(FNV_PRIME) ^ u32::from(c)) & 0x3f) as u8
}

/// The rolling hash: the window's sum, its weighted sum, and a shift-xor.
#[derive(Clone, Copy, Default)]
struct Roll {
    window: [u8; WINDOW],
    h1: u32,
    h2: u32,
    h3: u32,
    n: usize,
}

impl Roll {
    fn push(&mut self, c: u8) {
        let c32 = u32::from(c);
        self.h2 = self
            .h2
            .wrapping_sub(self.h1)
            .wrapping_add(WINDOW as u32 * c32);
        self.h1 = self
            .h1
            .wrapping_add(c32)
            .wrapping_sub(u32::from(self.window[self.n]));
        self.window[self.n] = c;
        self.n = (self.n + 1) % WINDOW;
        self.h3 = (self.h3 << 5) ^ c32;
    }

    fn sum(&self) -> u32 {
        self.h1.wrapping_add(self.h2).wrapping_add(self.h3)
    }
}

/// The hash of one block size: its characters so far (`len` of them, and
/// one more at `digest[len]` once it is full), the FNV hash of the piece
/// under way, and the same kept up to the 32nd character for hash 2.
#[derive(Clone, Copy)]
struct BlockHash {
    digest: [u8; SPAMSUM_LENGTH],
    len: usize,
    half: u8,
    h: u8,
    halfh: u8,
}

impl BlockHash {
    const fn new(h: u8, halfh: u8) -> Self {
        Self {
            digest: [0; SPAMSUM_LENGTH],
            len: 0,
            half: 0,
            h,
            halfh,
        }
    }
}

/// The state of a hash, its input's length known in advance (as
/// `fuzzy_hash_buf` sets it).
struct State {
    size: u64,
    reduce_border: u64,
    start: usize,
    end: usize,
    end_limit: usize,
    rollmask: u32,
    need_last: bool,
    last_h: u8,
    blocks: [BlockHash; NUM_BLOCKHASHES],
    roll: Roll,
}

impl State {
    fn new(size: u64) -> Self {
        let mut limit = 0;
        while block_size(limit) * (SPAMSUM_LENGTH as u64) < size {
            limit += 1;
            if limit == NUM_BLOCKHASHES - 2 {
                break;
            }
        }
        let mut blocks = [BlockHash::new(0, 0); NUM_BLOCKHASHES];
        blocks[0] = BlockHash::new(HASH_INIT, HASH_INIT);
        Self {
            size,
            reduce_border: u64::from(MIN_BLOCKSIZE) * SPAMSUM_LENGTH as u64,
            start: 0,
            end: 1,
            end_limit: limit + 1,
            rollmask: 0,
            need_last: false,
            last_h: 0,
            blocks,
            roll: Roll::default(),
        }
    }

    /// Start the next block size from the last one's state, if there is
    /// room for it.
    fn fork(&mut self) {
        let last = self.blocks[self.end - 1];
        if self.end <= self.end_limit {
            self.blocks[self.end] = BlockHash::new(last.h, last.halfh);
            self.end += 1;
        } else if self.end == NUM_BLOCKHASHES && !self.need_last {
            self.need_last = true;
            self.last_h = last.h;
        }
    }

    /// Drop the smallest block size once the next one already has enough
    /// characters and the input is too long for the smallest.
    fn reduce(&mut self) {
        if self.end - self.start < 2
            || self.reduce_border >= self.size
            || self.blocks[self.start + 1].len < SPAMSUM_LENGTH / 2
        {
            return;
        }
        self.start += 1;
        self.reduce_border *= 2;
        self.rollmask = self.rollmask * 2 + 1;
    }

    fn step(&mut self, c: u8) {
        self.roll.push(c);
        let horg = self.roll.sum().wrapping_add(1);
        let mut h = horg / MIN_BLOCKSIZE;
        for block in &mut self.blocks[self.start..self.end] {
            block.h = sum_hash(c, block.h);
            block.halfh = sum_hash(c, block.halfh);
        }
        if self.need_last {
            self.last_h = sum_hash(c, self.last_h);
        }
        // The end of a piece of block size `3 << i`: `horg` a multiple of
        // it (a sum of -1 is not one, whatever 2^32 is modulo 3).
        if horg == 0 || h & self.rollmask != 0 || !horg.is_multiple_of(MIN_BLOCKSIZE) {
            return;
        }
        h >>= self.start;
        let mut i = self.start;
        loop {
            if self.blocks[i].len == 0 {
                self.fork();
            }
            let block = &mut self.blocks[i];
            block.digest[block.len] = B64[usize::from(block.h)];
            block.half = B64[usize::from(block.halfh)];
            if block.len < SPAMSUM_LENGTH - 1 {
                block.len += 1;
                block.digest[block.len] = 0;
                block.h = HASH_INIT;
                if block.len < SPAMSUM_LENGTH / 2 {
                    block.halfh = HASH_INIT;
                    block.half = 0;
                }
            } else {
                self.reduce();
            }
            if h & 1 != 0 {
                break;
            }
            h >>= 1;
            i += 1;
            if i >= self.end {
                break;
            }
        }
    }

    fn digest(&self) -> String {
        let mut bi = self.start;
        let h = self.roll.sum();
        while block_size(bi) * (SPAMSUM_LENGTH as u64) < self.size {
            bi += 1;
        }
        if bi >= self.end {
            bi = self.end - 1;
        }
        while bi > self.start && self.blocks[bi].len < SPAMSUM_LENGTH / 2 {
            bi -= 1;
        }
        let mut out = format!("{}:", block_size(bi));
        let block = &self.blocks[bi];
        out.extend(block.digest[..block.len].iter().map(|&b| char::from(b)));
        let last = if h != 0 {
            B64[usize::from(block.h)]
        } else {
            block.digest[block.len.min(SPAMSUM_LENGTH - 1)]
        };
        if last != 0 {
            out.push(char::from(last));
        }
        out.push(':');
        if bi < self.end - 1 {
            let block = &self.blocks[bi + 1];
            let len = block.len.min(SPAMSUM_LENGTH / 2 - 1);
            out.extend(block.digest[..len].iter().map(|&b| char::from(b)));
            let last = if h != 0 {
                B64[usize::from(block.halfh)]
            } else {
                block.half
            };
            if last != 0 {
                out.push(char::from(last));
            }
        } else if h != 0 {
            let h = if bi == 0 { block.h } else { self.last_h };
            out.push(char::from(B64[usize::from(h)]));
        }
        out
    }
}

/// The ssdeep digest of `data`; `None` past the largest input
/// (`3 << 30` times 64 bytes).
pub fn hash(data: &[u8]) -> Option<String> {
    let size = data.len() as u64;
    if size > MAX_INPUT {
        return None;
    }
    let mut state = State::new(size);
    for &c in data {
        state.step(c);
    }
    Some(state.digest())
}

/// A digest's block size and its two hashes, each with runs of more than
/// three of a character cut to three; the second ends at `,` (ssdeep's
/// lists put the file name after it). `None` when it is no digest.
fn parse(digest: &str) -> Option<(u64, Vec<u8>, Vec<u8>)> {
    let colon = digest.find(':')?;
    let size: u64 = digest[..colon].parse().ok()?;
    let rest = &digest.as_bytes()[colon + 1..];
    let (first, rest) = eliminate_runs(rest, b':')?;
    let rest = rest.strip_prefix(b":")?;
    let (second, _) = eliminate_runs(rest, b',')?;
    Some((size, first, second))
}

/// `text` up to `end` (or its end), runs cut to three; `None` when that is
/// longer than a hash may be. Also what follows.
fn eliminate_runs(text: &[u8], end: u8) -> Option<(Vec<u8>, &[u8])> {
    let stop = text
        .iter()
        .position(|&c| c == end || c == 0)
        .unwrap_or(text.len());
    let mut out = Vec::with_capacity(SPAMSUM_LENGTH);
    let mut run = 0;
    for &c in &text[..stop] {
        if out.last() == Some(&c) {
            run += 1;
            if run >= 3 {
                continue;
            }
        } else {
            run = 0;
        }
        if out.len() == SPAMSUM_LENGTH {
            return None;
        }
        out.push(c);
    }
    Some((out, &text[stop..]))
}

/// Whether `a` and `b` share a run of [`WINDOW`] bytes.
fn common_substring(a: &[u8], b: &[u8]) -> bool {
    a.len() >= WINDOW
        && b.len() >= WINDOW
        && a.windows(WINDOW).any(|w| b.windows(WINDOW).any(|v| v == w))
}

/// The length of the longest common subsequence of `a` and `b`.
fn lcs(a: &[u8], b: &[u8]) -> usize {
    let mut row = vec![0usize; b.len() + 1];
    for &x in a {
        let mut diagonal = 0;
        for (j, &y) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = if x == y {
                diagonal + 1
            } else {
                above.max(row[j])
            };
            diagonal = above;
        }
    }
    row[b.len()]
}

/// How alike two hashes of `block_size` are, 0 to 100.
fn score(a: &[u8], b: &[u8], block_size: u64) -> u32 {
    if a.len() < WINDOW || b.len() < WINDOW || !common_substring(a, b) {
        return 0;
    }
    let total = (a.len() + b.len()) as u64;
    // Insertions and deletions cost 1, a change 2.
    let distance = total - 2 * lcs(a, b) as u64;
    let mut score =
        100 - (100 * (distance * SPAMSUM_LENGTH as u64 / total)) / SPAMSUM_LENGTH as u64;
    // Small block sizes: a short hash matches by chance more easily.
    let wide = (99 + WINDOW as u64) / WINDOW as u64 * u64::from(MIN_BLOCKSIZE);
    if block_size < wide {
        let cap = block_size / u64::from(MIN_BLOCKSIZE) * a.len().min(b.len()) as u64;
        score = score.min(cap);
    }
    score as u32
}

/// How alike two digests are, 0 to 100, as `fuzzy_compare` scores them;
/// `None` when either is no digest.
pub fn compare(a: &str, b: &str) -> Option<u32> {
    let (size_a, a1, a2) = parse(a)?;
    let (size_b, b1, b2) = parse(b)?;
    let doubled = |x: u64, y: u64| x.checked_mul(2) == Some(y);
    if size_a != size_b && !doubled(size_a, size_b) && !doubled(size_b, size_a) {
        return Some(0);
    }
    if size_a == size_b && a1 == b1 && a2 == b2 {
        return Some(100);
    }
    Some(if size_a == size_b {
        let first = score(&a1, &b1, size_a);
        match size_a.checked_mul(2) {
            Some(double) => first.max(score(&a2, &b2, double)),
            None => first,
        }
    } else if doubled(size_a, size_b) {
        score(&b1, &a2, size_b)
    } else {
        score(&a1, &b2, size_a)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_inputs() {
        assert_eq!(hash(b"").unwrap(), "3::");
        assert_eq!(compare("3::", "3::"), Some(100));
        assert_eq!(
            compare("ssdeep,1.1--blocksize:hash:hash,filename", "3::"),
            None
        );
        assert_eq!(compare("3:abc:d", "12:abc:d"), Some(0));
    }

    /// ModSecurity's regression case: its request body's digest against
    /// `modsecurity.conf-recommended`'s, both ways (libfuzzy: 54).
    #[test]
    fn modsecurity_suite_case() {
        let body = "48:MbQcz0BMWl21VTnX88HfNoSZk3SI883w2x3D2yhQ9G3EdSDM5t:MbQ1L0LDX8GPI8ov3D2D9zdt";
        let listed = "96:MbQ1L0LDX8GPI8ov3D2D9zd6/gz2wZhFvV0O598La8Kqvfi0znNa8Xi5SM7XRWCK:\
                      KvL8Gg8rWIz2ZKqvfjzQ55RpRHjftQ++,\"modsecurity.conf-recommended\"";
        assert_eq!(compare(listed, body), Some(54));
        assert_eq!(compare(body, listed), Some(54));
    }

    /// Against libfuzzy, where it is at hand: `WAFI_SSDEEP_REF` names a
    /// program printing `fuzzy_hash_buf` of a file (`hash <file>`) and
    /// `fuzzy_compare` of two digests (`compare <a> <b>`).
    #[test]
    fn same_as_libfuzzy() {
        let Some(reference) = std::env::var_os("WAFI_SSDEEP_REF") else {
            return;
        };
        let run = |args: &[&std::ffi::OsStr]| {
            let out = std::process::Command::new(&reference)
                .args(args)
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let dir = std::env::temp_dir().join(format!("wafi-ssdeep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut digests = Vec::new();
        for round in 0..400 {
            let len = match round % 4 {
                0 => (next() % 64) as usize,
                1 => (next() % 4096) as usize,
                2 => (next() % 100_000) as usize,
                _ => (next() % 2_000_000) as usize,
            };
            // Text-like bytes (few values), so pieces repeat and scores vary.
            let alphabet = 2 + (next() % 60) as u8;
            let mut data: Vec<u8> = (0..len).map(|_| b' ' + (next() as u8) % alphabet).collect();
            if round % 5 == 0 && !digests.is_empty() {
                // A variant of an earlier input, for high scores.
                data.truncate(len / 2);
            }
            // And an edit of it: bytes changed, a run inserted, so the two
            // score between 0 and 100.
            let mut edited = data.clone();
            for _ in 0..1 + edited.len() / 200 {
                if !edited.is_empty() {
                    let at = (next() as usize) % edited.len();
                    edited[at] = b' ' + (next() as u8) % alphabet;
                }
            }
            let at = if edited.is_empty() {
                0
            } else {
                (next() as usize) % edited.len()
            };
            let run_len = (next() % 300) as usize;
            edited.splice(at..at, (0..run_len).map(|_| b'a' + (next() as u8) % 26));
            for input in [&data, &edited] {
                let path = dir.join("input");
                std::fs::write(&path, input).unwrap();
                let theirs = run(&["hash".as_ref(), path.as_os_str()]);
                let ours = hash(input).unwrap();
                assert_eq!(ours, theirs, "length {}", input.len());
                digests.push(ours);
            }
        }
        let mut scored = 0;
        for pair in digests.windows(2) {
            let theirs: i64 = run(&["compare".as_ref(), pair[0].as_ref(), pair[1].as_ref()])
                .parse()
                .unwrap();
            let ours = compare(&pair[0], &pair[1]).map_or(-1, i64::from);
            assert_eq!(ours, theirs, "{} {}", pair[0], pair[1]);
            scored += usize::from(ours > 0 && ours < 100);
        }
        assert!(scored > 100, "only {scored} scores between 0 and 100");
        let _ = std::fs::remove_dir_all(dir);
    }
}
