//! The `multipart/form-data` request body processor.
//!
//! It follows libmodsecurity v3.0.19's (`src/request_body_processor/multipart.cc`):
//! the boundary's checks in the Content-Type, the body read line by line, the
//! part headers and their Content-Disposition parsed as strictly, and the
//! flags behind `MULTIPART_STRICT_ERROR`, which a deployment denies on (the
//! recommended rule 200003). The body is bytes: a file part is never decoded
//! as text to be split.
//!
//! v3 reads lines through a 4 KiB buffer, so a part header line longer than
//! that is an error, as here; other lines are read whole, which gives the
//! same parts.
//!
//! Departures, where ModSecurity's behaviour is a gap rather than a
//! semantic:
//! - The parts read before an error are kept. v3 drops every argument and
//!   file of a body that did not parse to its final boundary, which leaves
//!   them to no rule but one on `REQBODY_ERROR`.
//! - A part whose headers are rejected (v3 stops there) still has the file
//!   names of each of its Content-Disposition headers in `FILES`: a backend
//!   that reads the header its own way, or takes the other of two, would
//!   store the file under one of them.
//! - The file limit (`MULTIPART_FILE_LIMIT_EXCEEDED`) is reached only when
//!   uploads are written to disk (`SecUploadFileLimit` with
//!   `SecUploadKeepFiles` or `SecTmpSaveUploadedFiles`), as in v3; the
//!   request data sets it (`super::uploads`).
//!
//! Ported from the processor in PQCrypta/pqcrypta-proxy's vendored copy of
//! this crate (Apache-2.0).

use memchr::memmem;

/// What the strict checks found, each backing a `MULTIPART_*` variable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartFlags {
    /// `MULTIPART_BOUNDARY_QUOTED`: the boundary was quoted in the Content-Type.
    pub boundary_quoted: bool,
    /// `MULTIPART_BOUNDARY_WHITESPACE`: whitespace around `boundary=`.
    pub boundary_whitespace: bool,
    /// `MULTIPART_MISSING_SEMICOLON`: no `;` before the boundary parameter.
    pub missing_semicolon: bool,
    /// `MULTIPART_DATA_BEFORE`: content before the first boundary.
    pub data_before: bool,
    /// `MULTIPART_DATA_AFTER`: content after the final boundary.
    pub data_after: bool,
    /// `MULTIPART_HEADER_FOLDING`: a part header continued on the next line.
    pub header_folding: bool,
    /// `MULTIPART_INVALID_HEADER_FOLDING`: folded with neither space nor tab.
    pub invalid_header_folding: bool,
    /// `MULTIPART_LF_LINE`: a header or boundary line ended in LF alone.
    pub lf_line: bool,
    /// A header or boundary line ended in CRLF (with `lf_line`,
    /// `MULTIPART_CRLF_LF_LINES`: mixed line endings).
    pub crlf_line: bool,
    /// `MULTIPART_INVALID_QUOTING`: a Content-Disposition value quoted, or
    /// left unquoted, so that backends can read it differently; or an
    /// unquoted boundary with a character that needs quoting.
    pub invalid_quoting: bool,
    /// `MULTIPART_INVALID_PART`: a part without a name, a boundary where a
    /// part's data should begin or inside a line, a part header that could
    /// not be read, `filename*` without `filename`, or a nested multipart
    /// part.
    pub invalid_part: bool,
    /// A part header, or a Content-Disposition parameter, given twice.
    pub duplicate_part_header: bool,
    /// `MULTIPART_FILE_LIMIT_EXCEEDED`: more files than SecUploadFileLimit
    /// were to be written (see the module note).
    pub file_limit_exceeded: bool,
    /// A part declares a multipart media type: its body is not parsed, so
    /// the files in it reach no rule (GHSA-f2wv-xwh6-49f2). Part of the
    /// strict error, with `invalid_part`.
    pub nested_multipart: bool,
    /// `MULTIPART_UNMATCHED_BOUNDARY`: 1 for a line that looks like a
    /// boundary but is not this body's (or the boundary inside a line), 2
    /// once a delimiter follows such a line inside a part, which is most
    /// likely part data such as a PEM file. 0 for a body without one. Not
    /// part of the strict error.
    pub unmatched_boundary: u8,
    /// Parsing stopped on an error (v3's `m_flag_error`).
    pub fatal: bool,
}

impl MultipartFlags {
    /// `MULTIPART_STRICT_ERROR`: the flags v3 ORs into it.
    pub fn strict_error(&self) -> bool {
        self.fatal
            || self.boundary_quoted
            || self.boundary_whitespace
            || self.data_before
            || self.data_after
            || self.duplicate_part_header
            || self.header_folding
            || self.lf_line
            || self.missing_semicolon
            || self.invalid_quoting
            || self.invalid_part
            || self.invalid_header_folding
            || self.file_limit_exceeded
            || self.nested_multipart
    }
}

/// One named part of the body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Part {
    /// The Content-Disposition `name`.
    pub name: String,
    /// The part's `FILES` values; empty for a form field. A part is a file
    /// only with a non-empty `filename`, as in v3.0.19 and PHP: `filename*`
    /// alone leaves it a form field (and sets `invalid_part`). With both,
    /// the decoded `filename*` comes first, then `filename` when it differs,
    /// so a rule on `FILES` sees the name whichever one a backend takes.
    pub filenames: Vec<String>,
    /// The part's content, its framing removed.
    pub value: Vec<u8>,
}

impl Part {
    /// Whether the part is a file upload (`FILES`) rather than a form field.
    pub fn is_file(&self) -> bool {
        !self.filenames.is_empty()
    }
}

/// What the processor extracted, and what it found wrong.
#[derive(Debug, Clone, Default)]
pub struct Multipart {
    /// The named parts, in order. A part without a name is dropped (and
    /// `invalid_part` set), as in v3.
    pub parts: Vec<Part>,
    /// `MULTIPART_PART_HEADERS`: (part name, the header line as received,
    /// without its line ending; a folded header as `Name: value` with its
    /// lines joined by one space), for every part, named or not.
    pub part_headers: Vec<(String, String)>,
    /// `MULTIPART_NAME`: the `name` of every Content-Disposition, as it is
    /// read (before the rest of the header is).
    pub names: Vec<String>,
    /// `MULTIPART_FILENAME`: (part name, file name) for every
    /// Content-Disposition that parsed, as v3 sets it: `filename*` when not
    /// empty, else `filename`; both, `filename` first, when they differ.
    pub filenames: Vec<(String, String)>,
    /// `MULTIPART_FILENAME_CHARSET`: (part name, charset) of a non-empty
    /// `filename*`.
    pub filename_charsets: Vec<(String, String)>,
    /// `MULTIPART_FILENAME_LANGUAGE`: (part name, language) of a non-empty
    /// `filename*` that gives one.
    pub filename_languages: Vec<(String, String)>,
    /// A part's `filename` and `filename*` differ (v3.0.19 sets
    /// `TX:MSC_MULTIPART_FILENAME_MISMATCH`, which the recommended rule
    /// 200005 denies on). Not part of the strict error.
    pub filename_mismatch: bool,
    /// The part names `MULTIPART_PART_HEADERS` repeats for each header line
    /// went over [`PART_HEADERS_NAME_LIMIT`]; the lines after that are not
    /// stored. A request body error (GHSA-rhcj-369w-cjx7).
    pub part_headers_limit_exceeded: bool,
    /// What `SecRequestBodyNoFilesLimit` counts (v3's
    /// `m_reqbody_no_files_length`): the part header lines, the content of
    /// the form fields and, when that limit is set, the part names
    /// `MULTIPART_PART_HEADERS` repeats.
    pub no_files_length: usize,
    /// The flags.
    pub flags: MultipartFlags,
    /// The first error, for `REQBODY_ERROR_MSG`; any error sets `REQBODY_ERROR`.
    pub error: Option<String>,
}

impl Multipart {
    fn fail(&mut self, msg: impl Into<String>) {
        if self.error.is_none() {
            self.error = Some(msg.into());
        }
    }

    fn fatal(&mut self, msg: impl Into<String>) {
        self.flags.fatal = true;
        self.fail(msg);
    }
}

/// v3's `MULTIPART_BUF_SIZE`: the longest part header line, its line ending
/// included, and the longest part header, folded lines joined.
const MAX_HEADER: usize = 4096;

/// v3's `kRequestBodyNoFilesDefaultLimit`, which bounds the copies of the
/// part name that `MULTIPART_PART_HEADERS` stores, one per header line.
pub const PART_HEADERS_NAME_LIMIT: usize = 1 << 20;

/// Parse a `multipart/form-data` body given its Content-Type, and
/// `SecRequestBodyNoFilesLimit` if set.
pub fn parse(content_type: &str, body: &[u8], no_files_limit: Option<usize>) -> Multipart {
    let mut mp = Multipart::default();
    // Whitespace around a header value is not part of it (RFC 9110, section
    // 5.5); v3.0.19 trims it when the header is added
    let content_type = content_type.trim_matches([' ', '\t']);
    let boundary = match boundary(content_type, &mut mp.flags) {
        Ok(b) => b,
        Err(e) => {
            mp.fatal(e);
            return mp;
        }
    };
    Parser::new(&boundary, &mut mp, no_files_limit).run(body);
    mp
}

/// `count_boundary_params`: occurrences of `boundary` (any case) with an `=`
/// somewhere after them.
fn boundary_params(s: &str) -> usize {
    let lower = s.to_ascii_lowercase();
    lower
        .match_indices("boundary")
        .filter(|(i, _)| lower[i + 8..].contains('='))
        .count()
}

/// RFC 2046's boundary characters, as v3 checks them: a space, not last.
fn boundary_characters_valid(b: &str) -> bool {
    let bytes = b.as_bytes();
    bytes.iter().enumerate().all(|(i, &c)| {
        c.is_ascii_alphanumeric()
            || b"'()+_,-./:=?".contains(&c)
            || (c == b' ' && i + 1 < bytes.len())
    })
}

/// The boundary, from the Content-Type, with v3's checks and flags.
fn boundary(ct: &str, flags: &mut MultipartFlags) -> Result<String, String> {
    const MIME: &str = "multipart/form-data";
    if ct.len() > 1024 {
        return Err("Multipart: Invalid boundary in C-T (length).".into());
    }
    if ct.len() < MIME.len() || !ct[..MIME.len()].eq_ignore_ascii_case(MIME) {
        return Err("Multipart: Invalid MIME type.".into());
    }
    if boundary_params(ct) > 1 {
        return Err("Multipart: Multiple boundary parameters in C-T.".into());
    }
    let Some(at) = ct.find("boundary") else {
        return Err(if boundary_params(ct) > 0 {
            "Multipart: Invalid boundary in C-T (case sensitivity).".into()
        } else {
            "Multipart: Boundary not found in C-T.".into()
        });
    };
    if at < MIME.len() {
        return Err("Multipart: Invalid boundary in C-T (malformed).".into());
    }
    // Only whitespace and one `;` between the media type and the parameter
    let mut semicolon = false;
    for c in ct[MIME.len()..at].bytes() {
        match c {
            b';' if !semicolon => semicolon = true,
            c if is_space(c) => {}
            _ => return Err("Multipart: Invalid boundary in C-T (malformed).".into()),
        }
    }
    if !semicolon {
        flags.missing_semicolon = true;
    }
    let after = at + "boundary".len();
    let Some(eq) = ct[after..].find('=') else {
        return Err("Multipart: Invalid boundary in C-T (malformed).".into());
    };
    for c in ct[after..after + eq].bytes() {
        if is_space(c) {
            flags.boundary_whitespace = true;
        } else {
            return Err("Multipart: Invalid boundary in C-T (parameter name).".into());
        }
    }
    let value = &ct[after + eq + 1..];
    if value.bytes().next().is_some_and(is_space) {
        flags.boundary_whitespace = true;
    }
    let mut b = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        flags.boundary_quoted = true;
        &value[1..value.len() - 1]
    } else if value.starts_with('"') || value.ends_with('"') {
        return Err("Multipart: Invalid boundary in C-T (quote).".into());
    } else {
        value
    };
    if boundary_params(b) != 0 {
        return Err("Multipart: Invalid boundary in C-T (content).".into());
    }
    if !boundary_characters_valid(b) {
        // A parameter after the boundary (`boundary=x; charset=utf-8`)
        if let Some(semicolon) = b.find(';') {
            b = &b[..semicolon];
        }
        if !boundary_characters_valid(b) {
            return Err("Multipart: Invalid boundary in C-T (characters).".into());
        }
    }
    // Unquoted, only letters, digits, `+`, `_`, `-` and `.` are safe: a
    // backend that ends an unquoted value at a tspecial or a blank, or that
    // strips single quotes, uses another boundary (GHSA-28fm-c3cp-5cjf)
    if !flags.boundary_quoted
        && !b
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+_-.".contains(&c))
    {
        flags.invalid_quoting = true;
    }
    if b.is_empty() {
        return Err("Multipart: Invalid boundary in C-T (empty).".into());
    }
    Ok(b.to_string())
}

/// C's `isspace`: space, and tab through carriage return.
fn is_space(c: u8) -> bool {
    c == b' ' || (b'\t'..=b'\r').contains(&c)
}

/// The bytes before the first NUL: v3 compares boundary lines as C strings.
fn until_nul(s: &[u8]) -> &[u8] {
    memchr::memchr(0, s).map_or(s, |i| &s[..i])
}

/// `s` without its trailing CRs and LFs (v3's `chomp`).
fn chomp(s: &[u8]) -> &[u8] {
    let n = s
        .iter()
        .rev()
        .take_while(|&&c| c == b'\r' || c == b'\n')
        .count();
    &s[..s.len() - n]
}

/// How a line ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    Crlf,
    Lf,
    /// Nothing held (no data line before).
    None,
}

impl Ending {
    fn bytes(self) -> &'static [u8] {
        match self {
            Ending::Crlf => b"\r\n",
            Ending::Lf => b"\n",
            Ending::None => b"",
        }
    }
}

/// The part being read.
#[derive(Default)]
struct Current {
    name: String,
    /// Whether each parameter was given, whatever its value: a repeat is a
    /// duplicate even after an empty first value
    has_name: bool,
    has_filename: bool,
    has_filename_star: bool,
    filename: Vec<u8>,
    /// `filename*`, decoded
    filename_star: Vec<u8>,
    filename_charset: String,
    filename_language: String,
    /// Every `filename` and decoded `filename*` value the Content-Disposition
    /// gave, repeats included, for a part whose headers are rejected
    given_filenames: Vec<Vec<u8>>,
    /// (name, value), the value folded lines joined
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The header names, lower case, once there are many: a part may have
    /// thousands, and each new one is checked against the others
    names: Option<std::collections::HashSet<Vec<u8>>>,
    /// The header that a folded line continues
    last_header: Option<usize>,
    /// The header line being read, for `MULTIPART_PART_HEADERS`
    last_line: Vec<u8>,
    /// It was folded: it is then `Name: value`, made when it is complete
    /// (once, not per folded line)
    last_line_folded: bool,
    /// The header lines read
    lines: Vec<Vec<u8>>,
    value: Vec<u8>,
    in_headers: bool,
    /// A file part (a non-empty `filename`), whose content is not counted
    /// toward `SecRequestBodyNoFilesLimit`
    is_file: bool,
}

impl Current {
    fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }

    /// Whether a header of this name (any case) was given.
    fn has_header(&self, name: &[u8]) -> bool {
        match &self.names {
            Some(names) => names.contains(&name.to_ascii_lowercase()),
            None => self
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name)),
        }
    }

    fn add_header(&mut self, name: &[u8], value: &[u8]) {
        const INDEXED: usize = 16;
        if let Some(names) = &mut self.names {
            names.insert(name.to_ascii_lowercase());
        } else if self.headers.len() == INDEXED {
            let mut names: std::collections::HashSet<Vec<u8>> = self
                .headers
                .iter()
                .map(|(n, _)| n.to_ascii_lowercase())
                .collect();
            names.insert(name.to_ascii_lowercase());
            self.names = Some(names);
        }
        self.headers.push((name.to_vec(), value.to_vec()));
        self.last_header = Some(self.headers.len() - 1);
    }

    /// The header line read so far is complete.
    fn end_line(&mut self) {
        if std::mem::take(&mut self.last_line_folded) {
            if let Some((name, value)) = self.last_header.map(|i| &self.headers[i]) {
                self.last_line = [name.as_slice(), b": ", value.as_slice()].concat();
            }
        }
        if !self.last_line.is_empty() {
            self.lines.push(std::mem::take(&mut self.last_line));
        }
    }
}

struct Parser<'a> {
    boundary: &'a [u8],
    /// `--` and the boundary, anywhere in a line
    finder: memmem::Finder<'static>,
    mp: &'a mut Multipart,
    current: Option<Current>,
    boundaries: usize,
    complete: bool,
    /// The previous data line's ending, which belongs to the content only if
    /// another data line follows (before a delimiter it is the delimiter's)
    held: Ending,
    /// The previous line ended in LF alone (v3's `m_crlf_state_buf_end == 2`)
    after_lf: bool,
    /// The part's data has begun (v3's `m_mpp_substate_part_data_read`)
    data_read: bool,
    /// `unmatched_boundary` was set before the first delimiter, where it is
    /// not part data and stays 1
    unmatched_in_preamble: bool,
    /// The part name copies `MULTIPART_PART_HEADERS` holds, in bytes
    name_copies: usize,
    /// `SecRequestBodyNoFilesLimit`: with it, the name copies count toward
    /// it rather than toward [`PART_HEADERS_NAME_LIMIT`]
    no_files_limit: Option<usize>,
}

impl<'a> Parser<'a> {
    fn new(boundary: &'a str, mp: &'a mut Multipart, no_files_limit: Option<usize>) -> Self {
        let delimiter = [b"--", boundary.as_bytes()].concat();
        Parser {
            boundary: boundary.as_bytes(),
            finder: memmem::Finder::new(&delimiter).into_owned(),
            mp,
            current: None,
            boundaries: 0,
            complete: false,
            held: Ending::None,
            after_lf: false,
            data_read: false,
            unmatched_in_preamble: false,
            name_copies: 0,
            no_files_limit,
        }
    }

    fn run(mut self, body: &[u8]) {
        if body.is_empty() {
            // v3 checks for a final boundary only once it has seen data
            return;
        }
        let mut pos = 0;
        while let Some(i) = memchr::memchr(b'\n', &body[pos..]) {
            let line = &body[pos..=pos + i];
            pos += i + 1;
            if !self.line(line) {
                self.salvage();
                return;
            }
            if self.complete {
                self.mp.flags.data_after |= pos < body.len();
                return;
            }
        }
        self.finish(&body[pos..]);
    }

    /// The boundary-like line was not this body's: noted, and kept at 1 when
    /// it comes before the first delimiter.
    fn unmatched(&mut self) {
        self.mp.flags.unmatched_boundary = 1;
        if self.boundaries == 0 {
            self.unmatched_in_preamble = true;
        }
    }

    /// One line, its LF included; false when parsing must stop.
    fn line(&mut self, line: &[u8]) -> bool {
        let (content, ending) = match line.strip_suffix(b"\r\n") {
            Some(c) => (c, Ending::Crlf),
            None => (&line[..line.len() - 1], Ending::Lf),
        };
        let b = self.boundary;
        let mut delimiter = false;
        // Any line starting with `--` is tested, however short
        // (GHSA-7q3j-r64m-8gqp)
        if line.starts_with(b"--") {
            let c = until_nul(line);
            if c[2..].starts_with(b) {
                if self.after_lf {
                    self.mp.flags.lf_line = true;
                }
                if !self.data_read && self.boundaries > 0 {
                    // A delimiter where the part's data should begin: v3
                    // does not take it as one
                    self.mp.flags.invalid_part = true;
                } else {
                    if !self.delimiter(line, &content[2 + b.len()..], ending) {
                        return false;
                    }
                    delimiter = true;
                }
            } else {
                // It looks like a boundary but is not this body's
                if self.mp.flags.boundary_quoted && c.get(2) == Some(&b'"') && c[3..].starts_with(b)
                {
                    self.mp.fatal("Multipart: Invalid boundary (quotes).");
                    return false;
                }
                let ws = c[2..].iter().take_while(|&&c| is_space(c)).count();
                if ws > 0 && c[2 + ws..].starts_with(b) {
                    self.mp.fatal("Multipart: Invalid boundary (whitespace).");
                    return false;
                }
                self.unmatched();
            }
        }
        // `--` and the boundary inside a line: a backend that does not need
        // a line break before a delimiter splits the part there
        // (GHSA-2292-qq94-gv8r)
        if !delimiter && self.finder.find(&line[1..]).is_some() {
            self.unmatched();
            self.mp.flags.invalid_part = true;
        }
        if !delimiter {
            match self.current.as_mut() {
                // Before the first boundary: ignored, and flagged
                None => self.mp.flags.data_before = true,
                Some(current) if current.in_headers => {
                    if line.len() > MAX_HEADER {
                        self.mp.flags.invalid_part = true;
                        self.mp.fatal(format!(
                            "Multipart: Part header line over {MAX_HEADER} bytes long"
                        ));
                        return false;
                    }
                    if let Err(e) = self.header(line) {
                        self.mp.flags.invalid_part = true;
                        self.mp.fatal(e);
                        return false;
                    }
                }
                Some(current) => {
                    if !current.is_file {
                        self.mp.no_files_length += self.held.bytes().len() + content.len();
                    }
                    current.value.extend_from_slice(self.held.bytes());
                    current.value.extend_from_slice(content);
                    self.data_read = true;
                    self.held = ending;
                }
            }
        }
        self.after_lf = ending == Ending::Lf;
        true
    }

    /// A line holding the boundary; `rest` is what follows it before the
    /// line ending.
    fn delimiter(&mut self, line: &[u8], rest: &[u8], ending: Ending) -> bool {
        let is_final = rest.starts_with(b"--");
        let rest = if is_final { &rest[2..] } else { rest };
        // The boundary must end its line
        if !rest.is_empty() {
            self.mp.fatal(format!(
                "Multipart: Invalid boundary: {}",
                crate::bytes::text(until_nul(line))
            ));
            return false;
        }
        match ending {
            Ending::Crlf => self.mp.flags.crlf_line = true,
            _ => self.mp.flags.lf_line = true,
        }
        self.close_part();
        self.next_part(is_final);
        true
    }

    /// After a delimiter: the next part, or the end.
    fn next_part(&mut self, is_final: bool) {
        if is_final {
            self.complete = true;
        } else {
            self.current = Some(Current {
                in_headers: true,
                ..Current::default()
            });
            self.data_read = false;
        }
        // The line that looked like a boundary was followed by a delimiter,
        // so it was most likely part data starting with `--`
        if self.mp.flags.unmatched_boundary == 1 && !self.unmatched_in_preamble {
            self.mp.flags.unmatched_boundary = 2;
        }
        self.boundaries += 1;
        self.held = Ending::None;
    }

    /// v3's `process_boundary`: the part read so far is kept if it has a name.
    fn close_part(&mut self) {
        let Some(c) = self.current.take() else {
            return;
        };
        // Each entry copies the part name. They count toward
        // SecRequestBodyNoFilesLimit when it is set, else on their own
        // toward v3's default (GHSA-rhcj-369w-cjx7); past it, no more are
        // stored.
        let (counted, limit) = match self.no_files_limit {
            Some(limit) => (&mut self.mp.no_files_length, limit),
            None => (&mut self.name_copies, PART_HEADERS_NAME_LIMIT),
        };
        for line in &c.lines {
            if *counted > limit {
                break;
            }
            *counted += c.name.len();
            if *counted > limit {
                self.mp.part_headers_limit_exceeded |= self.no_files_limit.is_none();
                break;
            }
            self.mp
                .part_headers
                .push((c.name.clone(), crate::bytes::text(line)));
        }
        if c.name.is_empty() {
            self.mp.flags.invalid_part = true;
            return;
        }
        // Only a non-empty `filename` makes a part a file (v3.0.19's
        // `process_part_header`); `FILES` then holds `filename*` and
        // `filename` both when they differ (`multipart_complete`)
        let mut filenames = Vec::new();
        if !c.filename.is_empty() {
            if !c.filename_star.is_empty() {
                filenames.push(crate::bytes::text(&c.filename_star));
            }
            if c.filename != c.filename_star {
                filenames.push(crate::bytes::text(&c.filename));
            }
        }
        // A form field sent quoted-printable or base64 is also inspected
        // decoded, as a backend that decodes it reads it (as Coraza does):
        // RFC 7578 deprecates the header, and it still sets the strict error.
        let decoded = if filenames.is_empty() {
            transfer_decoded(&c.headers, &c.value)
        } else {
            None
        };
        if let Some(decoded) = decoded {
            self.mp.parts.push(Part {
                name: c.name.clone(),
                filenames: Vec::new(),
                value: c.value,
            });
            self.mp.parts.push(Part {
                name: c.name,
                filenames,
                value: decoded,
            });
            return;
        }
        self.mp.parts.push(Part {
            name: c.name,
            filenames,
            value: c.value,
        });
    }

    /// Parsing stopped in a part's headers: the file names its
    /// Content-Disposition headers give are still exposed as `FILES` (see
    /// the module note).
    fn salvage(&mut self) {
        let Some(c) = self.current.take() else {
            return;
        };
        if !c.in_headers {
            return;
        }
        let mut given = Vec::new();
        let mut name = c.name;
        for (header, value) in &c.headers {
            if !header.eq_ignore_ascii_case(b"content-disposition") {
                continue;
            }
            let mut scratch = Current::default();
            let _ = content_disposition(
                value,
                &mut scratch,
                &mut MultipartFlags::default(),
                &mut Vec::new(),
                &mut (false, false),
            );
            given.extend(scratch.given_filenames);
            if name.is_empty() {
                name = scratch.name;
            }
        }
        // Then those of a repeated Content-Disposition, or of a parameter
        // repeated in it
        given.extend(c.given_filenames);
        let mut filenames: Vec<String> = Vec::new();
        for f in given.iter().filter(|f| !f.is_empty()) {
            let f = crate::bytes::text(f);
            if !filenames.contains(&f) {
                filenames.push(f);
            }
        }
        if !filenames.is_empty() {
            self.mp.parts.push(Part {
                name,
                filenames,
                value: Vec::new(),
            });
        }
    }

    /// v3's `process_part_header`, for one line of a part's head, its line
    /// ending included. An error stops parsing.
    fn header(&mut self, line: &[u8]) -> Result<(), String> {
        if line.contains(&0) {
            return Err("Multipart: Nul byte in part headers.".into());
        }
        self.mp.no_files_length += line.len();
        let mut content = &line[..line.len() - 1];
        if let Some(c) = content.strip_suffix(b"\r") {
            self.mp.flags.crlf_line = true;
            content = c;
        } else {
            self.mp.flags.lf_line = true;
        }
        // A CR only in the CRLF that ends the line: backends that end a
        // header line at a bare CR read the part headers differently
        // (GHSA-fh6q-524m-g494)
        if content.contains(&b'\r') {
            self.mp.flags.invalid_part = true;
        }
        if line == b"\r\n" || line == b"\n" {
            return self.end_of_headers();
        }
        let current = self.current.as_mut().expect("in a part");
        if is_space(line[0]) {
            self.mp.flags.header_folding = true;
            let n = line.iter().take_while(|&&c| is_space(c)).count();
            // RFC 2557: folding is SP or HTAB, but PHP and perhaps others
            // take any whitespace, so it is accepted, flagged
            if line[..n].iter().any(|&c| c != b' ' && c != b'\t') {
                self.mp.flags.invalid_header_folding = true;
            }
            let Some(last) = current.last_header else {
                return Err("Multipart: Invalid part header (folding error).".into());
            };
            let value = &mut current.headers[last].1;
            value.push(b' ');
            value.extend_from_slice(chomp(&line[n..]));
            if value.len() > MAX_HEADER {
                return Err("Multipart: Part header too long.".into());
            }
            current.last_line_folded = true;
            return Ok(());
        }
        current.end_line();
        let Some(colon) = memchr::memchr(b':', line) else {
            return Err(format!(
                "Multipart: Invalid part header (colon missing): {}",
                crate::bytes::text(line)
            ));
        };
        let name = &line[..colon];
        if name.is_empty() {
            return Err("Multipart: Invalid part header (header name missing).".into());
        }
        if name.iter().any(|&c| !(33..=126).contains(&c)) {
            return Err("Multipart: Invalid part header (contains invalid character).".into());
        }
        let value = chomp(trim_start(&line[colon + 1..]));
        if current.has_header(name) {
            self.mp.flags.duplicate_part_header = true;
            // Kept for `salvage`, not as the part's header
            if name.eq_ignore_ascii_case(b"content-disposition") {
                let mut scratch = Current::default();
                let _ = content_disposition(
                    value,
                    &mut scratch,
                    &mut MultipartFlags::default(),
                    &mut Vec::new(),
                    &mut (false, false),
                );
                current.given_filenames.extend(scratch.given_filenames);
            }
            return Err(format!(
                "Multipart: Duplicate part header: {}.",
                crate::bytes::text(name)
            ));
        }
        current.add_header(name, value);
        current.last_line = content.to_vec();
        Ok(())
    }

    /// The empty line after a part's headers.
    fn end_of_headers(&mut self) -> Result<(), String> {
        let current = self.current.as_mut().expect("in a part");
        current.end_line();
        let Some(disposition) = current.header("Content-Disposition").map(<[u8]>::to_vec) else {
            return Err("Multipart: Part missing Content-Disposition header.".into());
        };
        let mut spaces = (false, false);
        if let Err(rc) = content_disposition(
            &disposition,
            current,
            &mut self.mp.flags,
            &mut self.mp.names,
            &mut spaces,
        ) {
            return Err(format!(
                "Multipart: Invalid Content-Disposition header ({rc}): {}: {}",
                disposition_error(rc),
                crate::bytes::text(&disposition)
            ));
        }
        file_names(current, self.mp);
        if current.name.is_empty() {
            return Err("Multipart: Content-Disposition header missing name field.".into());
        }
        // Whitespace around the `=` of a parameter: backends with crude
        // parsers may not see the parameter at all (GHSA-mm72-hhwm-8428)
        let (filename_space, name_space) = spaces;
        if filename_space {
            return Err("Multipart: Invalid Content-Disposition header (filename).".into());
        }
        if name_space {
            return Err("Multipart: Invalid Content-Disposition header (name).".into());
        }
        // A part with a multipart media type of its own holds a nested body,
        // which is not parsed: report it (GHSA-f2wv-xwh6-49f2). Leading
        // control characters and non-ASCII (Unicode white space) are
        // skipped, as backends trim them before they read the media type.
        if let Some(ct) = current.header("Content-Type") {
            let start = ct.iter().take_while(|&&c| c <= 0x20 || c >= 0x80).count();
            let media = &ct[start..];
            if media.len() >= 9
                && media[..9].eq_ignore_ascii_case(b"multipart")
                && media
                    .get(9)
                    .is_none_or(|&c| c == b'/' || c == b';' || c <= 0x20 || c >= 0x80)
            {
                self.mp.flags.nested_multipart = true;
                self.mp.flags.invalid_part = true;
            }
        }
        current.in_headers = false;
        current.is_file = !current.filename.is_empty();
        current.last_header = None;
        self.data_read = false;
        Ok(())
    }

    /// v3's `multipart_complete`, for a body that did not end in its final
    /// boundary; `rest` is what follows the last line ending. A final
    /// boundary with no line ending after it is the end; anything else is
    /// an error, but not one of the strict checks (v3 computes
    /// `MULTIPART_STRICT_ERROR` before it looks).
    fn finish(&mut self, rest: &[u8]) {
        // An unterminated line long enough for v3 to read some of it
        if rest.len() >= MAX_HEADER {
            match &self.current {
                None => self.mp.flags.data_before = true,
                Some(c) if c.in_headers => {
                    self.mp.flags.invalid_part = true;
                    self.mp.fatal(format!(
                        "Multipart: Part header line over {MAX_HEADER} bytes long"
                    ));
                    self.salvage();
                    return;
                }
                Some(_) => {}
            }
        }
        if self.boundaries == 0 {
            self.mp.fail("Multipart: No boundaries found in payload.");
            return;
        }
        let b = self.boundary;
        if rest.len() == b.len() + 4
            && rest.starts_with(b"--")
            && rest[2..].starts_with(b)
            && rest.ends_with(b"--")
        {
            if self.after_lf {
                self.mp.flags.lf_line = true;
            }
            if !self.data_read {
                // It looks like the final boundary, but it is where part
                // data should begin
                self.mp.flags.invalid_part = true;
            }
            self.close_part();
            self.next_part(true);
            return;
        }
        self.mp.fail("Multipart: Final boundary missing.");
    }
}

fn trim_start(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&c| c == b' ' || c == b'\t').count();
    &s[n..]
}

/// RFC 2616's token characters, as v3's `is_token_char`.
fn is_token_char(c: u8) -> bool {
    c > 32 && c < 127 && !b"()<>@,;:\\\"/[]?=".contains(&c)
}

/// What an unquoted `name` or `filename` value may hold without
/// `invalid_quoting`: RFC 9110's tchar without `*` and `'`, which some
/// backends end or drop a value at.
fn is_unquoted_value_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&+-.^_`|~".contains(&c)
}

/// A part's value as its `Content-Transfer-Encoding` (quoted-printable or
/// base64) decodes it, when it says one and that changes the value.
fn transfer_decoded(headers: &[(Vec<u8>, Vec<u8>)], value: &[u8]) -> Option<Vec<u8>> {
    let encoding = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"content-transfer-encoding"))?
        .1
        .trim_ascii()
        .to_ascii_lowercase();
    let decoded = match encoding.as_slice() {
        b"quoted-printable" => quoted_printable(value),
        b"base64" => {
            let compact: Vec<u8> = value
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            wafi_common::base64::decode(&compact).ok()?
        }
        _ => return None,
    };
    (decoded != value).then_some(decoded)
}

/// Quoted-printable decoded (RFC 2045 6.7): `=XX` a byte, `=` at the end of
/// a line a soft break, anything else as it is.
fn quoted_printable(value: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i] == b'=' {
            if let (Some(&h), Some(&l)) = (value.get(i + 1), value.get(i + 2)) {
                if let (Some(h), Some(l)) = (hex(h), hex(l)) {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
            }
            match &value[i + 1..] {
                [b'\r', b'\n', ..] => {
                    i += 3;
                    continue;
                }
                [b'\n', ..] => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(value[i]);
        i += 1;
    }
    out
}

/// v3's `contains_rfc2047_encoded_word`: `=?charset?B?text?=` or `?Q?`, the
/// charset any text without `?`, the text possibly empty.
fn contains_rfc2047_encoded_word(s: &[u8]) -> bool {
    let Some(last_end) = memmem::rfind(s, b"?=") else {
        return false;
    };
    for p in memmem::find_iter(s, b"=?") {
        let Some(q) = memchr::memchr(b'?', &s[p + 2..]).map(|i| p + 2 + i) else {
            return false;
        };
        if q + 2 < s.len()
            && matches!(s[q + 1], b'B' | b'b' | b'Q' | b'q')
            && s[q + 2] == b'?'
            && last_end >= q + 3
        {
            return true;
        }
    }
    false
}

/// v3's `contentDispositionErrorMessage`.
fn disposition_error(rc: i32) -> &'static str {
    match rc {
        -1 => "disposition type is not form-data",
        -2 => "expected ';' after form-data",
        -3 => "missing parameter after ';'",
        -4 => "parameter has no value",
        -5 => "missing '=' after parameter name",
        -6 => "parameter value is empty",
        -7 => "end of header after opening quote",
        -8 => "backslash at end of quoted value",
        -10 => "closing quote not found",
        -11 => "unknown parameter",
        -12 => "expected ';' after parameter value",
        -13 => "expected '=' after parameter name",
        -14 => "duplicate name parameter",
        -15 => "duplicate filename or filename* parameter",
        -16 => "filename*: missing or invalid charset",
        -17 => "filename*: invalid language or closing quote not found",
        -18 => "filename*: invalid percent-encoding",
        -19 => "filename*: invalid character",
        _ => "unknown error",
    }
}

/// v3.0.19's `parse_content_disposition`: `form-data`, then `;`-separated
/// `name`, `filename` and `filename*` parameters, quoted or tokens. Anything
/// else is an error, numbered as v3 numbers it. `names` gets each `name` as
/// it is read (`MULTIPART_NAME`); `spaces` is whether a `filename`/`filename*`
/// and a `name` had whitespace around their `=`.
fn content_disposition(
    v: &[u8],
    part: &mut Current,
    flags: &mut MultipartFlags,
    names: &mut Vec<String>,
    spaces: &mut (bool, bool),
) -> Result<(), i32> {
    let at = |p: usize| v.get(p).copied().unwrap_or(0);
    let blank = |c: u8| c == b' ' || c == b'\t';
    let skip = |p: &mut usize| {
        while blank(at(*p)) {
            *p += 1;
        }
    };
    if !v.starts_with(b"form-data") {
        return Err(-1);
    }
    let mut p = "form-data".len();
    skip(&mut p);
    if p == v.len() {
        return Ok(());
    }
    if v[p] != b';' {
        return Err(-2);
    }
    p += 1;
    while p < v.len() {
        skip(&mut p);
        if p == v.len() {
            return Err(-3);
        }
        let start = p;
        while p < v.len() && v[p] != b'=' && !blank(v[p]) {
            p += 1;
        }
        if p == v.len() {
            return Err(-4);
        }
        let param = &v[start..p];
        let space_before_eq = v[p] != b'=';
        skip(&mut p);
        if p == v.len() {
            return Err(-5);
        }
        if v[p] != b'=' {
            return Err(-13);
        }
        p += 1;
        if space_before_eq || blank(at(p)) {
            match param {
                b"filename" | b"filename*" => spaces.0 = true,
                b"name" => spaces.1 = true,
                _ => {}
            }
        }
        skip(&mut p);
        if p == v.len() {
            return Err(-6);
        }
        let mut quote = 0u8;
        let mut value = Vec::new();
        if param == b"filename*" {
            ext_value(v, &mut p, part, flags, &mut value)?;
        } else if v[p] == b'"' || v[p] == b'\'' {
            // Both quotes are accepted, as some backends accept them, but
            // `'` is invalid quoting
            quote = v[p];
            if quote == b'\'' {
                flags.invalid_quoting = true;
            }
            p += 1;
            if p == v.len() {
                flags.invalid_quoting = true;
                return Err(-7);
            }
            while p < v.len() {
                if v[p] == b'\\' {
                    // Backends disagree on a backslash in a quoted field
                    // name (GHSA-qgf7-g997-9888)
                    if param == b"name" {
                        flags.invalid_quoting = true;
                    }
                    if p + 1 == v.len() {
                        flags.invalid_quoting = true;
                        return Err(-8);
                    }
                    // Only the quote and `\` can be escaped; another
                    // backslash is kept, as IE sends paths unescaped
                    if v[p + 1] == quote || v[p + 1] == b'\\' {
                        p += 1;
                    }
                } else if v[p] == quote {
                    break;
                }
                value.push(v[p]);
                p += 1;
            }
            if at(p) == quote {
                p += 1;
            } else {
                flags.invalid_quoting = true;
                return Err(-10);
            }
        } else {
            let s = p;
            while p < v.len() && is_token_char(v[p]) {
                p += 1;
            }
            value.extend_from_slice(&v[s..p]);
            if matches!(param, b"name" | b"filename")
                && !value.iter().all(|&c| is_unquoted_value_char(c))
            {
                flags.invalid_quoting = true;
            }
        }
        // A single quote in a value not in double quotes
        let validate_quotes = |flags: &mut MultipartFlags, value: &[u8]| {
            if quote != b'"' && value.contains(&b'\'') {
                flags.invalid_quoting = true;
            }
        };
        match param {
            b"name" => {
                validate_quotes(flags, &value);
                // Some backends decode an encoded-word in a field name
                // (GHSA-m5gx-rm2g-vhx4)
                if quote != 0 && contains_rfc2047_encoded_word(&value) {
                    flags.invalid_quoting = true;
                }
                if part.has_name {
                    flags.duplicate_part_header = true;
                    return Err(-14);
                }
                let name = crate::bytes::text(&value);
                names.push(name.clone());
                part.has_name = true;
                part.name = name;
            }
            b"filename" => {
                part.given_filenames.push(value.clone());
                if part.has_filename {
                    flags.duplicate_part_header = true;
                    return Err(-15);
                }
                validate_quotes(flags, &value);
                part.has_filename = true;
                part.filename = value;
            }
            b"filename*" => {
                part.given_filenames.push(value.clone());
                if part.has_filename_star {
                    flags.duplicate_part_header = true;
                    return Err(-15);
                }
                match charset_check(&part.filename_charset, &value) {
                    CharsetCheck::Allowed => {}
                    CharsetCheck::Label | CharsetCheck::Byte => flags.invalid_part = true,
                }
                part.has_filename_star = true;
                part.filename_star = value;
            }
            _ => return Err(-11),
        }
        if p < v.len() {
            // Whitespace after an unquoted name: parsers that read the
            // value up to the next `;` keep it in the name
            if param == b"name" && quote == 0 && blank(v[p]) {
                flags.invalid_quoting = true;
            }
            // A name or filename that ends the header with whitespace or a
            // `;`, or a filename followed by anything but `; `: some
            // backends then read the part otherwise (GHSA-mm72-hhwm-8428)
            if matches!(param, b"name" | b"filename") {
                let mut q = p;
                skip(&mut q);
                if at(q) == b';' {
                    q += 1;
                    skip(&mut q);
                }
                if q == v.len() || (param == b"filename" && !(v[p] == b';' && at(p + 1) == b' ')) {
                    flags.invalid_quoting = true;
                }
            }
            skip(&mut p);
            if p < v.len() {
                if v[p] != b';' {
                    // A quote before the bad character, or as it
                    if matches!(v[p - 1], b'\'' | b'"') || matches!(v[p], b'\'' | b'"') {
                        flags.invalid_quoting = true;
                    }
                    return Err(-12);
                }
                p += 1;
            }
        }
    }
    Ok(())
}

/// The end of v3.0.19's `parse_content_disposition`, once the header has
/// parsed: what `filename` and `filename*` together mean. Backends disagree
/// on which one they use (PHP and RFC 7578 take `filename`, RFC 2231
/// decoders `filename*`), so a difference is flagged and both are exposed.
fn file_names(part: &Current, mp: &mut Multipart) {
    let control = |s: &[u8]| s.iter().any(|&c| c < 0x20 || c == 0x7f);
    // `filename*` without a non-empty `filename`: a form field to backends
    // that know only `filename`, and so here (`close_part`)
    if part.has_filename_star && part.filename.is_empty() {
        mp.flags.invalid_part = true;
    }
    if part.has_filename_star && part.has_filename && part.filename_star != part.filename {
        mp.filename_mismatch = true;
        mp.filenames
            .push((part.name.clone(), crate::bytes::text(&part.filename)));
    }
    if (part.has_filename_star && part.filename_star.is_empty() && !part.filename.is_empty())
        || control(&part.filename)
        || control(&part.filename_star)
    {
        mp.flags.invalid_part = true;
    }
    if !part.filename_star.is_empty() {
        mp.filenames
            .push((part.name.clone(), crate::bytes::text(&part.filename_star)));
        if !part.filename_charset.is_empty() {
            mp.filename_charsets
                .push((part.name.clone(), part.filename_charset.clone()));
        }
        if !part.filename_language.is_empty() {
            mp.filename_languages
                .push((part.name.clone(), part.filename_language.clone()));
        }
    } else if !part.filename.is_empty() {
        mp.filenames
            .push((part.name.clone(), crate::bytes::text(&part.filename)));
    }
}

/// RFC 8187's ext-value for `filename*`: `charset'language'percent-encoded`,
/// its syntax checked as v3.0.19 checks it. The charset and language go to
/// `part`, the decoded value to `value`.
fn ext_value(
    v: &[u8],
    p: &mut usize,
    part: &mut Current,
    flags: &mut MultipartFlags,
    value: &mut Vec<u8>,
) -> Result<(), i32> {
    let start = *p;
    while *p < v.len() && (v[*p].is_ascii_alphanumeric() || b"!#$%&+-^_`{}~".contains(&v[*p])) {
        *p += 1;
    }
    if *p == start || v.get(*p) != Some(&b'\'') {
        // A double quote where the charset should be is a quoting problem
        if v.get(*p) == Some(&b'"') {
            flags.invalid_quoting = true;
        }
        return Err(-16);
    }
    part.filename_charset = crate::bytes::text(&v[start..*p]);
    *p += 1;
    // RFC 5646 language tag or nothing: any other byte would let a parser
    // that does not know `filename*` split the header differently
    // (GHSA-9mcv-6mfg-5rh7)
    let start = *p;
    while *p < v.len() && v[*p] != b'\'' {
        if !(v[*p].is_ascii_alphanumeric() || v[*p] == b'-') {
            flags.invalid_quoting = true;
            return Err(-17);
        }
        *p += 1;
    }
    if *p == v.len() {
        flags.invalid_quoting = true;
        return Err(-17);
    }
    part.filename_language = crate::bytes::text(&v[start..*p]);
    *p += 1;
    while *p < v.len() && v[*p] != b';' {
        let c = v[*p];
        if c == b'%' {
            let hex = |c: Option<&u8>| c.and_then(|c| (*c as char).to_digit(16));
            match (hex(v.get(*p + 1)), hex(v.get(*p + 2))) {
                (Some(h), Some(l)) => value.push((h * 16 + l) as u8),
                _ => return Err(-18),
            }
            *p += 3;
        } else if c.is_ascii_alphanumeric() || b"!#$&+-.^_`~".contains(&c) {
            value.push(c);
            *p += 1;
        } else {
            if c == b'"' || c == b'\'' {
                flags.invalid_quoting = true;
            }
            return Err(-19);
        }
    }
    Ok(())
}

/// v3.0.19's `filename_star_charset_check`.
enum CharsetCheck {
    Allowed,
    /// A charset other than utf-8, iso-8859-1 or us-ascii
    Label,
    /// A byte the charset does not allow: 0x80-0x9f under iso-8859-1 (the
    /// WHATWG Encoding Standard reads that label as windows-1252, so
    /// backends disagree on them), 0x80 and up under us-ascii
    Byte,
}

fn charset_check(charset: &str, value: &[u8]) -> CharsetCheck {
    let high = if charset.eq_ignore_ascii_case("utf-8") {
        return CharsetCheck::Allowed;
    } else if charset.eq_ignore_ascii_case("iso-8859-1") {
        0x9f
    } else if charset.eq_ignore_ascii_case("us-ascii") {
        0xff
    } else {
        return CharsetCheck::Label;
    };
    if value.iter().any(|&c| (0x80..=high).contains(&c)) {
        CharsetCheck::Byte
    } else {
        CharsetCheck::Allowed
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Without SecRequestBodyNoFilesLimit.
    fn parse(content_type: &str, body: &[u8]) -> Multipart {
        super::parse(content_type, body, None)
    }

    const CT: &str = "multipart/form-data; boundary=XyZ";

    fn body(lines: &[&str], ending: &str) -> Vec<u8> {
        lines.join(ending).into_bytes()
    }

    fn ordinary() -> Vec<u8> {
        body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"field1\"",
                "",
                "value1",
                "--XyZ",
                "Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"",
                "Content-Type: text/plain",
                "",
                "line one",
                "line two",
                "--XyZ--",
                "",
            ],
            "\r\n",
        )
    }

    #[test]
    fn a_browser_body_is_clean() {
        let mp = parse(CT, &ordinary());
        assert_eq!(mp.error, None);
        assert!(!mp.flags.strict_error(), "{:?}", mp.flags);
        assert_eq!(mp.parts.len(), 2);
        assert_eq!(mp.parts[0].name, "field1");
        assert_eq!(mp.parts[0].value, b"value1");
        assert_eq!(mp.parts[1].filenames, ["a.txt"]);
        assert_eq!(mp.parts[1].value, b"line one\r\nline two");
        assert!(mp
            .part_headers
            .contains(&("upload".into(), "Content-Type: text/plain".into())));
    }

    #[test]
    fn binary_content_is_kept_byte_for_byte() {
        let mut b =
            b"--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\n\r\n"
                .to_vec();
        b.extend_from_slice(&[0xff, 0x00, 0xfe, b'\r', b'\n', 0x80]);
        b.extend_from_slice(b"\r\n--XyZ--\r\n");
        let mp = parse(CT, &b);
        assert_eq!(mp.error, None);
        assert_eq!(mp.parts[0].value, [0xff, 0x00, 0xfe, b'\r', b'\n', 0x80]);
    }

    #[test]
    fn lf_line_endings_are_flagged_and_still_parsed() {
        let mp = parse(
            CT,
            &body(
                &[
                    "--XyZ",
                    "Content-Disposition: form-data; name=\"k\"",
                    "",
                    "v",
                    "--XyZ--",
                    "",
                ],
                "\n",
            ),
        );
        assert!(mp.flags.lf_line && mp.flags.strict_error());
        assert_eq!(mp.parts[0].value, b"v");
    }

    #[test]
    fn the_boundary_checks() {
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary=\"b1\"", &mut f).unwrap(),
            "b1"
        );
        assert!(f.boundary_quoted);
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary = b1", &mut f).unwrap(),
            " b1"
        );
        assert!(f.boundary_whitespace);
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data boundary=b1", &mut f).unwrap(),
            "b1"
        );
        assert!(f.missing_semicolon);
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary=b1; charset=utf-8", &mut f).unwrap(),
            "b1"
        );
        assert!(!f.boundary_quoted && !f.boundary_whitespace && !f.missing_semicolon);
        for bad in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=a; boundary=b",
            "multipart/form-data; BOUNDARY=a",
            "multipart/form-data; boundary=\"a",
            "multipart/form-data; boundary=a<b",
            "multipart/form-data; x=y; boundary=a",
        ] {
            assert!(
                boundary(bad, &mut MultipartFlags::default()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn data_before_and_after_are_flagged() {
        let mut b = b"preamble\r\n".to_vec();
        b.extend(ordinary());
        let mp = parse(CT, &b);
        assert!(mp.flags.data_before && mp.flags.strict_error());
        let mut b = ordinary();
        b.extend_from_slice(b"trailing");
        let mp = parse(CT, &b);
        assert!(mp.flags.data_after && mp.flags.strict_error());
    }

    #[test]
    fn a_missing_final_boundary_is_an_error() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "b",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Final boundary missing.")
        );
        assert!(!mp.flags.strict_error());
        // ...but an unterminated final boundary at the very end is accepted
        let mut b = ordinary();
        b.truncate(b.len() - 2);
        assert_eq!(parse(CT, &b).error, None);
    }

    #[test]
    fn header_folding_and_its_invalid_form() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data;",
                " name=\"a\"",
                "",
                "b",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.flags.header_folding && !mp.flags.invalid_header_folding);
        assert_eq!(mp.parts[0].name, "a");
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data;",
                "\x0bname=\"a\"",
                "",
                "b",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        assert!(parse(CT, &b).flags.invalid_header_folding);
    }

    #[test]
    fn content_disposition_quoting_and_parameters() {
        let cd = |s: &str| {
            let mut c = Current::default();
            let mut f = MultipartFlags::default();
            let r = content_disposition(
                s.as_bytes(),
                &mut c,
                &mut f,
                &mut Vec::new(),
                &mut (false, false),
            );
            (r, c, f)
        };
        let (r, c, f) = cd(r#"form-data; name="a"; filename="C:\dir\x.txt""#);
        assert_eq!(r, Ok(()));
        assert_eq!(c.name, "a");
        assert_eq!(c.filename, b"C:\\dir\\x.txt");
        assert!(!f.invalid_quoting);
        // A backslash in a quoted name is invalid quoting (v3.0.19)
        let (r, c, f) = cd(r#"form-data; name="a\"b""#);
        assert_eq!(r, Ok(()));
        assert_eq!(c.name, "a\"b");
        assert!(f.invalid_quoting);
        let (r, _, f) = cd("form-data; name='a'");
        assert_eq!(r, Ok(()));
        assert!(f.invalid_quoting);
        let (r, _, f) = cd(r#"form-data; name="a"#);
        assert_eq!(r, Err(-10));
        assert!(f.invalid_quoting);
        assert_eq!(cd(r#"form-data; name="a" filename="b""#).0, Err(-12));
        assert_eq!(cd(r#"form-data; name="a"; size=3"#).0, Err(-11));
        let (r, _, f) = cd(r#"form-data; name="a"; name="b""#);
        assert_eq!(r, Err(-14));
        assert!(f.duplicate_part_header);
        assert_eq!(cd("attachment; name=a").0, Err(-1));
        assert_eq!(cd("form-data name=a").0, Err(-2));
        // A trailing `;` is accepted, but is invalid quoting (v3.0.19)
        let (r, _, f) = cd("form-data; name=a;");
        assert_eq!(r, Ok(()));
        assert!(f.invalid_quoting);
        assert_eq!(cd("form-data; name=a; ").0, Err(-3));
        let (r, c, _) = cd("form-data; name=f; filename*=UTF-8''%E2%82%AC%20rates.txt");
        assert_eq!(r, Ok(()));
        assert_eq!(
            String::from_utf8(c.filename_star).unwrap(),
            "\u{20ac} rates.txt"
        );
        assert_eq!(cd("form-data; name=f; filename*=UTF-8''a%zz").0, Err(-18));
        assert_eq!(cd("form-data; name=f; filename*=UTF-8''a b").0, Err(-19));
    }

    #[test]
    fn a_part_without_a_disposition_stops_parsing() {
        let b = body(
            &["--XyZ", "Content-Type: text/plain", "", "x", "--XyZ--", ""],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.parts.is_empty());
        assert!(mp.flags.invalid_part && mp.flags.fatal);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Part missing Content-Disposition header.")
        );
        // Parsing stopped in the part, which is not recorded (as in v3)
        assert!(mp.part_headers.is_empty());
    }

    #[test]
    fn a_duplicate_part_header_stops_parsing() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "content-disposition: form-data; name=\"b\"",
                "",
                "x",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.flags.duplicate_part_header && mp.flags.fatal && mp.flags.strict_error());
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Duplicate part header: content-disposition.")
        );
        assert!(mp.parts.is_empty());
    }

    #[test]
    fn a_line_that_looks_like_another_boundary_is_noted() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "--Other",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        // 1 for the stray line, then 2 once a delimiter follows it: most
        // likely part data
        assert_eq!(mp.flags.unmatched_boundary, 2);
        assert!(!mp.flags.strict_error());
        assert_eq!(mp.parts[0].value, b"--Other");
    }

    #[test]
    fn extra_data_after_a_boundary_stops_parsing() {
        let b = body(
            &[
                "--XyZ",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "x",
                "--XyZ junk",
                "",
            ],
            "\r\n",
        );
        let mp = parse(CT, &b);
        assert!(mp.flags.fatal);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Invalid boundary: --XyZ junk\r\n")
        );
    }

    #[test]
    fn a_quoted_or_indented_boundary_in_the_body_stops_parsing() {
        let b = body(
            &[
                "--\"XyZ\"",
                "Content-Disposition: form-data; name=\"a\"",
                "",
                "x",
                "--XyZ--",
                "",
            ],
            "\r\n",
        );
        let mp = parse("multipart/form-data; boundary=\"XyZ\"", &b);
        assert!(mp.flags.fatal && mp.flags.strict_error());
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Invalid boundary (quotes).")
        );
        let b = body(&["-- XyZ", "", "--XyZ--", ""], "\r\n");
        let mp = parse(CT, &b);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Invalid boundary (whitespace).")
        );
    }

    #[test]
    fn an_empty_body_is_not_an_error() {
        let mp = parse(CT, b"");
        assert_eq!(mp.error, None);
        assert!(!mp.flags.strict_error());
    }

    /// One part with these header lines and this content.
    fn one_part(headers: &[&str], content: &str) -> Vec<u8> {
        let mut lines = vec!["--XyZ"];
        lines.extend_from_slice(headers);
        lines.extend(["", content, "--XyZ--", ""]);
        body(&lines, "\r\n")
    }

    #[test]
    fn a_valid_body_has_no_unmatched_boundary() {
        // 0, not 2 for every delimiter after the first: a rule denying on
        // any other value would otherwise refuse every multipart body
        let mp = parse(CT, &ordinary());
        assert_eq!(mp.flags.unmatched_boundary, 0);
        // A line of part data that starts with `--` is 2: part data
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"m\""],
                "Regards,\r\n-- \r\nAlice",
            ),
        );
        assert_eq!(mp.flags.unmatched_boundary, 2);
        assert!(!mp.flags.strict_error(), "{:?}", mp.flags);
        assert_eq!(mp.parts[0].value, b"Regards,\r\n-- \r\nAlice");
        // ...but 1 before the first delimiter, where it is not part data
        let mut b = b"--Other\r\n".to_vec();
        b.extend(ordinary());
        assert_eq!(parse(CT, &b).flags.unmatched_boundary, 1);
    }

    #[test]
    fn the_boundary_inside_a_line_is_an_invalid_part() {
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"a\""],
                "x--XyZ\r\nContent-Disposition: form-data; name=\"b\"",
            ),
        );
        assert!(mp.flags.invalid_part && mp.flags.strict_error());
        assert_eq!(mp.flags.unmatched_boundary, 2);
    }

    #[test]
    fn a_repeated_file_name_stops_parsing_and_both_names_are_kept() {
        for headers in [
            &["Content-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"; filename=\"b.php\""][..],
            &[
                "Content-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"",
                "Content-Disposition: form-data; name=\"f\"; filename=\"b.php\"",
            ],
        ] {
            let mp = parse(CT, &one_part(headers, "x"));
            assert!(mp.flags.fatal && mp.flags.duplicate_part_header, "{headers:?}");
            assert!(mp.error.is_some());
            assert_eq!(mp.parts.len(), 1, "{headers:?}");
            assert_eq!(mp.parts[0].name, "f");
            assert_eq!(mp.parts[0].filenames, ["a.jpg", "b.php"]);
        }
        // An empty first value is repeated too
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"f\"; filename=\"\"; filename=\"b.php\""],
                "x",
            ),
        );
        assert!(mp.flags.duplicate_part_header);
        assert_eq!(mp.parts[0].filenames, ["b.php"]);
    }

    #[test]
    fn filename_star_alone_is_a_form_field() {
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"f\"; filename*=utf-8''a.php"],
                "x",
            ),
        );
        assert!(!mp.parts[0].is_file());
        assert_eq!(mp.filenames, [("f".into(), "a.php".into())]);
        assert!(mp.flags.invalid_part);
        assert_eq!(mp.error, None);
    }

    #[test]
    fn a_nested_multipart_part_is_flagged() {
        for ct in [
            "multipart/mixed; boundary=inner",
            "Multipart/Related",
            "\u{a0}multipart/alternative",
            "multipart",
        ] {
            let header = format!("Content-Type: {ct}");
            let mp = parse(
                CT,
                &one_part(
                    &["Content-Disposition: form-data; name=\"f\"", &header],
                    "--inner\r\nContent-Disposition: file; filename=\"a.php\"\r\n\r\nx\r\n--inner--",
                ),
            );
            assert!(mp.flags.nested_multipart && mp.flags.invalid_part, "{ct}");
            assert!(mp.flags.strict_error());
        }
        let mp = parse(
            CT,
            &one_part(
                &[
                    "Content-Disposition: form-data; name=\"f\"",
                    "Content-Type: multiparty/x",
                ],
                "x",
            ),
        );
        assert!(!mp.flags.nested_multipart);
    }

    #[test]
    fn part_header_errors_stop_parsing() {
        let long = format!("X-Long: {}", "a".repeat(MAX_HEADER));
        for (headers, error) in [
            (
                &["Content-Disposition: form-data; name=\"a\"", long.as_str()][..],
                "Multipart: Part header line over 4096 bytes long",
            ),
            (
                &["Content-Disposition: form-data; name =\"a\""],
                "Multipart: Invalid Content-Disposition header (name).",
            ),
            (
                &["Content-Disposition: form-data; filename=\"a\""],
                "Multipart: Content-Disposition header missing name field.",
            ),
            (
                &["Content-Disposition: form-data; name=\"a\"; size=1"],
                "Multipart: Invalid Content-Disposition header (-11): unknown parameter: \
                 form-data; name=\"a\"; size=1",
            ),
        ] {
            let mp = parse(CT, &one_part(headers, "x"));
            assert!(mp.flags.fatal && mp.flags.invalid_part, "{error}");
            assert_eq!(mp.error.as_deref(), Some(error));
            // Nothing read, but the file names given
            assert!(mp.parts.iter().all(|p| p.is_file() && p.value.is_empty()));
        }
    }

    #[test]
    fn a_bare_cr_in_a_part_header_is_an_invalid_part() {
        let mp = parse(
            CT,
            &one_part(
                &["Content-Disposition: form-data; name=\"a\"", "X-Y: a\rb"],
                "x",
            ),
        );
        assert!(mp.flags.invalid_part && !mp.flags.fatal);
    }

    #[test]
    fn an_unquoted_boundary_with_a_tspecial_is_invalid_quoting() {
        let mut f = MultipartFlags::default();
        assert_eq!(
            boundary("multipart/form-data; boundary=----=_Part_1", &mut f).unwrap(),
            "----=_Part_1"
        );
        assert!(f.invalid_quoting);
        let mut f = MultipartFlags::default();
        boundary("multipart/form-data; boundary=\"----=_Part_1\"", &mut f).unwrap();
        assert!(!f.invalid_quoting && f.boundary_quoted);
    }

    #[test]
    fn content_disposition_quoting_v3_0_19() {
        let flags = |s: &str| {
            let mut f = MultipartFlags::default();
            let r = content_disposition(
                s.as_bytes(),
                &mut Current::default(),
                &mut f,
                &mut Vec::new(),
                &mut (false, false),
            );
            (r, f.invalid_quoting, f.invalid_part)
        };
        // Unquoted values with characters some backends end the value at
        assert_eq!(flags("form-data; name=a{b}"), (Ok(()), true, false));
        // A filename not followed by `; `
        assert_eq!(
            flags("form-data; filename=\"b\";name=\"a\""),
            (Ok(()), true, false)
        );
        // An RFC 2047 encoded-word in a quoted name
        assert_eq!(
            flags("form-data; name=\"=?utf-8?B?YQ==?=\""),
            (Ok(()), true, false)
        );
        // `filename*` language with a quote, and a charset not allowed
        assert_eq!(
            flags("form-data; name=a; filename*=utf-8'e\"n'a"),
            (Err(-17), true, false)
        );
        assert_eq!(
            flags("form-data; name=a; filename*=utf-16''a"),
            (Ok(()), false, true)
        );
        assert_eq!(
            flags("form-data; name=a; filename*=iso-8859-1''%9f"),
            (Ok(()), false, true)
        );
        assert_eq!(
            flags("form-data; name=a; filename*=iso-8859-1''%e9"),
            (Ok(()), false, false)
        );
    }

    #[test]
    fn many_part_headers_are_checked_for_repeats() {
        let headers: Vec<String> = (0..20_000).map(|i| format!("X-H{i}: v")).collect();
        let mut lines = vec!["Content-Disposition: form-data; name=\"a\""];
        lines.extend(headers.iter().map(String::as_str));
        lines.push("x-h7: again");
        let started = std::time::Instant::now();
        let mp = parse(CT, &one_part(&lines, "x"));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(mp.flags.duplicate_part_header);
        assert_eq!(
            mp.error.as_deref(),
            Some("Multipart: Duplicate part header: x-h7.")
        );
    }

    #[test]
    fn part_header_name_copies_are_bounded() {
        // Each header line repeats the part name in MULTIPART_PART_HEADERS
        let name = "n".repeat(3000);
        let disposition = format!("Content-Disposition: form-data; name=\"{name}\"");
        let headers: Vec<String> = (0..200).map(|i| format!("X-H{i}: v")).collect();
        let mut lines = vec![disposition.as_str()];
        lines.extend(headers.iter().map(String::as_str));
        let mut b = Vec::new();
        for _ in 0..3 {
            b.extend(one_part(&lines, "x"));
            b.truncate(b.len() - "--XyZ--\r\n".len());
        }
        b.extend_from_slice(b"--XyZ--\r\n");
        let mp = parse(CT, &b);
        assert!(mp.part_headers_limit_exceeded);
        assert!(mp.part_headers.len() * name.len() <= PART_HEADERS_NAME_LIMIT);
        assert_eq!(mp.error, None);
    }
}
