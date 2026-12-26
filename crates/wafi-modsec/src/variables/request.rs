//! Request data for variable resolution.

use super::budget::ArgumentBudget;
use super::collection::{Collection, HashMapCollection};
use super::json::flatten_json_body;
use std::borrow::Cow;

/// Request data container.
#[derive(Debug, Clone, Default)]
pub struct RequestData {
    /// HTTP method.
    pub method: String,
    /// Request URI (with query string).
    pub uri: String,
    /// Raw URI.
    pub uri_raw: String,
    /// Request path (without query string).
    pub path: String,
    /// Query string.
    pub query_string: String,
    /// HTTP protocol version.
    pub protocol: String,
    /// Request headers.
    pub headers: HashMapCollection,
    /// GET arguments.
    pub args_get: HashMapCollection,
    /// POST arguments.
    pub args_post: HashMapCollection,
    /// Path arguments: the placeholders of a `@restpath` template the
    /// request's path matched (Coraza's `ARGS_PATH`). Part of `ARGS`.
    pub args_path: HashMapCollection,
    /// `GEO`: what the last `@geoLookup` found, boxed (most transactions
    /// look nothing up).
    pub geo: Option<Box<HashMapCollection>>,
    /// The uploaded files written to disk (`FILES_TMPNAMES`,
    /// `FILES_TMP_CONTENT`), when the upload directives ask for it.
    pub uploads: Option<Box<super::uploads::Uploads>>,
    /// Arguments were dropped because SecArgumentsLimit was reached
    /// (Coraza's `ARGUMENTS_LIMIT_REACHED`).
    pub arguments_limit_reached: bool,
    /// The request target is not one Go's `url.ParseRequestURI` reads, has
    /// a raw `#`, or is `scheme:rest` (Coraza's `URI_PARSE_ERROR`).
    pub uri_parse_error: bool,
    /// Cookies.
    pub cookies: HashMapCollection,
    /// The XML body flattened for `XML:` targets: element text as
    /// `xml.<path>`, attributes as `xml.<path>.@<name>`. Empty with
    /// `SecParseXmlIntoArgs OnlyArgs`, as v3 then builds no document.
    pub xml: HashMapCollection,
    /// Multipart part headers (key = part name, value = full header line),
    /// populated by the multipart body processor. Mirrors ModSecurity's
    /// `MULTIPART_PART_HEADERS` collection.
    pub multipart_part_headers: HashMapCollection,
    /// Uploaded files (key = part name, value = client-supplied filename),
    /// populated by the multipart body processor. Backs `FILES`/`FILES_NAMES`.
    pub files: HashMapCollection,
    /// Size in bytes of each uploaded file (key = part name), populated by
    /// the multipart body processor. Backs `FILES_SIZES`.
    pub files_sizes: HashMapCollection,
    /// Total size in bytes of all uploaded files. Backs `FILES_COMBINED_SIZE`.
    pub files_combined_size: u64,
    /// Name of every multipart part (key = value = part name). Backs
    /// `MULTIPART_NAME`.
    pub multipart_names: HashMapCollection,
    /// Filename of every multipart part that has one (key = part name).
    /// Backs `MULTIPART_FILENAME`.
    pub multipart_filenames: HashMapCollection,
    /// Charset of every part whose filename came from `filename*` (key =
    /// part name). Backs `MULTIPART_FILENAME_CHARSET`.
    pub multipart_filename_charsets: HashMapCollection,
    /// Language of every part whose filename came from `filename*` and
    /// gave one (key = part name). Backs `MULTIPART_FILENAME_LANGUAGE`.
    pub multipart_filename_languages: HashMapCollection,
    /// What the multipart processor's strict checks found, backing the
    /// `MULTIPART_*` flag variables; `None` when it did not run.
    pub multipart: Option<super::MultipartFlags>,
    /// A multipart part's `filename` and `filename*` differ; the
    /// transaction sets `TX:MSC_MULTIPART_FILENAME_MISMATCH` from it.
    pub multipart_filename_mismatch: bool,
    /// Identifier unique to this transaction. Backs `UNIQUE_ID`.
    pub unique_id: String,
    /// When the transaction was created. `DURATION` counts from here, on
    /// the monotonic clock so that a wall-clock step cannot skew it.
    pub(crate) started: Option<std::time::Instant>,
    /// Name of the body processor that handled the request body
    /// (`MULTIPART`, `URLENCODED`, `JSON`, or empty when none ran). Backs
    /// `REQBODY_PROCESSOR`.
    pub body_processor: String,
    /// `REQUEST_BODY` is withheld (`SecRequestBodyVariable Processor` and
    /// no URLENCODED processor or forced variable).
    pub body_variable_hidden: bool,
    /// `REQBODY_PROCESSOR` is present (empty) when no processor ran, as in
    /// ModSecurity v2 (`SecRequestBodyVariable Processor`).
    pub body_processor_empty_present: bool,
    /// Why the body processor could not process the body, if it failed.
    ///
    /// Backs `REQBODY_ERROR` (1 when set, 0 otherwise) and
    /// `REQBODY_ERROR_MSG`. CRS rule 200002 blocks on this, which only works
    /// if a failed parse is observable: a strict parser rejecting a payload
    /// that the origin application happily accepts is a bypass when it
    /// happens quietly.
    pub body_error: Option<String>,
    /// Request body.
    pub body: Vec<u8>,
    /// Phase 2 has begun: `Some(whether the body is part of FULL_REQUEST)`
    /// (it is when body access is on, as v3 keeps no body otherwise).
    pub(crate) full_request: Option<bool>,
    /// An argument of the query string or a urlencoded body has a `%` not
    /// followed by two hex digits (`URLENCODED_ERROR`).
    pub urlencoded_error: bool,
    /// Whether acquisition exceeded the configured body limit.
    pub inbound_data_error: bool,
    /// Client IP address.
    pub client_ip: String,
    /// Client port.
    pub client_port: u16,
    /// Server name.
    pub server_name: String,
    /// Local address the connection was accepted on. Backs `SERVER_ADDR`.
    pub server_addr: String,
    /// Server port.
    pub server_port: u16,
    /// `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit` and
    /// `SecArgumentSeparator`, set by the transaction before the request is
    /// read.
    pub limits: BodyLimits,
}

/// `SecArgumentsLimit`, `SecRequestBodyNoFilesLimit`,
/// `SecRequestBodyJsonDepthLimit` and `SecArgumentSeparator`, when set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyLimits {
    /// Most arguments, query and body together (v3 counts `ARGS`); the ones
    /// over it are not added.
    pub arguments: Option<usize>,
    /// Most request body bytes other than the files of a multipart body;
    /// over it the body is a request body error.
    pub no_files: Option<usize>,
    /// `SecRequestBodyJsonDepthLimit`: most nested JSON arrays and objects.
    pub json_depth: Option<usize>,
    /// `SecResponseBodyJsonDepthLimit` (Coraza): the same for a JSON
    /// response body.
    pub response_json_depth: Option<usize>,
    /// `SecArgumentSeparator`: what separates the arguments of a query
    /// string and of a urlencoded body (an ASCII byte; `&` when unset).
    pub argument_separator: Option<u8>,
}

/// Whether Coraza sets `URI_PARSE_ERROR` for the target `uri` of a request
/// with `method`: a raw `#`; for a CONNECT authority, no host or a port
/// that is not digits; otherwise a control byte, a `%` without two hex
/// digits in the path, a target that is neither origin form, `*` nor
/// absolute, or `scheme:rest` with no `/` after the colon (Go's
/// `url.ParseRequestURI`, which Coraza parses the target with).
fn uri_parse_error(uri: &str, method: &str) -> bool {
    if uri.contains('#') {
        return true;
    }
    let bytes = uri.as_bytes();
    let bad_escape = |path: &[u8]| {
        path.iter().enumerate().any(|(i, &b)| {
            b == b'%'
                && !(path.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && path.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
        })
    };
    let port_ok = |authority: &[u8]| {
        let host = authority.rsplit(|&b| b == b'@').next().unwrap_or_default();
        // `[v6]:port` or `host:port`: whatever follows the last colon after
        // any bracket must be digits.
        let after_bracket = host.iter().rposition(|&b| b == b']').map_or(0, |at| at + 1);
        match host[after_bracket..].iter().rposition(|&b| b == b':') {
            Some(colon) => host[after_bracket + colon + 1..]
                .iter()
                .all(u8::is_ascii_digit),
            None => true,
        }
    };
    if method.eq_ignore_ascii_case("CONNECT")
        && !bytes.starts_with(b"/")
        && !bytes.iter().any(|&b| b == b'/' || b == b'?')
    {
        let host = bytes.rsplit(|&b| b == b'@').next().unwrap_or_default();
        let name = host.split(|&b| b == b':').next().unwrap_or_default();
        return name.is_empty() || !port_ok(bytes) || bytes.iter().any(|&b| b < 0x21 || b == 0x7f);
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return true;
    }
    let path_of = |rest: &[u8]| -> Vec<u8> {
        rest.split(|&b| b == b'?')
            .next()
            .unwrap_or_default()
            .to_vec()
    };
    if uri == "*" {
        return false;
    }
    if bytes.starts_with(b"/") {
        return bad_escape(&path_of(bytes));
    }
    let Some(colon) = uri.find(':') else {
        return true;
    };
    let scheme = &bytes[..colon];
    let is_scheme = !scheme.is_empty()
        && scheme[0].is_ascii_alphabetic()
        && scheme[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'));
    if !is_scheme {
        return true;
    }
    let rest = &bytes[colon + 1..];
    if let Some(after) = rest.strip_prefix(b"//") {
        let end = after
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(after.len());
        return !port_ok(&after[..end]) || bad_escape(&path_of(&after[end..]));
    }
    // `scheme:/path` has a path; `scheme:rest` is opaque, flagged.
    !rest.starts_with(b"/") || bad_escape(&path_of(rest))
}

impl RequestData {
    /// Create new request data.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the URI and parse path/query string.
    ///
    /// As libmodsecurity v3's `Transaction::processURI`: `REQUEST_URI_RAW`
    /// (and `REQUEST_LINE`) keep the URI as it arrived. A fragment is dropped
    /// from everything else. `REQUEST_FILENAME` (and `REQUEST_BASENAME`) is
    /// the path before the first `?`, and `REQUEST_URI` the whole URI, both
    /// `%XX`-decoded by `uri_decode` (a `+` and an invalid escape kept);
    /// of a target that starts with a scheme, all but `REQUEST_URI_RAW`
    /// start at its path ([`origin_form`]), which is `*` for an `OPTIONS`
    /// request ([`set_method`](Self::set_method) first) that names none.
    /// `QUERY_STRING` stays raw; its arguments are form-decoded.
    pub fn set_uri(&mut self, uri: &str) {
        self.uri_raw = uri.to_string();
        self.uri_parse_error = uri_parse_error(uri, &self.method);
        // A raw `#` ends the target, as in v3: rules written for v3 match
        // the values without it. Coraza keeps the query after it instead;
        // URI_PARSE_ERROR lets a rule reject such a target either way.
        let uri = uri.split_once('#').map_or(uri, |(before, _)| before);
        let target = origin_form(uri, self.method.eq_ignore_ascii_case("OPTIONS"));
        let uri = target.as_ref();
        self.uri = uri_decode(uri);

        if let Some((path, query)) = uri.split_once('?') {
            self.path = uri_decode(path);
            self.query_string = query.to_string();
            self.parse_query_string(&self.query_string.clone());
        } else {
            self.path = uri_decode(uri);
            self.query_string.clear();
        }
    }

    /// Set the HTTP method.
    pub fn set_method(&mut self, method: &str) {
        self.method = method.to_string();
    }

    /// Set the protocol.
    pub fn set_protocol(&mut self, protocol: &str) {
        self.protocol = protocol.to_string();
    }

    /// The request line as it arrived (`REQUEST_LINE`).
    pub fn request_line(&self) -> String {
        let uri = if self.uri_raw.is_empty() {
            &self.uri
        } else {
            &self.uri_raw
        };
        format!("{} {} {}", self.method, uri, self.protocol)
    }

    /// `FULL_REQUEST`, from phase 2 on, as v3.0.19 builds it: the request
    /// line, a blank line, a `name: value` line per header, a blank line,
    /// and the body (when body access is on). Built when a rule asks, not
    /// for every request.
    pub fn full_request(&self) -> Option<String> {
        let with_body = self.full_request?;
        let mut out = self.request_line();
        out.push_str("\n\n");
        for (name, value) in self.headers.all() {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push('\n');
        }
        out.push('\n');
        if with_body {
            out.push_str(&self.body_str());
        }
        Some(out)
    }

    /// `FULL_REQUEST_LENGTH`: its length in bytes, the body counted as it
    /// arrived.
    pub fn full_request_length(&self) -> Option<usize> {
        let with_body = self.full_request?;
        let headers: usize = self
            .headers
            .all()
            .into_iter()
            .map(|(name, value)| name.len() + 2 + value.len() + 1)
            .sum();
        let body = if with_body { self.body.len() } else { 0 };
        Some(self.request_line().len() + 2 + headers + 1 + body)
    }

    /// `REMOTE_USER`: the user name of a `Basic` Authorization header, as v3
    /// reads it (the decoded credentials up to the first `:`), matching the
    /// auth scheme case-insensitively per RFC 9110 §11.1 / RFC 7617 §2.
    pub fn remote_user(&self) -> Option<String> {
        for header in self.headers.get("authorization")? {
            let trimmed = header.trim_start_matches([' ', '\t']);
            let Some((scheme, rest)) = trimmed.split_once([' ', '\t']) else {
                continue;
            };
            if !scheme.eq_ignore_ascii_case("basic") {
                continue;
            }
            let encoded = rest.trim_matches([' ', '\t']);
            if let Ok(decoded) = wafi_common::base64::decode(encoded.as_bytes()) {
                if let Some(colon) = decoded.iter().position(|&b| b == b':') {
                    return Some(crate::bytes::text_from_vec(decoded[..colon].to_vec()));
                }
            }
        }
        None
    }

    /// Add a request header. Spaces and tabs around the value are not part
    /// of it (RFC 9110 §5.5) and are dropped before it is stored or used,
    /// as v3.0.19 does.
    pub fn add_header(&mut self, name: &str, value: &str) {
        let value = value.trim_matches([' ', '\t']);
        let lower = name.to_lowercase();
        if lower == "cookie" {
            self.parse_cookie_header(value);
        }
        self.headers.add(lower, value.to_string());
    }

    /// Parse a `Cookie` request header into the cookies collection, as v3
    /// does (`Transaction::addRequestHeader`): pairs parted by `;`, the
    /// name's leading blanks dropped, the value kept as sent (a leading
    /// blank is the value's, and a rule anchored at it sees it).
    fn parse_cookie_header(&mut self, value: &str) {
        for pair in value.split(';') {
            if pair.trim().is_empty() {
                continue;
            }
            match pair.split_once('=') {
                Some((k, v)) => self.cookies.add(k.trim_start().to_string(), v.to_string()),
                // A name with no value (v3), and also a value under no name:
                // backends disagree, and some read `{{payload}}` in
                // `a=1; {{payload}}` as a value (as Coraza keeps it).
                None => {
                    self.cookies
                        .add(pair.trim_start().to_string(), String::new());
                    self.cookies.add(String::new(), pair.trim().to_string());
                }
            }
        }
    }

    /// Append to request body.
    pub fn append_body(&mut self, data: &[u8]) {
        self.body.extend_from_slice(data);
    }

    /// Whether a PHP backend reads `ARGS_POST` under its own names
    /// (`resolver::php_name`): a form, not a JSON or XML body.
    pub(crate) fn php_post_names(&self) -> bool {
        !matches!(self.body_processor.as_str(), "JSON" | "XML")
    }

    /// Get body as string.
    pub fn body_str(&self) -> String {
        // Bytes that are not UTF-8 kept as themselves (crate::bytes)
        crate::bytes::text(&self.body)
    }

    /// Get body length.
    pub fn body_length(&self) -> usize {
        self.body.len()
    }

    /// Parse query string into args_get.
    fn parse_query_string(&mut self, qs: &str) {
        self.urlencoded_error |= has_invalid_escape(qs.as_bytes());
        let mut room = self.argument_room();
        let separator = self.argument_separator();
        for pair in qs.split(separator) {
            if pair.is_empty() {
                continue;
            }
            // Past SecArgumentsLimit the rest are skipped, as in v3, and
            // ARGUMENTS_LIMIT_REACHED says so (Coraza)
            if room == 0 {
                self.arguments_limit_reached = true;
                break;
            }
            room -= 1;
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                // URL decode
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_get.add(key, value);
            } else {
                let key = form_decode(pair);
                self.args_get.add(key, String::new());
            }
        }
    }

    /// Add the path argument `key` with `value` (`@restpath`), unless it
    /// holds that value already. Path arguments have SecArgumentsLimit to
    /// themselves, as Coraza counts each source apart; one over it is
    /// dropped and sets [`arguments_limit_reached`](Self::arguments_limit_reached).
    /// Whether it was added.
    pub(crate) fn add_path_argument(&mut self, key: &str, value: &str) -> bool {
        if self.args_path.values(key).iter().any(|v| v == value) {
            return false;
        }
        if self
            .limits
            .arguments
            .is_some_and(|limit| self.args_path.count() >= limit)
        {
            self.arguments_limit_reached = true;
            return false;
        }
        self.args_path.add(key.to_owned(), value.to_owned());
        true
    }

    /// How many more arguments SecArgumentsLimit allows (v3 counts `ARGS`,
    /// the query's and the body's together).
    fn argument_separator(&self) -> char {
        char::from(self.limits.argument_separator.unwrap_or(b'&'))
    }

    fn argument_room(&self) -> usize {
        self.limits.arguments.map_or(usize::MAX, |limit| {
            limit.saturating_sub(self.args_get.count() + self.args_post.count())
        })
    }

    /// SecRequestBodyNoFilesLimit for a body all of which counts (urlencoded,
    /// JSON, XML): over it, the body is an error and is not parsed, as in v3.
    fn over_no_files_limit(&mut self) -> bool {
        if self
            .limits
            .no_files
            .is_some_and(|limit| self.body.len() > limit)
        {
            self.inbound_data_error = true;
            self.body_error = Some(NO_FILES_LIMIT_EXCEEDED.into());
            return true;
        }
        false
    }

    /// Parse a `multipart/form-data` body with libmodsecurity v3's processor
    /// (`super::multipart`).
    ///
    /// Populates `args_post` from form fields, `files` and `files_sizes` from
    /// file parts, `multipart_part_headers` with every part header line keyed
    /// by the part name (ModSecurity `MULTIPART_PART_HEADERS` semantics),
    /// `multipart_names` with the name of every part, `multipart_filenames`,
    /// `multipart_filename_charsets` and `multipart_filename_languages` from
    /// each Content-Disposition (`MULTIPART_FILENAME`,
    /// `MULTIPART_FILENAME_CHARSET`, `MULTIPART_FILENAME_LANGUAGE`),
    /// `multipart_filename_mismatch`, and
    /// `multipart` with what the strict checks found (the `MULTIPART_*`
    /// variables). An error is recorded in `body_error`, as v3 records it
    /// (`REQBODY_ERROR`); the arguments read before it are kept. Returns
    /// `false` when parsing stopped on an error.
    ///
    /// The body is split as bytes, not as text: an uploaded file is usually
    /// not valid UTF-8, and a lossy conversion would change its length,
    /// which `FILES_SIZES` and `FILES_COMBINED_SIZE` must report exactly.
    pub fn parse_multipart_body(&mut self, content_type: &str) -> bool {
        let mp = super::multipart::parse(content_type, &self.body, self.limits.no_files);
        for (name, line) in mp.part_headers {
            self.multipart_part_headers.add(name, line);
        }
        for (name, filename) in mp.filenames {
            self.multipart_filenames.add(name, filename);
        }
        for (name, charset) in mp.filename_charsets {
            self.multipart_filename_charsets.add(name, charset);
        }
        for (name, language) in mp.filename_languages {
            self.multipart_filename_languages.add(name, language);
        }
        self.multipart_filename_mismatch |= mp.filename_mismatch;
        for name in mp.names {
            self.multipart_names.add(name.clone(), name);
        }
        let mut room = self.argument_room();
        let mut arguments_skipped = false;
        let mut flags = mp.flags;
        let mut upload_error = None;
        for part in mp.parts {
            if part.is_file() {
                let size = part.value.len() as u64;
                self.files_sizes.add(part.name.clone(), size.to_string());
                self.files_combined_size += size;
                // Written to disk when the upload directives ask (v3): past
                // SecUploadFileLimit nothing more is written, an error.
                if let Some(uploads) = self.uploads.as_deref_mut() {
                    match uploads.store(&part.name, &part.value, &self.unique_id) {
                        Ok(true) => {}
                        Ok(false) => {
                            if !flags.file_limit_exceeded {
                                flags.file_limit_exceeded = true;
                                upload_error.get_or_insert_with(|| {
                                    format!(
                                        "Multipart: Upload file limit exceeded {}. Use \
                                         SecUploadFileLimit to change the limit.",
                                        uploads.count()
                                    )
                                });
                            }
                        }
                        Err(e) => {
                            upload_error.get_or_insert(e);
                        }
                    }
                }
                for filename in part.filenames {
                    self.files.add(part.name.clone(), filename);
                }
            } else if room == 0 {
                // Over SecArgumentsLimit: skipped, the others still tried,
                // and the skip reported (v3.0.19, GHSA-44gg-v9jw-j7ch)
                arguments_skipped = true;
            } else {
                room -= 1;
                self.args_post
                    .add(part.name, crate::bytes::text_from_vec(part.value));
            }
        }
        self.body_processor = "MULTIPART".to_string();
        if let Some(e) = mp.error {
            self.body_error
                .get_or_insert_with(|| format!("Multipart parsing error: {e}"));
        } else if mp.part_headers_limit_exceeded
            || self
                .limits
                .no_files
                .is_some_and(|limit| mp.no_files_length > limit)
        {
            // As v3.0.19 reports them (`Transaction::processRequestBody`)
            self.inbound_data_error = true;
            self.body_error
                .get_or_insert_with(|| NO_FILES_LIMIT_EXCEEDED.into());
        } else if arguments_skipped {
            self.body_error
                .get_or_insert_with(|| "SecArgumentsLimit exceeded".into());
        }
        self.arguments_limit_reached |= arguments_skipped;
        if let Some(e) = upload_error {
            self.body_error.get_or_insert(e);
        }
        let parsed = !flags.fatal;
        self.multipart = Some(flags);
        parsed
    }

    /// Parse form body into args_post.
    pub fn parse_form_body(&mut self) {
        // The transaction also reads bodies of no known type this way; v3
        // applies the limit to urlencoded ones only.
        let urlencoded = self.headers.get("content-type").is_some_and(|v| {
            v.first()
                .is_some_and(|ct| crate::engine::transaction::is_urlencoded_content_type(ct))
        });
        self.parse_form_body_with_limit(urlencoded);
    }

    pub(crate) fn parse_form_body_with_limit(&mut self, enforce_no_files_limit: bool) {
        if enforce_no_files_limit && self.over_no_files_limit() {
            return;
        }
        self.urlencoded_error |= has_invalid_escape(&self.body);
        let body_str = self.body_str();
        let mut room = self.argument_room();
        let separator = self.argument_separator();
        for pair in body_str.split(separator) {
            if pair.is_empty() {
                continue;
            }
            // Over SecArgumentsLimit the rest are not inspected: an error
            // of the body, which CRS rule 200002 rejects (as Coraza; v3
            // drops them unreported)
            if room == 0 {
                self.arguments_limit_reached = true;
                self.body_error
                    .get_or_insert_with(|| "URLENCODED: SecArgumentsLimit exceeded".into());
                break;
            }
            room -= 1;
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_post.add(key, value);
            } else {
                // A parameter with no `=` is a name with an empty value, which
                // is how application frameworks parse it. Dropping it here was
                // a bypass: percent-encoding the `=` leaves a body with no
                // literal separator, so the whole body became invisible to
                // ARGS and ARGS_NAMES while the origin still saw a parameter.
                // The query-string parser has always handled this shape.
                self.args_post.add(form_decode(pair), String::new());
            }
        }
    }

    /// Parse a JSON body into `args_post`, mirroring ModSecurity's JSON
    /// request body processor.
    ///
    /// Every scalar in the document becomes one argument named by its path,
    /// prefixed with `json.` and joined with `.`, with array indices as path
    /// segments — the naming libmodsecurity uses, so CRS exclusions written as
    /// `ARGS:json.user.name` keep working:
    ///
    /// ```text
    /// {"user": {"name": "bob"}, "tags": ["a", "b"]}
    ///   -> json.user.name = bob
    ///      json.tags.0    = a
    ///      json.tags.1    = b
    /// ```
    ///
    /// Returns `Ok(())` on success, or the reason the body could not be
    /// processed. The caller must surface that reason rather than treating it
    /// as an empty body: a strict parser rejecting a payload that the origin
    /// application accepts is a bypass if it happens quietly.
    pub fn parse_json_body(&mut self, v2_names: bool) -> Result<(), String> {
        self.body_processor = "JSON".to_string();

        // Validate HTTP `Content-Type` syntax and `charset` parameter before
        // parsing so non-UTF-8 charsets (e.g. `charset=utf-7`), comma-folded
        // headers, duplicate headers, and parameter smuggling fail closed via
        // `REQBODY_ERROR` while still populating `ARGS_POST` for defense in
        // depth.
        let mut ct_count = 0usize;
        let mut ct_err: Option<String> = None;
        for ct in self.headers.values("content-type") {
            ct_count += 1;
            if ct_count > 1 || validate_content_type_charset(ct, true).is_err() {
                let msg = format!("JSON parsing error: {}", JSON_ENCODING_REFUSED);
                self.body_error = Some(msg.clone());
                ct_err = Some(msg);
                break;
            }
        }

        // A body that is empty or only whitespace has nothing to inspect, and
        // is not a parse failure. Clients legitimately send an empty body with
        // `Content-Type: application/json` on POST and DELETE; reporting that
        // as an error would make CRS rule 200002 block them.
        if self.body.iter().all(|b| b.is_ascii_whitespace()) {
            return match ct_err {
                Some(msg) => Err(msg),
                None => Ok(()),
            };
        }
        if self.over_no_files_limit() {
            return Err(NO_FILES_LIMIT_EXCEEDED.into());
        }

        // Arguments are added while the body is parsed, so a body that turns
        // out to be malformed, such as one cut short by `ProcessPartial`,
        // keeps what came before the error (see `super::json`).
        let room = self.argument_room();
        if let Err(msg) = flatten_json_body(
            &self.body,
            &mut self.args_post,
            v2_names,
            room,
            self.limits.json_depth,
        ) {
            self.arguments_limit_reached |= msg.contains("SecArgumentsLimit exceeded");
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        if let Some(msg) = ct_err {
            return Err(msg);
        }
        Ok(())
    }

    /// Parse an XML body.
    ///
    /// ModSecurity exposes XML through an XPath-selected `XML:` variable. That
    /// needs an XPath engine, which this does not have, so each text node and
    /// attribute is kept in `xml`, named by its element path, prefixed `xml.`,
    /// and `XML:/*` and `XML://@*` are answered from it:
    ///
    /// ```text
    /// <order><item id="7">widget</item></order>
    ///   -> xml.order.item      = widget
    ///      xml.order.item.@id  = 7
    /// ```
    ///
    /// `mode` is `SecParseXmlIntoArgs`. With `On` or `OnlyArgs`, each leaf
    /// element (one with no child element) is also an argument in `ARGS`, as
    /// v3's SAX handler adds it (`MSCSAXHandler`, `request_body_processor/xml.cc`):
    /// named by the local names of its path under the pseudo root `xml`, its
    /// value the element's text as written, whitespace and an empty element
    /// included, attributes not at all. `OnlyArgs` leaves `xml` empty. With
    /// `Off`, v3's default, the document is not in `ARGS`.
    ///
    /// ```text
    /// <order><item id="7">widget</item></order>
    ///   -> ARGS:xml.order.item = widget
    /// ```
    ///
    /// The whole document's text is also available as `REQUEST_BODY`.
    ///
    /// As in v3.0.19 (`request_body_processor/xml.cc`), a body is refused,
    /// before anything in it is extracted, when its DOCTYPE has an internal
    /// subset (whose entity and attribute-list declarations a backend's
    /// parser applies and this one does not), when it declares an XML
    /// version other than 1.0 (1.1 reads U+0085 and U+2028 as white space),
    /// and when it is not in an ASCII-compatible encoding (KOI-7, ISO 646,
    /// EBCDIC, UTF-7, Shift_JIS, ... turn ASCII bytes into other letters).
    /// UTF-16 and UCS-4, which v3 decodes, are refused too: this parser
    /// reads UTF-8 only.
    pub fn parse_xml_body(&mut self, mode: crate::parser::XmlArgsMode) -> Result<(), String> {
        use crate::xml::{Event, Reader, ValueError};

        self.body_processor = "XML".to_string();

        // The body is refused before anything is extracted.
        macro_rules! refuse {
            ($msg:expr) => {{
                let msg = format!("XML parsing error: {}", $msg);
                self.body_error = Some(msg.clone());
                return Err(msg);
            }};
        }

        // Validate every HTTP `Content-Type` `charset` parameter with an RFC 9110
        // quote-aware parser before touching the body (rejecting non-ASCII
        // encodings, duplicate `Content-Type` headers, unquoted commas,
        // duplicate `charset` params, malformed quoting, RFC 2231 `charset*`,
        // and quoted-semicolon `charset` smuggling).
        let mut ct_count = 0usize;
        for ct in self.headers.values("content-type") {
            ct_count += 1;
            if ct_count > 1 || validate_content_type_charset(ct, false).is_err() {
                refuse!(XML_ENCODING_REFUSED);
            }
        }

        // Strip a single optional leading UTF-8 BOM (XML 1.0 §4.3.3).
        let bom_offset = if self.body.starts_with(b"\xEF\xBB\xBF") {
            3
        } else {
            0
        };

        if self.body[bom_offset..]
            .iter()
            .all(|b| b.is_ascii_whitespace())
        {
            return Ok(());
        }
        if self.over_no_files_limit() {
            return Err(NO_FILES_LIMIT_EXCEEDED.into());
        }
        // SecArgumentsLimit counts ARGS; the `xml` collection is not ARGS
        let mut room = self.argument_room();

        let body = &self.body[bom_offset..];
        if xml_body_encoding(body) != XmlEncoding::Ascii {
            refuse!(XML_ENCODING_REFUSED);
        }
        // An encoding or version refusal found in the XML declaration waits
        // for the DOCTYPE, whose internal subset is reported first, as v3
        // reports it.
        let mut refusal: Option<&str> = None;

        // `<item/>` arrives as an opening and a closing tag, so that it is
        // closed like any other element; end tags are checked against it.
        let mut reader = Reader::new(body);

        let into_xml = mode != crate::parser::XmlArgsMode::OnlyArgs;
        let into_args = mode != crate::parser::XmlArgsMode::Off;

        let mut path: Vec<String> = Vec::new();
        // The local names of `path`, for the argument names.
        let mut local_path: Vec<String> = Vec::new();
        // Whether each open element has a child element so far.
        let mut has_child: Vec<bool> = Vec::new();
        // Whether the single XML 1.0 document root element has been opened.
        let mut seen_root = false;
        // Text arrives in fragments, split around entity references. Buffering
        // per element and flushing on the closing tag keeps a value whole: a
        // payload written as `UNION&#32;SELECT` would otherwise be split into
        // pieces small enough for every rule to miss.
        let mut text: Vec<String> = Vec::new();
        // What the body may build, by bytes of names and values, as in
        // v3.0.19 (super::budget): each name repeats the element names of
        // its ancestors. ARGS as in v3; the `xml` collection, which v3 does
        // not build, has a budget of its own.
        let mut xml_budget = ArgumentBudget::new(self.body.len());
        let mut args_budget = ArgumentBudget::new(self.body.len());
        let mut unresolved_entity: Option<String> = None;

        macro_rules! cap {
            ($into:ident, $budget:ident, $name:expr, $value:expr) => {{
                let (name, value) = ($name, $value);
                if !$budget.charge(name.len(), value.len()) {
                    let msg = format!("XML parsing error: XML: {}", $budget.message());
                    self.body_error = Some(msg.clone());
                    return Err(msg);
                }
                self.$into.add(name, value);
            }};
        }

        // The body is not well-formed XML, which libxml2 would not read.
        macro_rules! parse_error {
            ($error:expr) => {{
                let msg = format!(
                    "XML parsing error: XML: Failed to parse document ({}).",
                    $error
                );
                self.body_error = Some(msg.clone());
                return Err(msg);
            }};
        }

        loop {
            let event = reader.next_event();
            match &event {
                Ok(Event::Decl { .. } | Event::DocType(_) | Event::Comment | Event::Pi) => {}
                Ok(Event::Text(t)) if path.is_empty() && t.iter().all(u8::is_ascii_whitespace) => {}
                _ => {
                    if let Some(refusal) = refusal {
                        refuse!(refusal);
                    }
                }
            }
            match event {
                Ok(Event::Decl { version, encoding }) => {
                    if encoding.is_some_and(|e| xml_encoding_name(e) != XmlEncoding::Ascii) {
                        refusal = Some(XML_ENCODING_REFUSED);
                    }
                    if version != Some(b"1.0") {
                        refusal.get_or_insert(XML_VERSION_REFUSED);
                    }
                }
                Ok(Event::DocType(doctype)) => {
                    if has_internal_subset(doctype) {
                        refuse!(XML_INTERNAL_SUBSET);
                    }
                }
                Ok(Event::Start(e)) => {
                    if path.is_empty() {
                        if seen_root {
                            parse_error!("extra content at the end of the document");
                        }
                        seen_root = true;
                    }
                    if path.len() >= MAX_XML_DEPTH {
                        let msg = format!(
                            "XML parsing error: XML: Failed to parse document (more than \
                             {MAX_XML_DEPTH} levels of nesting)."
                        );
                        self.body_error = Some(msg.clone());
                        return Err(msg);
                    }
                    path.push(decode_name(e.name()));
                    local_path.push(decode_name(e.local_name()));
                    if let Some(parent) = has_child.last_mut() {
                        *parent = true;
                    }
                    has_child.push(false);
                    text.push(String::new());

                    // An attribute that is not well-formed (a value without
                    // quotes, no value, a repeated name) makes a document
                    // libxml2 does not read, so it is a body error rather
                    // than an attribute to skip.
                    for attr in e.attributes() {
                        let attr = match attr {
                            Ok(attr) => attr,
                            Err(error) => parse_error!(error),
                        };
                        let attr_name = decode_name(attr.key);
                        // Validate and normalize every attribute — including
                        // namespace declarations — before deciding whether to
                        // insert into `xml`, so malformed or unresolved entity
                        // references inside `xmlns` attributes cannot bypass
                        // REQBODY_ERROR. For permitted non-UTF-8 single-byte
                        // encodings (e.g. ISO-8859-1), normalize via stand-in
                        // text consistently with `Event::Text`.
                        let value = match attr.normalized_value() {
                            // The document's own text (crate::bytes)
                            Ok(value) => crate::bytes::text_str(&value).into_owned(),
                            Err(ValueError::NotUtf8) => {
                                let standin = crate::bytes::text_cow(attr.value);
                                match crate::xml::normalize_attr_str(&standin) {
                                    Ok(v) => v.into_owned(),
                                    Err(ValueError::UnknownEntity(name)) => {
                                        unresolved_entity.get_or_insert(name);
                                        standin.into_owned()
                                    }
                                    Err(error) => parse_error!(format!("{error:?}")),
                                }
                            }
                            // A custom entity, as in text below: not
                            // expanded, and reported; the value is
                            // inspected as written. Dropping the value
                            // hid it from every rule.
                            Err(ValueError::UnknownEntity(name)) => {
                                unresolved_entity.get_or_insert(name);
                                crate::bytes::text(attr.value)
                            }
                            Err(error) => parse_error!(format!("{error:?}")),
                        };
                        // A namespace declaration (`xmlns`, `xmlns:p`) is
                        // document structure, not data (Namespaces in XML
                        // 1.0, section 3). Flattening it put `xmlns` into
                        // ARGS_NAMES, which CRS 941130 reads as an XSS
                        // attribute vector, blocking any namespaced document.
                        // The declaration stays visible in REQUEST_BODY.
                        if is_namespace_declaration(&attr_name) {
                            continue;
                        }
                        if into_xml {
                            let name = format!("xml.{}.@{}", path.join("."), attr_name);
                            cap!(xml, xml_budget, name, value);
                        }
                    }
                }
                Ok(Event::End(_)) => {
                    if let Some(collected) = text.pop() {
                        let trimmed = collected.trim();
                        if into_xml && !trimmed.is_empty() && !path.is_empty() {
                            let name = format!("xml.{}", path.join("."));
                            cap!(xml, xml_budget, name, trimmed.to_string());
                        }
                        if into_args && has_child.last() == Some(&false) {
                            // Over SecArgumentsLimit the parse stops, an
                            // error, as v3's SAX handler stops it
                            if room == 0 {
                                self.arguments_limit_reached = true;
                                let msg = "XML parsing error: XML: SecArgumentsLimit exceeded";
                                self.body_error = Some(msg.into());
                                return Err(msg.into());
                            }
                            room -= 1;
                            let name = format!("xml.{}", local_path.join("."));
                            cap!(args_post, args_budget, name, collected);
                        }
                    }
                    path.pop();
                    local_path.pop();
                    has_child.pop();
                }
                Ok(Event::Text(e)) => {
                    if let Some(current) = text.last_mut() {
                        match std::str::from_utf8(e) {
                            Ok(t) => current.push_str(&crate::bytes::text_str(t)),
                            // Preserve non-UTF-8 bytes (e.g. ISO-8859-1 /
                            // Windows-1252 declared in the XML prolog) using
                            // stand-in characters rather than silently dropping
                            // the text node from XML:/* and ARGS.
                            Err(_) => current.push_str(&crate::bytes::text_cow(e)),
                        }
                    } else if !e.iter().all(u8::is_ascii_whitespace) {
                        parse_error!("character data outside root element");
                    }
                }
                Ok(Event::CData(e)) => {
                    // CDATA is text that is deliberately not markup, and a
                    // classic place to hide a payload.
                    if let Some(current) = text.last_mut() {
                        current.push_str(&crate::bytes::text_cow(e));
                    } else {
                        parse_error!("CDATA section outside root element");
                    }
                }
                Ok(Event::Ref(e)) => {
                    if text.is_empty() {
                        parse_error!("entity reference outside root element");
                    }
                    let name = String::from_utf8_lossy(e).into_owned();
                    match resolve_entity(&name) {
                        Some(resolved) => {
                            if let Some(current) = text.last_mut() {
                                current.push_str(&crate::bytes::text_str(&resolved));
                            }
                        }
                        None => {
                            // A custom entity. Expanding it is how XXE and
                            // billion-laughs work, so this deliberately does
                            // not. But the origin application may expand it,
                            // and content this engine cannot see is content it
                            // cannot inspect -- so say so rather than treat
                            // the document as fully examined.
                            unresolved_entity.get_or_insert(name);
                        }
                    }
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => parse_error!(e),
            }
        }

        // Elements left open at end of input mean the document was cut short.
        // The reader reports EOF rather than an error for this, so a truncated
        // body would otherwise look like a complete one that simply had less
        // in it.
        if !path.is_empty() {
            let msg = format!(
                "XML parsing error: XML: Failed to parse document (it ends with {} \
                 element(s) still open).",
                path.len()
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        if !seen_root {
            parse_error!("document contains no root element");
        }

        // A custom entity is not expanded (expanding one is how XXE and
        // entity-expansion attacks work), so content it carries was not
        // inspected. v3.0.19's message (with SecParseXmlIntoArgs On or
        // OnlyArgs; with Off, v3 drops the text silently).
        if let Some(name) = unresolved_entity {
            let msg = format!(
                "XML parsing error: XML: Unresolved entity reference '{name}' in document for ARGS."
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        Ok(())
    }

    /// Get all arguments (GET + POST combined).
    pub fn all_args(&self) -> Vec<(&str, &str)> {
        let mut all = self.args_get.all();
        all.extend(self.args_post.all());
        all
    }
}

/// v3's message for a body over SecRequestBodyNoFilesLimit.
const NO_FILES_LIMIT_EXCEEDED: &str =
    "Request body excluding files is bigger than the maximum expected.";

/// v3.0.19's `kInternalSubsetError`.
const XML_INTERNAL_SUBSET: &str = "XML: DTD internal subset is not allowed.";
const XML_ENCODING_REFUSED: &str = "XML: Unsupported character encoding.";
const JSON_ENCODING_REFUSED: &str =
    "JSON: Unsupported character encoding or malformed Content-Type.";
const XML_VERSION_REFUSED: &str = "XML: Unsupported XML version (only 1.0 is accepted).";

/// Validate `charset` parameters in an HTTP `Content-Type` header using an
/// RFC 9110 quote-aware parameter scanner.
/// RFC 9110 §5.6.2 `token` check (`1*tchar`).
fn is_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Validate an RFC 9110 `quoted-string` parameter value and return its
/// unescaped inner text; returns `Err(())` on unclosed quotes, dangling
/// escapes, or stray unescaped quotes.
fn parse_rfc9110_quoted_string(v: &str) -> Result<String, ()> {
    if v.len() < 2 || !v.starts_with('"') || !v.ends_with('"') {
        return Err(());
    }
    let inner = &v[1..v.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut esc = false;
    for ch in inner.chars() {
        if esc {
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            return Err(());
        } else {
            out.push(ch);
        }
    }
    if esc {
        return Err(());
    }
    Ok(out)
}

/// Check whether an encoding name denotes UTF-8 or US-ASCII (RFC 8259 §8.1).
fn is_json_utf8_charset(name: &str) -> bool {
    let mut upper = [0u8; 32];
    let mut n = 0usize;
    for &b in name.as_bytes() {
        if b.is_ascii_alphanumeric() {
            if n == upper.len() {
                return false;
            }
            upper[n] = b.to_ascii_uppercase();
            n += 1;
        }
    }
    matches!(
        std::str::from_utf8(&upper[..n]).ok(),
        Some("UTF8" | "USASCII" | "ASCII")
    )
}

///
/// Rejects:
/// - unquoted commas (RFC 9110 §5.3 header folding),
/// - malformed media type (quotes, comments, semicolons, or invalid RFC 9110
///   `token/token` syntax before the first `;`),
/// - unclosed quoted strings, trailing backslash escapes, non-token parameter
///   names, non-token unquoted parameter values (RFC 9110 §5.6.6), or missing
///   `=`,
/// - RFC 2231/5987 extended `charset*` parameters (`charset*`, `charset*0`, ...),
/// - any parameter segment containing both `;` and `charset` (before OR after
///   quoted-string unescaping, defeating quoted-pair smuggling like `c\harset`),
/// - duplicate `charset` parameters,
/// - empty or non-token `charset` values,
/// - any `charset` outside the allowlist (UTF-8/ASCII for JSON; ASCII-compatible
///   XML encodings for XML).
fn validate_content_type_charset(content_type: &str, json_only: bool) -> Result<(), ()> {
    let bytes = content_type.as_bytes();
    let mut segments: Vec<&str> = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut seg_start = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b',' => return Err(()),
            b';' => {
                segments.push(&content_type[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err(());
    }
    segments.push(&content_type[seg_start..]);

    // Validate media type (`segments[0]`) so quotes or comments before the
    // first `;` (e.g. `application/xml ";charset=utf-7;"` or
    // `application/xml(x); charset=utf-7`) cannot hide parameters.
    let media_type = segments[0].trim();
    let Some((mt, mst)) = media_type.split_once('/') else {
        return Err(());
    };
    if !is_rfc9110_token(mt) || !is_rfc9110_token(mst) {
        return Err(());
    }

    let mut seen_charset = false;
    for raw_param in segments.into_iter().skip(1) {
        let param = raw_param.trim();
        if param.is_empty() {
            continue;
        }
        if param.contains(';') && param.to_ascii_lowercase().contains("charset") {
            return Err(());
        }
        let Some((raw_k, raw_v)) = param.split_once('=') else {
            return Err(());
        };
        let k = raw_k.trim();
        let v = raw_v.trim();
        if !is_rfc9110_token(k) {
            return Err(());
        }
        let decoded = if v.starts_with('"') {
            parse_rfc9110_quoted_string(v)?
        } else {
            if !is_rfc9110_token(v) {
                return Err(());
            }
            v.to_string()
        };
        // Reject RFC 2231 / RFC 5987 extended `charset*` parameters.
        if k.len() > 7 && k[..8].eq_ignore_ascii_case("charset*") {
            return Err(());
        }
        // Reject quoted-semicolon `charset` smuggling AFTER quoted-pair
        // unescaping too (e.g. `x="a; c\harset=utf-7"`).
        if (param.contains(';') || decoded.contains(';'))
            && (param.to_ascii_lowercase().contains("charset")
                || decoded.to_ascii_lowercase().contains("charset"))
        {
            return Err(());
        }
        if !k.eq_ignore_ascii_case("charset") {
            continue;
        }
        if seen_charset {
            return Err(());
        }
        seen_charset = true;

        let charset = decoded.trim();
        if charset.is_empty()
            || !charset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'+'))
        {
            return Err(());
        }
        let allowed = if json_only {
            is_json_utf8_charset(charset)
        } else {
            xml_encoding_name(charset.as_bytes()) == XmlEncoding::Ascii
        };
        if !allowed {
            return Err(());
        }
    }
    Ok(())
}

/// The encoding families v3.0.19 tells apart (`EncodingFamily`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlEncoding {
    Refused,
    Ascii,
    Utf16,
    Ucs4,
}

/// The family of an encoding name (v3.0.19's `encodingFamily`): compared
/// upper case and without punctuation, so `utf-8`, `UTF8` and `Utf_8` are
/// one name.
fn xml_encoding_name(name: &[u8]) -> XmlEncoding {
    const ASCII: &[&str] = &[
        "UTF8",
        "USASCII",
        "ASCII",
        "ISOLATIN1",
        "LATIN1",
        "LATIN2",
        "LATIN3",
        "LATIN4",
        "LATIN5",
        "LATIN6",
        "LATIN7",
        "LATIN8",
        "LATIN9",
        "LATIN10",
        "ISO88591",
        "ISO88592",
        "ISO88593",
        "ISO88594",
        "ISO88595",
        "ISO88596",
        "ISO88597",
        "ISO88598",
        "ISO88599",
        "ISO885910",
        "ISO885911",
        "ISO885913",
        "ISO885914",
        "ISO885915",
        "ISO885916",
        "WINDOWS1250",
        "WINDOWS1251",
        "WINDOWS1252",
        "WINDOWS1253",
        "WINDOWS1254",
        "WINDOWS1255",
        "WINDOWS1256",
        "WINDOWS1257",
        "WINDOWS1258",
        "WINDOWS874",
        "CP1250",
        "CP1251",
        "CP1252",
        "CP1253",
        "CP1254",
        "CP1255",
        "CP1256",
        "CP1257",
        "CP1258",
        "CP874",
        "KOI8R",
        "KOI8U",
        "TIS620",
        // multi-byte, but every byte of a multi-byte character is 0x80 or more
        "EUCJP",
        "EUCKR",
        "EUCCN",
        "GB2312",
    ];
    const UTF16: &[&str] = &[
        "UTF16",
        "UTF16LE",
        "UTF16BE",
        "UCS2",
        "UCS2LE",
        "UCS2BE",
        "ISO10646UCS2",
    ];
    const UCS4: &[&str] = &[
        "UCS4",
        "UCS4LE",
        "UCS4BE",
        "ISO10646UCS4",
        "UTF32",
        "UTF32LE",
        "UTF32BE",
    ];
    let name: String = name
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase() as char)
        .collect();
    if name.len() > 31 {
        XmlEncoding::Refused
    } else if ASCII.contains(&name.as_str()) {
        XmlEncoding::Ascii
    } else if UTF16.contains(&name.as_str()) {
        XmlEncoding::Utf16
    } else if UCS4.contains(&name.as_str()) {
        XmlEncoding::Ucs4
    } else {
        XmlEncoding::Refused
    }
}

/// The family the first bytes of a body show, as libxml2's
/// `xmlDetectCharEncoding` reads them: `<?` in UTF-16 or UCS-4, or their
/// byte order mark; `<?xm` in EBCDIC is refused; anything else is read as
/// ASCII-compatible.
fn xml_body_encoding(body: &[u8]) -> XmlEncoding {
    match body {
        [0, 0, 0, 0x3c, ..] | [0x3c, 0, 0, 0, ..] | [0, 0, 0x3c, 0, ..] | [0, 0x3c, 0, 0, ..] => {
            XmlEncoding::Ucs4
        }
        [0x4c, 0x6f, 0xa7, 0x94, ..] => XmlEncoding::Refused,
        [0, 0x3c, 0, 0x3f, ..] | [0x3c, 0, 0x3f, 0, ..] | [0xfe, 0xff, ..] | [0xff, 0xfe, ..] => {
            XmlEncoding::Utf16
        }
        _ => XmlEncoding::Ascii,
    }
}

/// Whether a DOCTYPE (its text after `<!DOCTYPE`) has an internal subset:
/// a `[` outside the quoted literals of its external identifier.
fn has_internal_subset(doctype: &[u8]) -> bool {
    let mut quote = None;
    for &c in doctype {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None if c == b'[' => return true,
            None => {}
        }
    }
    false
}

/// Deepest element nesting the XML processor will descend.
///
/// The reader (crate::xml) does not recurse, so this bounds work and
/// argument-name length rather than stack depth.
const MAX_XML_DEPTH: usize = 64;

/// Resolve an entity reference this engine is willing to expand.
///
/// The five predefined XML entities and numeric character references only.
/// Custom entities declared in an internal DTD subset are deliberately not
/// resolved: expanding those is precisely the mechanism behind XXE and
/// billion-laughs, and no amount of care makes expanding attacker-supplied
/// entity definitions safe.
fn resolve_entity(name: &str) -> Option<String> {
    if let Some(predefined) = crate::xml::predefined(name) {
        return Some(predefined.to_string());
    }
    // Numeric character references, as XML 1.0 writes them (CharRef):
    // `&#65;` and `&#x41;`, digits only (no sign, which libxml2 refuses;
    // `&#X41;` is not XML), to characters XML allows (not `&#0;`).
    crate::xml::character(name).map(|c| c.to_string())
}

/// Element and attribute names are ASCII in practice; a malformed name is kept
/// (its bytes that are not UTF-8 as themselves, crate::bytes) rather than
/// rejecting a document over it when the payload is elsewhere.
fn decode_name(raw: &[u8]) -> String {
    crate::bytes::text(raw)
}

/// Whether an attribute's qualified name declares a namespace: `xmlns` itself
/// or an `xmlns:<prefix>`.
fn is_namespace_declaration(name: &str) -> bool {
    name == "xmlns" || name.starts_with("xmlns:")
}

/// libmodsecurity v3's `utils::uri_decode`: each `%XX` decoded to its byte,
/// anything else (a `+`, an invalid or truncated escape) kept. Decoded bytes
/// that are not UTF-8 are kept as themselves (crate::bytes).
fn uri_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    // The request's bytes (crate::bytes)
    let raw = crate::bytes::request_bytes(s);
    let b = &*raw;
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    crate::bytes::text_from_vec(out)
}

/// The path and query of a request target that starts with a scheme
/// (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`, in any case): after
/// `scheme://authority`, with a `/` for an empty path, or after `scheme:`
/// that a `/`, a `?` or nothing follows; the empty path of `scheme://host`
/// is `*` for an `OPTIONS` request (`asterisk`). Any other target is kept as
/// sent:
/// an origin form, `*`, an authority form (`host:443`), `http:admin`, or a
/// "scheme" that is not one (`1http:`, `ht_tp:`, `:`).
fn origin_form(target: &str, asterisk: bool) -> Cow<'_, str> {
    let scheme_len = target
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
        .unwrap_or(target.len());
    if scheme_len == 0
        || !target.as_bytes()[0].is_ascii_alphabetic()
        || target.as_bytes().get(scheme_len) != Some(&b':')
    {
        return Cow::Borrowed(target);
    }
    let rest = &target[scheme_len + 1..];
    if let Some(authority) = rest.strip_prefix("//") {
        let empty_path = if asterisk { "*" } else { "/" };
        return match authority.find(['/', '?']) {
            Some(end) if authority.as_bytes()[end] == b'/' => Cow::Borrowed(&authority[end..]),
            Some(end) => Cow::Owned(format!("{empty_path}{}", &authority[end..])),
            None => Cow::Borrowed(empty_path),
        };
    }
    match rest.bytes().next() {
        None | Some(b'/' | b'?') => Cow::Borrowed(rest),
        Some(_) => Cow::Borrowed(target),
    }
}

/// Decode one component of `application/x-www-form-urlencoded` input.
///
/// In that encoding `+` denotes a space -- it is what a browser emits for a
/// space in a submitted form -- so decoding only percent-escapes leaves the
/// argument holding a literal `+` where the origin application will see a
/// space. Any rule matching a payload that contains whitespace then misses,
/// which is a bypass rather than a coverage gap: the same request reaches the
/// application as spaces either way.
///
/// The `+` substitution happens *before* percent-decoding, so a plus that was
/// genuinely sent as `%2B` survives as a plus instead of becoming a space.
/// Whether `text` has a `%` not followed by two hex digits: what v3 counts
/// as invalid in an argument (`urldecode_nonstrict_inplace`) and reports as
/// `URLENCODED_ERROR`. The separators (`&`, `=`) are not hex digits, so
/// checking the whole text is checking each argument.
fn has_invalid_escape(text: &[u8]) -> bool {
    let mut rest = text;
    while let Some(at) = rest.iter().position(|&b| b == b'%') {
        let hex = rest.get(at + 1..at + 3);
        if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
            return true;
        }
        rest = &rest[at + 3..];
    }
    false
}

fn form_decode(component: &str) -> String {
    let plus_decoded: Cow<'_, str> = if component.as_bytes().contains(&b'+') {
        Cow::Owned(component.replace('+', " "))
    } else {
        Cow::Borrowed(component)
    };
    // Decoded on the request's bytes, and bytes that are not UTF-8 kept as
    // themselves (crate::bytes)
    let raw = crate::bytes::request_bytes(&plus_decoded);
    crate::bytes::text_from_vec(wafi_common::percent::decode(&raw).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cookie_header() {
        let mut req = RequestData::new();
        req.add_header("Cookie", "session=abc123; theme=dark; bare");
        assert_eq!(req.cookies.get("session"), Some(vec!["abc123"]));
        assert_eq!(req.cookies.get("theme"), Some(vec!["dark"]));
        assert_eq!(req.cookies.get("bare"), Some(vec![""]));
    }

    #[test]
    fn test_parse_multipart_body_fields_and_headers() {
        let mut req = RequestData::new();
        let body = "--XyZ\r\n\
                    Content-Disposition: form-data; name=\"field1\"\r\n\
                    \r\n\
                    value1\r\n\
                    --XyZ\r\n\
                    Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    file contents\r\n\
                    --XyZ--\r\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=XyZ"));

        // Form field lands in ARGS_POST.
        assert_eq!(req.args_post.get("field1"), Some(vec!["value1"]));
        // File part does NOT land in ARGS_POST but in FILES.
        assert_eq!(req.args_post.get("upload"), None);
        assert_eq!(req.files.get("upload"), Some(vec!["a.txt"]));

        // Every part header line is recorded under the part name.
        let field1_headers = req.multipart_part_headers.get("field1").unwrap();
        assert_eq!(
            field1_headers,
            vec!["Content-Disposition: form-data; name=\"field1\""]
        );
        let upload_headers = req.multipart_part_headers.get("upload").unwrap();
        assert!(upload_headers.contains(&"Content-Type: text/plain"));
        assert_eq!(req.body_processor, "MULTIPART");
    }

    #[test]
    fn test_parse_multipart_body_quoted_boundary_and_lf_only() {
        let mut req = RequestData::new();
        let body = "--b1\nContent-Disposition: form-data; name=\"k\"\n\nv\n--b1--\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=\"b1\""));
        assert_eq!(req.args_post.get("k"), Some(vec!["v"]));
        let flags = req.multipart.as_ref().unwrap();
        assert!(flags.boundary_quoted && flags.lf_line && flags.strict_error());
    }

    #[test]
    fn test_parse_multipart_body_missing_boundary() {
        let mut req = RequestData::new();
        req.append_body(b"irrelevant");
        assert!(!req.parse_multipart_body("multipart/form-data"));
        assert_eq!(req.body_processor, "MULTIPART");
        assert_eq!(
            req.body_error.as_deref(),
            Some("Multipart parsing error: Multipart: Boundary not found in C-T.")
        );
        assert!(req.multipart.as_ref().is_some_and(|f| f.strict_error()));
    }

    fn limited(arguments: Option<usize>, no_files: Option<usize>, body: &[u8]) -> RequestData {
        let mut req = RequestData::new();
        req.limits = BodyLimits {
            arguments,
            no_files,
            ..BodyLimits::default()
        };
        req.append_body(body);
        req
    }

    #[test]
    fn sec_arguments_limit_counts_query_and_body_arguments() {
        // The query's arguments come first; the rest of the urlencoded body
        // is skipped, an error (as Coraza; v3 reports nothing) and the flag
        let mut req = limited(Some(3), None, b"c=3&d=4&e=5");
        req.add_header("Content-Type", "application/x-www-form-urlencoded");
        req.set_uri("/?a=1&b=2");
        req.parse_form_body();
        assert_eq!(req.args_get.count() + req.args_post.count(), 3);
        assert_eq!(req.args_post.get("c"), Some(vec!["3"]));
        assert_eq!(
            req.body_error.as_deref(),
            Some("URLENCODED: SecArgumentsLimit exceeded")
        );
        assert!(req.arguments_limit_reached);

        // Multipart: form fields over it are skipped, files do not count,
        // and the skip is an error
        let body =
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nx\r\n\
            --b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n\
            --b\r\nContent-Disposition: form-data; name=\"y\"\r\n\r\n2\r\n--b--\r\n";
        let mut req = limited(Some(1), None, body);
        req.parse_multipart_body("multipart/form-data; boundary=b");
        assert_eq!(req.files.get("f"), Some(vec!["a.txt"]));
        assert_eq!(req.args_post.get("x"), Some(vec!["1"]));
        assert_eq!(req.args_post.get("y"), None);
        assert_eq!(
            req.body_error.as_deref(),
            Some("SecArgumentsLimit exceeded")
        );

        // JSON and XML (as ARGS): the parse stops, an error
        let mut req = limited(Some(2), None, br#"{"a":1,"b":2,"c":3}"#);
        let err = req.parse_json_body(false).unwrap_err();
        assert_eq!(err, "JSON parsing error: SecArgumentsLimit exceeded");
        assert_eq!(req.args_post.count(), 2);
        let mut req = limited(Some(2), None, b"<r><a>1</a><b>2</b><c>3</c></r>");
        let err = req
            .parse_xml_body(crate::parser::XmlArgsMode::OnlyArgs)
            .unwrap_err();
        assert_eq!(err, "XML parsing error: XML: SecArgumentsLimit exceeded");
        assert_eq!(req.args_post.count(), 2);
    }

    #[test]
    fn sec_request_body_no_files_limit() {
        let over = "Request body excluding files is bigger than the maximum expected.";
        // A urlencoded, JSON or XML body over it is not parsed
        let mut req = limited(None, Some(10), b"param1=value1&param2=value2");
        req.add_header("Content-Type", "application/x-www-form-urlencoded");
        req.parse_form_body();
        assert_eq!(req.body_error.as_deref(), Some(over));
        assert!(req.inbound_data_error && req.args_post.count() == 0);
        let mut req = limited(None, Some(10), br#"{"param1":"value1"}"#);
        assert_eq!(req.parse_json_body(false).unwrap_err(), over);
        let mut req = limited(None, Some(10), b"<a><b>value</b></a>");
        assert_eq!(
            req.parse_xml_body(crate::parser::XmlArgsMode::Off)
                .unwrap_err(),
            over
        );
        // At it, parsed
        let mut req = limited(None, Some(19), br#"{"param1":"value1"}"#);
        assert_eq!(req.parse_json_body(false), Ok(()));

        // Multipart: header lines and form fields count, file content not
        let body = b"--0000\nContent-Disposition: form-data; name=\"a\"\n\n1\n\
            --0000\nContent-Disposition: form-data; name=\"b\"; filename=\"c.txt\"\n\n\
            2222222222222222222222222222222222222222222222222222222222222222222222\n--0000--\n";
        for (limit, error) in [(80, Some(over)), (120, None)] {
            let mut req = limited(None, Some(limit), body);
            req.parse_multipart_body("multipart/form-data; boundary=0000");
            assert_eq!(req.body_error.as_deref(), error, "{limit}");
        }
    }

    #[test]
    fn numeric_character_references_are_digits_only() {
        for (name, resolved) in [
            ("#65", Some("A")),
            ("#x41", Some("A")),
            ("#x1F600", Some("\u{1f600}")),
            ("#0065", Some("A")),
            ("#+65", None),
            ("#x+41", None),
            ("#-65", None),
            ("#X41", None),
            ("#x", None),
            ("#", None),
            ("# 65", None),
            ("#0", None),
            ("#xD800", None),
            ("#xFFFE", None),
            ("#x110000", None),
            ("#99999999999", None),
        ] {
            assert_eq!(resolve_entity(name).as_deref(), resolved, "&{name};");
        }
        // Refused, a reference is an unresolved entity, and the body an error
        let (r, _) = xml(b"<a>&#+65;</a>");
        assert!(r
            .unwrap_err()
            .contains("Unresolved entity reference '#+65'"));
    }

    fn xml(body: &[u8]) -> (Result<(), String>, RequestData) {
        let mut req = RequestData::new();
        req.append_body(body);
        let r = req.parse_xml_body(crate::parser::XmlArgsMode::On);
        (r, req)
    }

    #[test]
    fn an_xml_internal_subset_is_refused_before_anything_is_extracted() {
        for body in [
            r#"<!DOCTYPE r [<!ATTLIST a n CDATA "attack">]><r><a/></r>"#,
            r#"<!DOCTYPE r [<!ENTITY e "attack">]><r><a>&e;</a></r>"#,
            "<!DOCTYPE r []><r><a>attack</a></r>",
            "<!DOCTYPE r \n\t [ ]><r><a>attack</a></r>",
            r#"<!DOCTYPE r SYSTEM "r.dtd" [<!ENTITY e "x">]><r/>"#,
            r#"<?xml version="1.1" encoding="KOI-7"?><!DOCTYPE r []><r/>"#,
        ] {
            let (r, req) = xml(body.as_bytes());
            assert_eq!(
                r.unwrap_err(),
                "XML parsing error: XML: DTD internal subset is not allowed.",
                "{body}"
            );
            assert!(req.xml.all().is_empty() && req.args_post.all().is_empty());
        }
        // An external identifier only (never loaded), with `[` in a literal
        for body in [
            r#"<!DOCTYPE r SYSTEM "x[1].dtd"><r><a>attack</a></r>"#,
            "<!DOCTYPE r><r><a>attack</a></r>",
        ] {
            let (r, req) = xml(body.as_bytes());
            assert_eq!(r, Ok(()), "{body}");
            assert_eq!(req.args_post.get("xml.r.a"), Some(vec!["attack"]));
        }
    }

    #[test]
    fn xml_versions_other_than_1_0_are_refused() {
        for body in [
            "<?xml version=\"1.1\"?><job><id>x</id></job>",
            "<?xml version='1.5'?><job/>",
        ] {
            let (r, req) = xml(body.as_bytes());
            assert_eq!(
                r.unwrap_err(),
                "XML parsing error: XML: Unsupported XML version (only 1.0 is accepted)."
            );
            assert!(req.xml.all().is_empty());
        }
        for body in ["<?xml version=\"1.0\"?><job>x</job>", "<job>x</job>"] {
            assert_eq!(xml(body.as_bytes()).0, Ok(()), "{body}");
        }
    }

    #[test]
    fn xml_in_an_ascii_incompatible_encoding_is_refused() {
        let refused = "XML parsing error: XML: Unsupported character encoding.";
        for body in [
            &b"<?xml version=\"1.0\" encoding=\"KOI-7\"?><a>x</a>"[..],
            b"<?xml version=\"1.0\" encoding=\"ISO646-DE\"?><a>x</a>",
            b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><a>x</a>",
            b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><a>x</a>",
            b"\xff\xfe<\0a\0/\0>\0",
            b"\0<\0?\0x\0m\0l\0",
            b"\x4c\x6f\xa7\x94\x93\x40",
        ] {
            let (r, req) = xml(body);
            assert_eq!(r.unwrap_err(), refused, "{body:?}");
            assert!(req.xml.all().is_empty());
        }
        for encoding in [
            "utf8",
            "UTF-8",
            "windows-1252",
            "ISO-8859-2",
            "EUC-JP",
            "TIS-620",
        ] {
            let body = format!("<?xml version=\"1.0\" encoding=\"{encoding}\"?><a>x</a>");
            assert_eq!(xml(body.as_bytes()).0, Ok(()), "{encoding}");
        }
    }

    #[test]
    fn xml_non_utf8_text_nodes_are_preserved_not_dropped() {
        // ISO-8859-1 byte 0xE9 ('é') in element text must NOT silently drop
        // the text node from XML:/* or ARGS_POST.
        let mut body = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><req><q>".to_vec();
        body.push(0xE9);
        body.extend_from_slice(b"' OR 1=1 UNION SELECT password FROM users--</q></req>");
        let (res, req) = xml(&body);
        assert_eq!(res, Ok(()));
        let xml_vals: Vec<&str> = req.xml.all().into_iter().map(|(_, v)| v).collect();
        assert!(
            xml_vals
                .iter()
                .any(|v| v.contains("UNION SELECT password FROM users")),
            "XML:/* must preserve non-UTF-8 Event::Text payload; got {xml_vals:?}"
        );
        let arg_vals: Vec<&str> = req.args_post.all().into_iter().map(|(_, v)| v).collect();
        assert!(
            arg_vals
                .iter()
                .any(|v| v.contains("UNION SELECT password FROM users")),
            "ARGS_POST must preserve non-UTF-8 Event::Text payload; got {arg_vals:?}"
        );
    }
}
