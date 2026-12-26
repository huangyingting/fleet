//! Variable resolution engine.

use super::collection::HashMapCollection;
use super::{RequestData, ResponseData, TxCollection};
use crate::parser::{Selection, VariableName, VariableSpec, XmlTarget};
use std::borrow::Cow;
use std::fmt;

/// `MODSEC_BUILD`: the ModSecurity release this engine follows, laid out as
/// v3's `MODSECURITY_VERSION_NUM` (major, minor, patch level, tag number).
pub const MODSEC_BUILD: &str = "030019100";

/// What some variables read from the transaction rather than the request or
/// the response.
#[derive(Debug, Clone)]
pub struct TransactionVars {
    /// `ENV`: what `setenv` set in this transaction (none until then). The
    /// process environment is not exposed (v3 exposes it, Coraza does not):
    /// it holds the gateway's secrets, which `%{ENV...}` would put into
    /// logs.
    pub env: Option<Box<HashMapCollection>>,
    /// `HIGHEST_SEVERITY`: the lowest (most severe) severity of the rules
    /// that matched, `NO_SEVERITY` before any.
    pub highest_severity: u8,
    /// `MSC_PCRE_ERROR`: a pattern a macro made did not compile (the only
    /// regex error here: matching has no limit to reach).
    pub regex_error: std::cell::Cell<bool>,
    /// The persistent collections this transaction named (none until a
    /// rule does).
    pub persistent: Option<Box<PersistentVars>>,
}

/// The records of the persistent collections a transaction named: each
/// one's key and its variables as loaded and written since.
#[derive(Debug, Clone, Default)]
pub struct PersistentVars {
    /// Each collection's key, by `Persistent::index` (SESSIONID and USERID
    /// are the SESSION and USER keys).
    pub keys: [Option<String>; 5],
    /// Each collection's variables, by name, lower case.
    pub values: [HashMapCollection; 5],
}

/// What a resolver reads from the transaction besides the request and the
/// response: its own variables, and the rule running (`RULE`).
pub struct RuleContext<'a> {
    /// ENV and HIGHEST_SEVERITY.
    pub vars: &'a TransactionVars,
    /// The running rule, if any.
    pub rule: Option<&'a crate::actions::RuleMetadata>,
    /// `WEBAPPID`: the rule set's `SecWebAppId`.
    pub web_app: &'a str,
}

impl TransactionVars {
    /// `HIGHEST_SEVERITY` before a rule with a severity matched, as v3.
    pub const NO_SEVERITY: u8 = 255;
}

impl Default for TransactionVars {
    fn default() -> Self {
        Self {
            env: None,
            highest_severity: Self::NO_SEVERITY,
            regex_error: std::cell::Cell::new(false),
            persistent: None,
        }
    }
}

/// The name of one resolved value, kept in parts until someone needs the text.
///
/// Most values a rule resolves never match, so their names are never read.
/// `Display` renders the same text the resolver used to build eagerly:
/// `REQUEST_URI` for a scalar, `ARGS:id` for a collection member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedName<'a> {
    collection: &'static str,
    member: Option<Cow<'a, str>>,
}

impl<'a> ResolvedName<'a> {
    /// The name reported in match data or compared with a target exclusion.
    pub(crate) fn rendered(&self) -> String {
        let Some(member) = &self.member else {
            return self.collection.to_owned();
        };
        let mut name = String::with_capacity(self.collection.len() + 1 + member.len());
        name.push_str(self.collection);
        name.push(':');
        name.push_str(member);
        name
    }

    fn scalar(name: &'static str) -> Self {
        Self {
            collection: name,
            member: None,
        }
    }

    fn member(collection: &'static str, member: impl Into<Cow<'a, str>>) -> Self {
        Self {
            collection,
            member: Some(member.into()),
        }
    }
}

impl fmt::Display for ResolvedName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.collection)?;
        if let Some(member) = &self.member {
            f.write_str(":")?;
            f.write_str(member)?;
        }
        Ok(())
    }
}

/// One resolved value: its name and its text, borrowed where the request,
/// the response or TX already hold it.
pub type ResolvedValue<'a> = (ResolvedName<'a>, Cow<'a, str>);

/// Hand a scalar variable's single value to `visit`.
/// The host a `Host` header names, without its port or a trailing dot, in
/// lower case; an IPv6 literal keeps its brackets.
fn server_name(host: &str) -> String {
    let host = host.trim();
    let name = match host.find(']') {
        Some(end) if host.starts_with('[') => &host[..=end],
        _ => host.split(':').next().unwrap_or_default(),
    };
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

fn scalar<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    name: &'static str,
    value: impl Into<Cow<'s, str>>,
) {
    visit(ResolvedName::scalar(name), value.into());
}

/// The local time's fields, as ModSecurity's `TIME` variables give them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Clock {
    year: i64,
    /// 1 to 12.
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    /// 1 (Monday) to 7 (Sunday), as `strftime`'s `%u`.
    weekday: i64,
}

/// The clock now, in the local time zone (`TZ`, else /etc/localtime), read
/// with `localtime_r` as libmodsecurity reads it; in UTC where there is no
/// such call. Each `TIME` variable reads it when a rule asks for it.
///
/// The crate's one `unsafe` call: it touches no request data, only the
/// time, and spares the crate a time-zone database reader.
#[allow(unsafe_code)]
fn clock() -> Clock {
    let secs = since_epoch().as_secs() as i64;
    #[cfg(unix)]
    {
        let t = secs as libc::time_t;
        // SAFETY: `tm` is plain data that localtime_r fills in; both
        // pointers are valid for the duration of the call.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            return Clock {
                year: i64::from(tm.tm_year) + 1900,
                month: i64::from(tm.tm_mon) + 1,
                day: i64::from(tm.tm_mday),
                hour: i64::from(tm.tm_hour),
                minute: i64::from(tm.tm_min),
                second: i64::from(tm.tm_sec),
                weekday: if tm.tm_wday == 0 {
                    7
                } else {
                    i64::from(tm.tm_wday)
                },
            };
        }
    }
    utc(secs)
}

/// The UTC fields of a Unix time (days to dates: Howard Hinnant's
/// `civil_from_days`).
fn utc(secs: i64) -> Clock {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    Clock {
        year: yoe + era * 400 + i64::from(month <= 2),
        month,
        day: doy - (153 * mp + 2) / 5 + 1,
        hour: rest / 3600,
        minute: rest % 3600 / 60,
        second: rest % 60,
        // 1970-01-01 was a Thursday.
        weekday: (days.rem_euclid(7) + 3) % 7 + 1,
    }
}

/// The time since the Unix epoch.
pub(crate) fn since_epoch() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// One `MULTIPART_*` flag: absent when the multipart processor did not run.
fn multipart_flag<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    request: &RequestData,
    name: &'static str,
    get: impl Fn(&super::MultipartFlags) -> u8,
) {
    if let Some(flags) = &request.multipart {
        scalar(visit, name, get(flags).to_string());
    }
}

/// Variable resolver for transaction context.
pub struct VariableResolver<'a> {
    /// ENV, HIGHEST_SEVERITY and the running rule, when the transaction
    /// gives them (one pointer: the resolver is built for every rule).
    context: Option<&'a RuleContext<'a>>,
    request: &'a RequestData,
    response: &'a ResponseData,
    tx: &'a TxCollection,
    matched_var: Option<&'a str>,
    matched_vars: &'a [(String, String)],
    /// Carried alongside the other resolver inputs for symmetry; no variable
    /// reads it yet (`TX:0`..`TX:9` are served from the TX collection).
    #[allow(dead_code)]
    captures: &'a [String],
}

impl<'a> VariableResolver<'a> {
    /// Create a new resolver.
    pub fn new(
        request: &'a RequestData,
        response: &'a ResponseData,
        tx: &'a TxCollection,
        matched_var: Option<&'a str>,
        matched_vars: &'a [(String, String)],
        captures: &'a [String],
    ) -> Self {
        Self {
            context: None,
            request,
            response,
            tx,
            matched_var,
            matched_vars,
            captures,
        }
    }

    /// With the transaction's own variables and the running rule.
    pub fn with_context(mut self, context: &'a RuleContext<'a>) -> Self {
        self.context = Some(context);
        self
    }

    /// Resolve a variable specification to owned name and value pairs.
    pub fn resolve(&self, spec: &VariableSpec) -> Vec<(String, String)> {
        self.resolve_borrowed(spec)
            .into_iter()
            .map(|(name, value)| (name.to_string(), value.into_owned()))
            .collect()
    }

    /// Resolve a variable specification to values without copying them.
    ///
    /// The values borrow from the request, the response and TX; the names
    /// borrow member keys from those and from `spec`. Nothing is formatted or
    /// cloned for a value until a caller asks for it.
    pub fn resolve_borrowed<'s>(&self, spec: &'s VariableSpec) -> Vec<ResolvedValue<'s>>
    where
        'a: 's,
    {
        let mut values = Vec::new();
        self.visit(spec, |name, value| values.push((name, value)));
        values
    }

    /// Hand every value of a variable specification to `visit`, in the order
    /// [`resolve_borrowed`](Self::resolve_borrowed) lists them, without
    /// gathering them first.
    ///
    /// Rule evaluation tests each value as it arrives, so a rule allocates
    /// nothing for the values it only looks at.
    pub fn visit<'s>(
        &self,
        spec: &'s VariableSpec,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        if spec.exclusions.is_empty() {
            self.visit_variable(spec.name, &spec.selection, &mut visit);
        } else {
            self.visit_variable(spec.name, &spec.selection, &mut |name, value| {
                let excluded = spec
                    .exclusions
                    .iter()
                    .any(|e| e.matches(name.collection, name.member.as_deref()));
                if !excluded {
                    visit(name, value);
                }
            });
        }
    }

    /// Visit every value of `variable`, as a target naming it without a key
    /// selection or exclusions does.
    pub(crate) fn visit_all<'s>(
        &self,
        variable: VariableName,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        self.visit_variable(variable, &None, &mut visit);
    }

    /// Visit `TX:key` for a rule whose plan holds the key as `TX` stores it
    /// and its position among the shared variables (see
    /// [`TxCollection::values_at`]). Names the values as
    /// [`visit`](Self::visit) does.
    pub(crate) fn visit_tx_key<'s>(
        &self,
        key: &'s str,
        lowered: &str,
        position: Option<usize>,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let tx: &'a TxCollection = self.tx;
        keyed(&mut visit, "TX", key, tx.values_at(lowered, position));
    }

    /// Positions refer to this ruleset's defaults. A caller can replace TX
    /// through `tx_mut`, in which case the ordinary resolver checks every key.
    /// Keep both scans out of the per-target dispatch loop.
    #[inline(never)]
    pub(crate) fn visit_tx_regex<'s>(
        &self,
        spec: &'s VariableSpec,
        pattern: &super::KeyRegex,
        positions: &[usize],
        defaults: Option<&HashMapCollection>,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        if defaults.is_some_and(|shared| self.tx.shares(shared)) {
            members(
                &mut visit,
                "TX",
                self.tx.iter_prepared_regex(pattern, positions),
            );
        } else {
            self.visit(spec, visit);
        }
    }

    /// Visit `REQUEST_HEADERS:key` for a rule whose plan holds the key as
    /// the headers store it.
    pub(crate) fn visit_header_key<'s>(
        &self,
        key: &'s str,
        lowered: &str,
        mut visit: impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let request: &'a RequestData = self.request;
        keyed(
            &mut visit,
            "REQUEST_HEADERS",
            key,
            request.headers.values(lowered),
        );
    }

    /// Visit a variable's values by name.
    fn visit_variable<'s>(
        &self,
        name: VariableName,
        selection: &'s Option<Selection>,
        visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let request: &'a RequestData = self.request;
        let response: &'a ResponseData = self.response;
        match name {
            // Request variables
            VariableName::RequestUri => scalar(visit, "REQUEST_URI", &request.uri),
            VariableName::RequestUriRaw => scalar(visit, "REQUEST_URI_RAW", &request.uri_raw),
            VariableName::RequestMethod => scalar(visit, "REQUEST_METHOD", &request.method),
            VariableName::RequestProtocol => scalar(visit, "REQUEST_PROTOCOL", &request.protocol),
            VariableName::QueryString => scalar(visit, "QUERY_STRING", &request.query_string),
            VariableName::RequestFilename => scalar(visit, "REQUEST_FILENAME", &request.path),
            VariableName::PathInfo => scalar(visit, "PATH_INFO", &request.path),
            VariableName::RequestLine => {
                // The request line as it arrived. CRS 920100 tests this with a
                // negated regex, so leaving it unresolved made that rule match
                // every request rather than none.
                scalar(visit, "REQUEST_LINE", request.request_line())
            }
            VariableName::FullRequest => {
                if let Some(full) = request.full_request() {
                    scalar(visit, "FULL_REQUEST", full)
                }
            }
            VariableName::FullRequestLength => {
                if let Some(length) = request.full_request_length() {
                    scalar(visit, "FULL_REQUEST_LENGTH", length.to_string())
                }
            }
            VariableName::RequestBasename => {
                // Final path segment. ModSecurity splits on both separators, so
                // a Windows-style path does not hide the basename.
                let basename = self.request.path.rsplit(['/', '\\']).next().unwrap_or("");
                scalar(visit, "REQUEST_BASENAME", basename)
            }
            VariableName::ArgsCombinedSize => {
                let size: usize = [&request.args_get, &request.args_post, &request.args_path]
                    .iter()
                    .flat_map(|c| c.iter())
                    .map(|(name, value)| name.len() + value.len())
                    .sum();
                scalar(visit, "ARGS_COMBINED_SIZE", size.to_string())
            }
            // The raw body, always, whichever body processor ran or none.
            // This is why ctl:forceRequestBodyVariable is accepted as a no-op.
            // Coraza's, kept for compatibility: no data.
            VariableName::Json => {}
            VariableName::FilesTmpnames | VariableName::FilesTmpContent => {
                if let Some(uploads) = &request.uploads {
                    let (collection, label) = if name == VariableName::FilesTmpnames {
                        (&uploads.tmpnames, "FILES_TMPNAMES")
                    } else {
                        (&uploads.tmp_content, "FILES_TMP_CONTENT")
                    };
                    visit_php_collection(visit, collection, label, selection, true)
                }
            }
            VariableName::Geo => {
                if let Some(geo) = &request.geo {
                    visit_collection(visit, geo, "GEO", selection, false)
                }
            }
            VariableName::ResponseArgs => {
                if let Some(processor) = &response.processor {
                    visit_collection(visit, &processor.args, "RESPONSE_ARGS", selection, false)
                }
            }
            VariableName::ResponseXml => {
                if let Some(processor) = &response.processor {
                    visit_collection(visit, &processor.xml, "RESPONSE_XML", selection, false)
                }
            }
            VariableName::ResBodyProcessor => scalar(
                visit,
                "RES_BODY_PROCESSOR",
                response.processor.as_ref().map_or("", |p| p.name.as_str()),
            ),
            VariableName::ResBodyError | VariableName::ResBodyProcessorError => scalar(
                visit,
                if matches!(name, VariableName::ResBodyError) {
                    "RES_BODY_ERROR"
                } else {
                    "RES_BODY_PROCESSOR_ERROR"
                },
                if response
                    .processor
                    .as_ref()
                    .is_some_and(|p| p.error.is_some())
                {
                    "1"
                } else {
                    "0"
                },
            ),
            VariableName::ResBodyErrorMsg | VariableName::ResBodyProcessorErrorMsg => scalar(
                visit,
                if matches!(name, VariableName::ResBodyErrorMsg) {
                    "RES_BODY_ERROR_MSG"
                } else {
                    "RES_BODY_PROCESSOR_ERROR_MSG"
                },
                response
                    .processor
                    .as_ref()
                    .and_then(|p| p.error.as_deref())
                    .unwrap_or(""),
            ),
            VariableName::ArgumentsLimitReached => scalar(
                visit,
                "ARGUMENTS_LIMIT_REACHED",
                if request.arguments_limit_reached {
                    "1"
                } else {
                    "0"
                },
            ),
            VariableName::UriParseError => scalar(
                visit,
                "URI_PARSE_ERROR",
                if request.uri_parse_error { "1" } else { "0" },
            ),
            VariableName::InboundDataError => scalar(
                visit,
                "INBOUND_DATA_ERROR",
                if request.inbound_data_error { "1" } else { "0" },
            ),
            VariableName::OutboundDataError => scalar(
                visit,
                "OUTBOUND_DATA_ERROR",
                if response.outbound_data_error {
                    "1"
                } else {
                    "0"
                },
            ),
            VariableName::RequestBody if !request.body_variable_hidden => {
                scalar(visit, "REQUEST_BODY", request.body_str())
            }
            VariableName::RequestBodyLength => scalar(
                visit,
                "REQUEST_BODY_LENGTH",
                request.body_length().to_string(),
            ),

            // Collections
            VariableName::Args => {
                visit_php_collection(visit, &request.args_get, "ARGS", selection, true);
                let php = request.php_post_names();
                visit_php_collection(visit, &request.args_post, "ARGS", selection, php);
                visit_collection(visit, &request.args_path, "ARGS", selection, false);
            }
            VariableName::ArgsGet => {
                visit_php_collection(visit, &request.args_get, "ARGS_GET", selection, true)
            }
            VariableName::ArgsPost => visit_php_collection(
                visit,
                &request.args_post,
                "ARGS_POST",
                selection,
                request.php_post_names(),
            ),
            VariableName::ArgsPath => {
                visit_collection(visit, &request.args_path, "ARGS_PATH", selection, false)
            }
            VariableName::ArgsNames => {
                visit_names(
                    visit,
                    &[&request.args_get, &request.args_post, &request.args_path],
                    "ARGS_NAMES",
                    selection,
                );
                visit_php_names(visit, &request.args_get, "ARGS_NAMES", selection);
                if request.php_post_names() {
                    visit_php_names(visit, &request.args_post, "ARGS_NAMES", selection);
                }
            }
            VariableName::ArgsGetNames => {
                visit_names(visit, &[&request.args_get], "ARGS_GET_NAMES", selection);
                visit_php_names(visit, &request.args_get, "ARGS_GET_NAMES", selection);
            }
            VariableName::ArgsPostNames => {
                visit_names(visit, &[&request.args_post], "ARGS_POST_NAMES", selection);
                if request.php_post_names() {
                    visit_php_names(visit, &request.args_post, "ARGS_POST_NAMES", selection);
                }
            }
            VariableName::RequestHeaders => {
                visit_collection(visit, &request.headers, "REQUEST_HEADERS", selection, true)
            }
            VariableName::RequestHeadersNames => visit_names(
                visit,
                &[&request.headers],
                "REQUEST_HEADERS_NAMES",
                selection,
            ),
            VariableName::RequestCookies => {
                visit_php_collection(visit, &request.cookies, "REQUEST_COOKIES", selection, true)
            }
            VariableName::RequestCookiesNames => {
                visit_names(
                    visit,
                    &[&request.cookies],
                    "REQUEST_COOKIES_NAMES",
                    selection,
                );
                visit_php_names(visit, &request.cookies, "REQUEST_COOKIES_NAMES", selection);
            }

            // Multipart body processor results
            VariableName::MultipartPartHeaders => visit_collection(
                visit,
                &request.multipart_part_headers,
                "MULTIPART_PART_HEADERS",
                selection,
                false,
            ),
            VariableName::MultipartName => visit_collection(
                visit,
                &request.multipart_names,
                "MULTIPART_NAME",
                selection,
                false,
            ),
            VariableName::MultipartFilename => visit_collection(
                visit,
                &request.multipart_filenames,
                "MULTIPART_FILENAME",
                selection,
                false,
            ),
            VariableName::MultipartFilenameCharset => visit_collection(
                visit,
                &request.multipart_filename_charsets,
                "MULTIPART_FILENAME_CHARSET",
                selection,
                false,
            ),
            VariableName::MultipartFilenameLanguage => visit_collection(
                visit,
                &request.multipart_filename_languages,
                "MULTIPART_FILENAME_LANGUAGE",
                selection,
                false,
            ),
            VariableName::Files => {
                visit_php_collection(visit, &request.files, "FILES", selection, true)
            }
            VariableName::FilesNames => {
                visit_names(visit, &[&request.files], "FILES_NAMES", selection);
                visit_php_names(visit, &request.files, "FILES_NAMES", selection);
            }
            VariableName::FilesSizes => {
                visit_php_collection(visit, &request.files_sizes, "FILES_SIZES", selection, true)
            }
            // Always present -- "0" without uploads -- so a rule comparing the
            // total against a limit, or against 0, finds a value, as in
            // ModSecurity.
            VariableName::FilesCombinedSize => scalar(
                visit,
                "FILES_COMBINED_SIZE",
                request.files_combined_size.to_string(),
            ),
            // The multipart processor's findings (variables::multipart): 0 or
            // 1 once it ran (MULTIPART_UNMATCHED_BOUNDARY can be 2), absent
            // when it did not.
            VariableName::MultipartStrictError | VariableName::MultipartStrictCheck => {
                multipart_flag(visit, request, "MULTIPART_STRICT_ERROR", |f| {
                    f.strict_error().into()
                })
            }
            VariableName::MultipartBoundaryQuoted => {
                multipart_flag(visit, request, "MULTIPART_BOUNDARY_QUOTED", |f| {
                    f.boundary_quoted.into()
                })
            }
            VariableName::MultipartBoundaryWhitespace => {
                multipart_flag(visit, request, "MULTIPART_BOUNDARY_WHITESPACE", |f| {
                    f.boundary_whitespace.into()
                })
            }
            VariableName::MultipartDataBefore => {
                multipart_flag(visit, request, "MULTIPART_DATA_BEFORE", |f| {
                    f.data_before.into()
                })
            }
            VariableName::MultipartDataAfter => {
                multipart_flag(visit, request, "MULTIPART_DATA_AFTER", |f| {
                    f.data_after.into()
                })
            }
            VariableName::MultipartHeaderFolding => {
                multipart_flag(visit, request, "MULTIPART_HEADER_FOLDING", |f| {
                    f.header_folding.into()
                })
            }
            VariableName::MultipartInvalidHeaderFolding => {
                multipart_flag(visit, request, "MULTIPART_INVALID_HEADER_FOLDING", |f| {
                    f.invalid_header_folding.into()
                })
            }
            VariableName::MultipartLfLine => {
                multipart_flag(visit, request, "MULTIPART_LF_LINE", |f| f.lf_line.into())
            }
            VariableName::MultipartCrlfLfLines => {
                multipart_flag(visit, request, "MULTIPART_CRLF_LF_LINES", |f| {
                    (f.crlf_line && f.lf_line).into()
                })
            }
            VariableName::MultipartSemicolonMissing => {
                multipart_flag(visit, request, "MULTIPART_SEMICOLON_MISSING", |f| {
                    f.missing_semicolon.into()
                })
            }
            VariableName::MultipartMissingSemicolon => {
                multipart_flag(visit, request, "MULTIPART_MISSING_SEMICOLON", |f| {
                    f.missing_semicolon.into()
                })
            }
            VariableName::MultipartDuplicatePartHeader => {
                multipart_flag(visit, request, "MULTIPART_DUPLICATE_PART_HEADER", |f| {
                    f.duplicate_part_header.into()
                })
            }
            VariableName::MultipartInvalidQuoting => {
                multipart_flag(visit, request, "MULTIPART_INVALID_QUOTING", |f| {
                    f.invalid_quoting.into()
                })
            }
            VariableName::MultipartInvalidPart => {
                multipart_flag(visit, request, "MULTIPART_INVALID_PART", |f| {
                    f.invalid_part.into()
                })
            }
            // v3 never sets it (multipart.cc counts files only when it
            // writes them to disk), so it is absent, as there
            VariableName::MultipartFileLimitExceeded => {
                if request
                    .multipart
                    .as_ref()
                    .is_some_and(|f| f.file_limit_exceeded)
                {
                    scalar(visit, "MULTIPART_FILE_LIMIT_EXCEEDED", "1");
                }
            }
            VariableName::MultipartUnmatchedBoundary => {
                multipart_flag(visit, request, "MULTIPART_UNMATCHED_BOUNDARY", |f| {
                    f.unmatched_boundary
                })
            }
            // The clock, read when a rule asks for it, as ModSecurity does.
            // In the `strftime` formats libmodsecurity uses: `%H:%M:%S`, `%d`,
            // `%H`, `%M`, `%S`, `%u`, `%-m` and `%Y`.
            VariableName::Time => {
                let c = clock();
                let text = format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second);
                scalar(visit, "TIME", text)
            }
            VariableName::TimeDay => scalar(visit, "TIME_DAY", format!("{:02}", clock().day)),
            VariableName::TimeHour => scalar(visit, "TIME_HOUR", format!("{:02}", clock().hour)),
            VariableName::TimeMin => scalar(visit, "TIME_MIN", format!("{:02}", clock().minute)),
            VariableName::TimeSec => scalar(visit, "TIME_SEC", format!("{:02}", clock().second)),
            VariableName::TimeWday => scalar(visit, "TIME_WDAY", clock().weekday.to_string()),
            VariableName::TimeMon => scalar(visit, "TIME_MON", clock().month.to_string()),
            VariableName::TimeYear => scalar(visit, "TIME_YEAR", format!("{:04}", clock().year)),
            VariableName::TimeEpoch => {
                scalar(visit, "TIME_EPOCH", since_epoch().as_secs().to_string())
            }
            VariableName::Duration => {
                let elapsed = request.started.map(|s| s.elapsed()).unwrap_or_default();
                scalar(visit, "DURATION", format!("{:.6}", elapsed.as_secs_f64()))
            }
            // Absent while empty, like the default arm.
            VariableName::UniqueId if !request.unique_id.is_empty() => {
                scalar(visit, "UNIQUE_ID", &request.unique_id)
            }
            VariableName::ReqBodyProcessor
                if !request.body_processor.is_empty() || request.body_processor_empty_present =>
            {
                scalar(visit, "REQBODY_PROCESSOR", &request.body_processor)
            }

            // A body the processor could not handle. These resolved to nothing
            // before, so CRS rule 200002 (`SecRule REQBODY_ERROR "!@eq 0"`)
            // could never fire and a rejected body passed unexamined and
            // unreported.
            //
            // REQBODY_ERROR always has a value -- "0" when the body processed
            // cleanly -- because a rule comparing it against 0 must be able to
            // find it. REQBODY_ERROR_MSG is absent unless there is a message,
            // matching ModSecurity.
            VariableName::ReqBodyError | VariableName::ReqBodyProcessorError => {
                let flag = if request.body_error.is_some() {
                    "1"
                } else {
                    "0"
                };
                scalar(visit, "REQBODY_ERROR", flag)
            }
            VariableName::ReqBodyErrorMsg | VariableName::ReqBodyProcessorErrorMsg => {
                if let Some(msg) = &request.body_error {
                    scalar(visit, "REQBODY_ERROR_MSG", msg)
                }
            }

            // Response variables
            VariableName::ResponseStatus => {
                scalar(visit, "RESPONSE_STATUS", response.status.to_string())
            }
            // v3 gives STATUS and STATUS_LINE the status code too, once the
            // response headers are known.
            VariableName::Status | VariableName::StatusLine if response.status != 0 => {
                let label = if name == VariableName::Status {
                    "STATUS"
                } else {
                    "STATUS_LINE"
                };
                scalar(visit, label, response.status.to_string())
            }
            VariableName::ResponseProtocol if !response.protocol.is_empty() => {
                scalar(visit, "RESPONSE_PROTOCOL", &response.protocol)
            }
            VariableName::ResponseContentLength => {
                if let Some(length) = response.inspected_length {
                    scalar(visit, "RESPONSE_CONTENT_LENGTH", length.to_string())
                }
            }
            VariableName::RemoteUser => {
                if let Some(user) = request.remote_user() {
                    scalar(visit, "REMOTE_USER", user)
                }
            }
            VariableName::UrlencodedError => scalar(
                visit,
                "URLENCODED_ERROR",
                if request.urlencoded_error { "1" } else { "0" },
            ),
            VariableName::ModsecBuild => scalar(visit, "MODSEC_BUILD", MODSEC_BUILD),
            VariableName::MscPcreError => scalar(
                visit,
                "MSC_PCRE_ERROR",
                if self.context.is_some_and(|c| c.vars.regex_error.get()) {
                    "1"
                } else {
                    "0"
                },
            ),
            // Regexes here run in linear time with no match limit to reach.
            VariableName::MscPcreLimitsExceeded => scalar(visit, "MSC_PCRE_LIMITS_EXCEEDED", "0"),
            VariableName::HighestSeverity => scalar(
                visit,
                "HIGHEST_SEVERITY",
                self.context
                    .map_or(TransactionVars::NO_SEVERITY, |c| c.vars.highest_severity)
                    .to_string(),
            ),
            VariableName::Env => {
                if let Some(env) = self.context.and_then(|c| c.vars.env.as_deref()) {
                    visit_collection(visit, env, "ENV", selection, false)
                }
            }
            VariableName::Rule => {
                if let Some(rule) = self.context.and_then(|c| c.rule) {
                    let severity = rule.severity.map(|s| s.to_string());
                    let fields = [
                        ("id", rule.id.as_deref().map(Cow::Borrowed)),
                        ("rev", rule.rev.as_deref().map(Cow::Borrowed)),
                        ("severity", severity.map(Cow::Owned)),
                        ("logdata", rule.logdata.as_deref().map(Cow::Borrowed)),
                        ("msg", rule.msg.as_deref().map(Cow::Borrowed)),
                    ];
                    for (key, value) in fields {
                        let Some(value) = value else { continue };
                        let selected = match selection {
                            Some(Selection::Key(k)) => k.eq_ignore_ascii_case(key),
                            Some(Selection::Regex(pattern)) => pattern.is_match(key),
                            None => true,
                        };
                        if selected {
                            visit(ResolvedName::member("RULE", key), value);
                        }
                    }
                }
            }
            VariableName::Ip
            | VariableName::Session
            | VariableName::User
            | VariableName::Global
            | VariableName::Resource => {
                use crate::engine::persistent::Persistent;
                let collection = match name {
                    VariableName::Ip => Persistent::Ip,
                    VariableName::Session => Persistent::Session,
                    VariableName::User => Persistent::User,
                    VariableName::Global => Persistent::Global,
                    _ => Persistent::Resource,
                };
                if let Some(vars) = self.context.and_then(|c| c.vars.persistent.as_deref()) {
                    visit_collection(
                        visit,
                        &vars.values[collection.index()],
                        collection.name(),
                        selection,
                        true,
                    )
                }
            }
            VariableName::SessionId | VariableName::UserId => {
                use crate::engine::persistent::Persistent;
                let (label, collection) = if name == VariableName::SessionId {
                    ("SESSIONID", Persistent::Session)
                } else {
                    ("USERID", Persistent::User)
                };
                let key = self
                    .context
                    .and_then(|c| c.vars.persistent.as_deref())
                    .and_then(|p| p.keys[collection.index()].as_deref());
                if let Some(key) = key {
                    scalar(visit, label, key)
                }
            }
            VariableName::WebAppId => {
                if let Some(context) = self.context {
                    scalar(visit, "WEBAPPID", context.web_app)
                }
            }
            // Nothing here is a web server that logs.
            VariableName::WebserverErrorLog => {}
            VariableName::ResponseBody => scalar(visit, "RESPONSE_BODY", response.body_str()),
            VariableName::ResponseContentType => {
                scalar(visit, "RESPONSE_CONTENT_TYPE", &response.content_type)
            }
            VariableName::ResponseHeaders => visit_collection(
                visit,
                &response.headers,
                "RESPONSE_HEADERS",
                selection,
                true,
            ),
            VariableName::ResponseHeadersNames => visit_names(
                visit,
                &[&response.headers],
                "RESPONSE_HEADERS_NAMES",
                selection,
            ),

            // TX collection
            VariableName::Xml => self.visit_xml("XML", selection, visit),
            VariableName::RequestXml => self.visit_xml("REQUEST_XML", selection, visit),

            VariableName::Tx => {
                let tx: &'a TxCollection = self.tx;
                match selection {
                    Some(Selection::Key(key)) => keyed(visit, "TX", key, tx.values(key)),
                    Some(Selection::Regex(pattern)) => members(visit, "TX", tx.iter_regex(pattern)),
                    None => members(visit, "TX", tx.iter()),
                }
            }

            // Client/Server info
            VariableName::RemoteAddr => scalar(visit, "REMOTE_ADDR", &request.client_ip),
            VariableName::RemotePort => {
                scalar(visit, "REMOTE_PORT", request.client_port.to_string())
            }
            // As v3 fills them from the request: SERVER_NAME from the Host
            // header unless the embedder named the server, REMOTE_HOST as the
            // client's address (no reverse lookup), AUTH_TYPE as the scheme
            // of the Authorization header.
            VariableName::ServerName => match request.headers.values("host").first() {
                Some(host) if request.server_name.is_empty() => {
                    scalar(visit, "SERVER_NAME", server_name(host))
                }
                _ => scalar(visit, "SERVER_NAME", &request.server_name),
            },
            VariableName::RemoteHost => scalar(visit, "REMOTE_HOST", &request.client_ip),
            VariableName::AuthType => {
                if let Some(credentials) = request.headers.values("authorization").first() {
                    let scheme = credentials.trim_start().split([' ', '\t']).next();
                    scalar(visit, "AUTH_TYPE", scheme.unwrap_or_default())
                }
            }
            VariableName::ServerAddr => scalar(visit, "SERVER_ADDR", &request.server_addr),
            VariableName::ServerPort => {
                scalar(visit, "SERVER_PORT", request.server_port.to_string())
            }

            // Matched variables
            VariableName::MatchedVar => {
                if let Some(v) = self.matched_var {
                    scalar(visit, "MATCHED_VAR", v)
                }
            }
            VariableName::MatchedVars => {
                let matched_vars: &'a [(String, String)] = self.matched_vars;
                members(
                    visit,
                    "MATCHED_VARS",
                    matched_vars.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                );
            }
            VariableName::MatchedVarName => {
                if let Some((name, _)) = self.matched_vars.last() {
                    scalar(visit, "MATCHED_VAR_NAME", name)
                }
            }
            VariableName::MatchedVarsNames => {
                let matched_vars: &'a [(String, String)] = self.matched_vars;
                members(
                    visit,
                    "MATCHED_VARS_NAMES",
                    matched_vars.iter().map(|(k, _)| (k.as_str(), k.as_str())),
                );
            }

            // Default - empty
            _ => {}
        }
    }

    /// Visit an `XML:` target against the flattened XML body.
    ///
    /// The XML body processor flattens element text to `xml.<path>` and
    /// attributes to `xml.<path>.@<name>` in its own collection. `XML:/*` and
    /// `XML://@*` are exactly those two sets, so they are answered from the
    /// flattening rather than by evaluating XPath.
    ///
    /// Values are reported under their XPath-style name -- `xml.order.item.@id`
    /// is reported as `XML:/order/item/@id` -- so `%{MATCHED_VAR_NAME}` in a
    /// rule's `logdata` names the node the way the rule addressed it.
    fn visit_xml<'s>(
        &self,
        variable: &'static str,
        selection: &Option<Selection>,
        visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    ) where
        'a: 's,
    {
        let Some(target) = XmlTarget::from_selection(selection.as_ref()) else {
            // An XPath expression this engine cannot express. Reported when the
            // rules load, so there is nothing to say per request.
            return;
        };

        let request: &'a RequestData = self.request;
        for (name, value) in request.xml.iter() {
            let Some(path) = name.strip_prefix("xml.") else {
                continue;
            };
            // An XML element name cannot begin with `@`, so `.@` only ever
            // marks the attribute segment this processor appends.
            let is_attribute = path.contains(".@");
            let wanted = match target {
                XmlTarget::Elements => !is_attribute,
                XmlTarget::Attributes => is_attribute,
                XmlTarget::All => true,
            };
            if wanted {
                visit(
                    ResolvedName::member(variable, format!("/{}", path.replace('.', "/"))),
                    Cow::Borrowed(value),
                );
            }
        }
    }
}

/// Visit a collection's selected values, straight from the collection.
/// `lowercase_key` looks a key selection up case-insensitively (HTTP headers).
fn visit_collection<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collection: &'s HashMapCollection,
    prefix: &'static str,
    selection: &'s Option<Selection>,
    lowercase_key: bool,
) {
    match selection {
        Some(Selection::Key(key)) if lowercase_key => {
            let lookup = if key.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(key.to_ascii_lowercase())
            } else {
                Cow::Borrowed(key.as_str())
            };
            keyed(visit, prefix, key, collection.values(&lookup));
        }
        // A key selects regardless of case, as in v3 (and Coraza): a
        // backend that reads names without case (ASP.NET's `Request["id"]`)
        // takes `ID=` for `id`. Each key found is named as it is.
        Some(Selection::Key(key)) => {
            for (name, values) in collection.entries() {
                if same_key(name, key) {
                    for value in values {
                        visit(ResolvedName::member(prefix, name), Cow::Borrowed(value));
                    }
                }
            }
        }
        Some(Selection::Regex(pattern)) => members(visit, prefix, collection.iter_regex(pattern)),
        None => members(visit, prefix, collection.iter()),
    }
}

/// Visit a `*_NAMES` collection: the values are the keys of the backing
/// collection(s), one entry per stored value (duplicates preserved,
/// matching ModSecurity).
fn visit_names<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collections: &[&'s HashMapCollection],
    prefix: &'static str,
    selection: &Option<Selection>,
) {
    for collection in collections {
        for (key, _) in collection.iter() {
            let selected = match selection {
                Some(Selection::Key(sel)) => same_key(key, sel),
                Some(Selection::Regex(pattern)) => pattern.is_match(key),
                None => true,
            };
            if selected {
                visit(ResolvedName::member(prefix, key), Cow::Borrowed(key));
            }
        }
    }
}

/// The name PHP files a request argument or cookie sent as `name` under
/// (`php_register_variable_ex`): cut at a NUL, leading spaces dropped, and
/// up to the first `[` each space and `.` made `_`; a `[` that no `]`
/// follows is made `_` too, and what follows it is kept, as is an array
/// index. `None` when that is `name` itself, or when PHP drops the
/// argument (nothing left, or a name that starts with `[`).
pub(crate) fn php_name(name: &str) -> Option<String> {
    if !name.bytes().any(|b| matches!(b, b' ' | b'.' | b'[' | 0)) {
        return None;
    }
    let sent = name;
    let name = name.split('\0').next().unwrap_or_default();
    let name = name.trim_start_matches(' ');
    let bracket = name.find('[');
    if name.is_empty() || bracket == Some(0) {
        return None;
    }
    let (base, rest) = name.split_at(bracket.unwrap_or(name.len()));
    let mut php: String = base
        .chars()
        .map(|c| if c == ' ' || c == '.' { '_' } else { c })
        .collect();
    match rest.strip_prefix('[') {
        Some(after) if !after.contains(']') => {
            php.push('_');
            php.push_str(after);
        }
        _ => php.push_str(rest),
    }
    (php != sent).then_some(php)
}

/// [`visit_collection`] for request arguments, cookies and files, which a PHP
/// backend reads under another name ([`php_name`]) when `php`: a key or
/// regex selection also finds the values sent under a name PHP files under
/// it (`user.id=` is `$_GET['user_id']`), as Coraza does. The values are
/// named as sent; a whole collection, its count and its limits are as
/// stored.
fn visit_php_collection<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collection: &'s HashMapCollection,
    prefix: &'static str,
    selection: &'s Option<Selection>,
    php: bool,
) {
    visit_collection(visit, collection, prefix, selection, false);
    if !php || selection.is_none() {
        return;
    }
    let found = |name: &str, alias: &str| match selection {
        Some(Selection::Key(key)) => !same_key(name, key) && same_key(alias, key),
        Some(Selection::Regex(pattern)) => !pattern.is_match(name) && pattern.is_match(alias),
        None => false,
    };
    for (name, values) in collection.entries() {
        if php_name(name).is_some_and(|alias| found(name, &alias)) {
            for value in values {
                visit(ResolvedName::member(prefix, name), Cow::Borrowed(value));
            }
        }
    }
}

/// The names PHP files the keys of `collection` under, where they differ
/// from the keys ([`php_name`]): `*_NAMES` lists both, as Coraza does. A
/// key selection finds the names sent under the one it gives.
fn visit_php_names<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    collection: &'s HashMapCollection,
    prefix: &'static str,
    selection: &Option<Selection>,
) {
    for (key, _) in collection.iter() {
        let Some(alias) = php_name(key) else {
            continue;
        };
        match selection {
            Some(Selection::Key(sel)) => {
                if !same_key(key, sel) && same_key(&alias, sel) {
                    visit(ResolvedName::member(prefix, key), Cow::Borrowed(key));
                }
            }
            Some(Selection::Regex(pattern)) => {
                if !pattern.is_match(key) && pattern.is_match(&alias) {
                    visit(ResolvedName::member(prefix, key), Cow::Owned(alias));
                }
            }
            None => visit(ResolvedName::member(prefix, key), Cow::Owned(alias)),
        }
    }
}

/// Visit every `(key, value)` of a collection, named `PREFIX:key`.
fn members<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    prefix: &'static str,
    entries: impl Iterator<Item = (&'s str, &'s str)>,
) {
    for (k, v) in entries {
        visit(ResolvedName::member(prefix, k), Cow::Borrowed(v));
    }
}

/// Whether a collection's key `name` is the key `selected`, case aside:
/// ASCII case as v3 ignores it, and Unicode's simple case folding for a key
/// that is not ASCII (`iſ_admin` is `IS_ADMIN` to a backend comparing
/// names that way, as .NET's `OrdinalIgnoreCase` does).
pub(crate) fn same_key(name: &str, selected: &str) -> bool {
    if name.is_ascii() && selected.is_ascii() {
        return name.eq_ignore_ascii_case(selected);
    }
    let fold = |s: &str| -> String { s.to_uppercase().to_lowercase() };
    fold(name) == fold(selected)
}

/// Visit every value a `PREFIX:key` selection found, named as the rule wrote
/// the key.
fn keyed<'s>(
    visit: &mut impl FnMut(ResolvedName<'s>, Cow<'s, str>),
    prefix: &'static str,
    key: &'s str,
    values: &'s [String],
) {
    for v in values {
        visit(ResolvedName::member(prefix, key), Cow::Borrowed(v.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use crate::parser::TargetExclusion;

    #[test]
    fn unix_times_become_utc_dates() {
        let at = |secs| super::utc(secs);
        let date = |c: super::Clock| {
            (
                c.year, c.month, c.day, c.hour, c.minute, c.second, c.weekday,
            )
        };
        assert_eq!(date(at(0)), (1970, 1, 1, 0, 0, 0, 4));
        // A leap day, a Tuesday.
        assert_eq!(date(at(951_782_400)), (2000, 2, 29, 0, 0, 0, 2));
        assert_eq!(date(at(1_700_000_000)), (2023, 11, 14, 22, 13, 20, 2));
        // The last second of a year, a Sunday.
        assert_eq!(date(at(1_704_067_199)), (2023, 12, 31, 23, 59, 59, 7));
        // Before 1970.
        assert_eq!(date(at(-1)), (1969, 12, 31, 23, 59, 59, 3));
        // Every day from 1900 to 2100 follows the one before.
        let mut previous = at(-2_208_988_800);
        assert_eq!(date(previous), (1900, 1, 1, 0, 0, 0, 1));
        for day in 1..73_049 {
            let c = at(-2_208_988_800 + day * 86_400);
            let next_day = previous.day + 1 == c.day && previous.month == c.month;
            let next_month = c.day == 1 && (previous.month % 12 + 1 == c.month);
            assert!(next_day || next_month, "{previous:?} then {c:?}");
            assert_eq!(c.weekday, previous.weekday % 7 + 1);
            previous = c;
        }
        assert_eq!(date(previous), (2099, 12, 31, 0, 0, 0, 4));
    }

    /// Whether `exclusion` leaves out a value named `key` in its rendered form.
    fn exclusion_matches(key: &str, exclusion: &str) -> bool {
        let e = TargetExclusion::parse(exclusion);
        match key.split_once(':') {
            Some((collection, member)) => e.matches(collection, Some(member)),
            None => e.matches(key, None),
        }
    }

    #[test]
    fn test_invalid_exclusion_regex_excludes_nothing() {
        assert!(!exclusion_matches("ARGS:x", "ARGS:/(unclosed/"));
        assert!(!exclusion_matches("ARGS:(unclosed", "ARGS:/(unclosed/"));
    }

    #[test]
    fn test_exclusion_exact_key() {
        assert!(exclusion_matches("ARGS:password", "ARGS:password"));
        assert!(exclusion_matches("ARGS:Password", "ARGS:password"));
        // Must NOT be a prefix/substring match.
        assert!(!exclusion_matches("ARGS:password2", "ARGS:password"));
        assert!(!exclusion_matches("ARGS:xpassword", "ARGS:password"));
        // Different collection.
        assert!(!exclusion_matches(
            "REQUEST_COOKIES:password",
            "ARGS:password"
        ));
        // A keyed exclusion cannot select a scalar variable.
        assert!(!exclusion_matches("ARGS", "ARGS:password"));
    }

    #[test]
    fn test_exclusion_regex_key() {
        // CRS pattern: SecRuleUpdateTargetById 941100 "!REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        assert!(exclusion_matches(
            "REQUEST_COOKIES:_ga_ABC123",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
        assert!(exclusion_matches(
            "REQUEST_COOKIES:_GA",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
        assert!(!exclusion_matches(
            "REQUEST_COOKIES:session",
            r"REQUEST_COOKIES:/^_ga(?:_\w+)?$/"
        ));
    }

    #[test]
    fn test_exclusion_whole_collection() {
        assert!(exclusion_matches("ARGS:anything", "ARGS"));
        assert!(exclusion_matches("ARGS", "ARGS"));
        assert!(!exclusion_matches("ARGS_NAMES:anything", "ARGS"));
    }
}
