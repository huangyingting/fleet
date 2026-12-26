//! Variable parsing for SecRule.
//!
//! Optimized with perfect hash function for O(1) variable name lookup.

use crate::error::{Error, Result};
use crate::variables::KeyRegex;

/// A variable specification in a SecRule.
#[derive(Debug, Clone)]
pub struct VariableSpec {
    /// The variable name.
    pub name: VariableName,
    /// Optional selection (e.g., ARGS:foo or ARGS:/^user/).
    pub selection: Option<Selection>,
    /// Count mode (& prefix).
    pub count_mode: bool,
    /// Exclusions (e.g., !ARGS:foo).
    pub exclusions: Vec<TargetExclusion>,
}

impl VariableSpec {
    /// The name a count of this target (`&ARGS:id`) is reported under: the
    /// target without its `&`, as ModSecurity v3 names it, with a regular
    /// expression as `ARGS:regex(^id)`.
    pub fn counted_name(&self) -> String {
        let variable = self.name.seclang_name();
        match &self.selection {
            None => variable.to_owned(),
            Some(Selection::Key(key)) => format!("{variable}:{key}"),
            Some(Selection::Regex(pattern)) => format!("{variable}:regex({})", pattern.as_str()),
        }
    }
}

/// A target a rule leaves out (`!ARGS:password`, `!REQUEST_COOKIES:/__utm/`, or
/// one added by `SecRuleUpdateTargetById`), read once, with the rule: it is
/// tested against every value the rule resolves.
///
/// The forms ModSecurity accepts:
/// - `COLLECTION:key`: that member (the key compared case-insensitively);
/// - `COLLECTION:/regex/`: the members whose key the expression finds
///   ([`KeyRegex`]);
/// - `COLLECTION`: the whole collection.
#[derive(Debug, Clone, PartialEq)]
pub struct TargetExclusion {
    /// As written, without the `!`.
    pub text: String,
    collection: String,
    member: Option<ExcludedMember>,
}

#[derive(Debug, Clone, PartialEq)]
enum ExcludedMember {
    Key(String),
    Regex(KeyRegex),
}

impl TargetExclusion {
    /// Read an exclusion's text (without its `!`), one
    /// [`try_parse`](Self::try_parse) accepted.
    pub fn parse(text: &str) -> Self {
        Self::try_parse(text).unwrap_or_else(|_| Self {
            text: text.to_string(),
            collection: text.to_string(),
            member: None,
        })
    }

    /// Read an exclusion's text (without its `!`), refusing a malformed
    /// quoted key.
    pub fn try_parse(text: &str) -> Result<Self> {
        let (collection, member) = match text.split_once(':') {
            Some((collection, sel)) => {
                let member = match key_selector(sel)? {
                    KeySelector::Regex(pattern) => ExcludedMember::Regex(KeyRegex::new(pattern)),
                    KeySelector::Key(key) => ExcludedMember::Key(key.to_string()),
                };
                (collection, Some(member))
            }
            None => (text, None),
        };
        Ok(Self {
            text: text.to_string(),
            collection: collection.to_string(),
            member,
        })
    }

    /// Whether a resolved value of `collection` (and `member`, for a member of
    /// one) is left out.
    pub fn matches(&self, collection: &str, member: Option<&str>) -> bool {
        if !collection.eq_ignore_ascii_case(&self.collection) {
            return false;
        }
        match (&self.member, member) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(ExcludedMember::Key(wanted)), Some(key)) => key.eq_ignore_ascii_case(wanted),
            (Some(ExcludedMember::Regex(re)), Some(key)) => re.is_match(key),
        }
    }

    /// The expression that selects the members it leaves out, for an
    /// exclusion written `COLLECTION:/regex/`.
    pub fn key_regex(&self) -> Option<&KeyRegex> {
        match &self.member {
            Some(ExcludedMember::Regex(re)) => Some(re),
            _ => None,
        }
    }
}

/// Selection mode for collection variables.
#[derive(Debug, Clone)]
pub enum Selection {
    /// Static key selection (ARGS:foo).
    Key(String),
    /// Regex key selection (ARGS:/^user/), compiled as the rule is read.
    Regex(KeyRegex),
}

/// Variable names supported by ModSecurity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VariableName {
    // Request variables
    /// `ARGS`
    Args,
    /// `ARGS_GET`
    ArgsGet,
    /// `ARGS_POST`
    ArgsPost,
    /// `ARGS_PATH` (Coraza): what `@restpath` took from the path.
    ArgsPath,
    /// `ARGS_NAMES`
    ArgsNames,
    /// `ARGS_GET_NAMES`
    ArgsGetNames,
    /// `ARGS_POST_NAMES`
    ArgsPostNames,
    /// `ARGS_COMBINED_SIZE`
    ArgsCombinedSize,
    /// `REQUEST_URI`
    RequestUri,
    /// `REQUEST_URI_RAW`
    RequestUriRaw,
    /// `REQUEST_FILENAME`
    RequestFilename,
    /// `REQUEST_BASENAME`
    RequestBasename,
    /// `PATH_INFO`: in v3, the decoded path, as `REQUEST_FILENAME`.
    PathInfo,
    /// `REQUEST_LINE`
    RequestLine,
    /// `REQUEST_METHOD`
    RequestMethod,
    /// `REQUEST_PROTOCOL`
    RequestProtocol,
    /// `REQUEST_HEADERS`
    RequestHeaders,
    /// `REQUEST_HEADERS_NAMES`
    RequestHeadersNames,
    /// `REQUEST_COOKIES`
    RequestCookies,
    /// `REQUEST_COOKIES_NAMES`
    RequestCookiesNames,
    /// `REQUEST_BODY`
    RequestBody,
    /// `REQUEST_BODY_LENGTH`
    RequestBodyLength,
    /// `JSON` (Coraza): kept for compatibility; it holds nothing, in Coraza
    /// as here.
    Json,
    /// `RESPONSE_ARGS` (Coraza): the response's JSON body, flattened.
    ResponseArgs,
    /// `RESPONSE_XML` (Coraza): empty, as Coraza's XML response processor
    /// leaves it.
    ResponseXml,
    /// `RES_BODY_PROCESSOR` (Coraza): the response body processor chosen.
    ResBodyProcessor,
    /// `RES_BODY_ERROR` (Coraza): 1 when the response body processor failed.
    ResBodyError,
    /// `RES_BODY_ERROR_MSG` (Coraza): why.
    ResBodyErrorMsg,
    /// `RES_BODY_PROCESSOR_ERROR` (Coraza): as `RES_BODY_ERROR`.
    ResBodyProcessorError,
    /// `RES_BODY_PROCESSOR_ERROR_MSG` (Coraza): as `RES_BODY_ERROR_MSG`.
    ResBodyProcessorErrorMsg,
    /// `ARGUMENTS_LIMIT_REACHED` (Coraza): 1 when arguments were dropped
    /// over SecArgumentsLimit.
    ArgumentsLimitReached,
    /// `URI_PARSE_ERROR` (Coraza): 1 when the request target did not parse.
    UriParseError,
    /// Request body exceeded its configured limit.
    InboundDataError,
    /// Response body exceeded its configured limit.
    OutboundDataError,
    /// `QUERY_STRING`
    QueryString,

    // Response variables
    /// `RESPONSE_STATUS`
    ResponseStatus,
    /// `RESPONSE_PROTOCOL`
    ResponseProtocol,
    /// `RESPONSE_HEADERS`
    ResponseHeaders,
    /// `RESPONSE_HEADERS_NAMES`
    ResponseHeadersNames,
    /// `RESPONSE_BODY`
    ResponseBody,
    /// `RESPONSE_CONTENT_TYPE`
    ResponseContentType,
    /// `RESPONSE_CONTENT_LENGTH`
    ResponseContentLength,

    // Server/Client info
    /// `REMOTE_ADDR`
    RemoteAddr,
    /// `REMOTE_PORT`
    RemotePort,
    /// `REMOTE_HOST`
    RemoteHost,
    /// `REMOTE_USER`
    RemoteUser,
    /// `SERVER_ADDR`
    ServerAddr,
    /// `SERVER_PORT`
    ServerPort,
    /// `SERVER_NAME`
    ServerName,

    // Collections
    /// `TX`
    Tx,
    /// `SESSION`
    Session,
    /// `ENV`
    Env,
    /// `IP`
    Ip,
    /// `GLOBAL`
    Global,
    /// `RESOURCE`
    Resource,
    /// `USER`
    User,
    /// `GEO`
    Geo,

    // Matched data
    /// `MATCHED_VAR`
    MatchedVar,
    /// `MATCHED_VARS`
    MatchedVars,
    /// `MATCHED_VAR_NAME`
    MatchedVarName,
    /// `MATCHED_VARS_NAMES`
    MatchedVarsNames,

    // Time variables
    /// `TIME`
    Time,
    /// `TIME_EPOCH`
    TimeEpoch,
    /// `TIME_DAY`
    TimeDay,
    /// `TIME_HOUR`
    TimeHour,
    /// `TIME_MIN`
    TimeMin,
    /// `TIME_SEC`
    TimeSec,
    /// `TIME_WDAY`
    TimeWday,
    /// `TIME_MON`
    TimeMon,
    /// `TIME_YEAR`
    TimeYear,

    // Files
    /// `FILES`
    Files,
    /// `FILES_SIZES`
    FilesSizes,
    /// `FILES_TMPNAMES`
    FilesTmpnames,
    /// `FILES_TMP_CONTENT`: what was written of each uploaded file.
    FilesTmpContent,
    /// `FILES_COMBINED_SIZE`
    FilesCombinedSize,
    /// `FILES_NAMES`
    FilesNames,

    // Special
    /// `UNIQUE_ID`
    UniqueId,
    /// `INBOUND_ANOMALY_SCORE` — running inbound anomaly total.
    InboundAnomalyScore,
    /// `OUTBOUND_ANOMALY_SCORE` — running outbound anomaly total.
    OutboundAnomalyScore,
    /// `DURATION`
    Duration,
    /// `MULTIPART_BOUNDARY_QUOTED` — the multipart boundary was quoted.
    MultipartBoundaryQuoted,
    /// `MULTIPART_BOUNDARY_WHITESPACE` — whitespace surrounded the boundary.
    MultipartBoundaryWhitespace,
    /// `MULTIPART_DATA_AFTER` — content followed the terminating boundary.
    MultipartDataAfter,
    /// `MULTIPART_DATA_BEFORE` — content preceded the first boundary.
    MultipartDataBefore,
    /// `MULTIPART_FILE_LIMIT_EXCEEDED` — more files than the configured limit.
    MultipartFileLimitExceeded,
    /// `MULTIPART_HEADER_FOLDING` — a part header used line folding.
    MultipartHeaderFolding,
    /// `MULTIPART_INVALID_HEADER_FOLDING` — malformed header folding.
    MultipartInvalidHeaderFolding,
    /// `MULTIPART_INVALID_PART` — a part could not be parsed.
    MultipartInvalidPart,
    /// `MULTIPART_INVALID_QUOTING` — malformed quoting in a part header.
    MultipartInvalidQuoting,
    /// `MULTIPART_LF_LINE` — a line ended with LF rather than CRLF.
    MultipartLfLine,
    /// `MULTIPART_CRLF_LF_LINES` — both CRLF and LF line endings were used.
    MultipartCrlfLfLines,
    /// `MULTIPART_MISSING_SEMICOLON` — a part header omitted a semicolon.
    MultipartMissingSemicolon,
    /// `MULTIPART_STRICT_ERROR` — any of the strict multipart checks failed.
    MultipartStrictError,
    /// `MULTIPART_UNMATCHED_BOUNDARY` — a boundary did not match the declared one.
    MultipartUnmatchedBoundary,
    /// `MULTIPART_PART_HEADERS`
    MultipartPartHeaders,
    /// `MULTIPART_NAME` — the name of every multipart part.
    MultipartName,
    /// `MULTIPART_FILENAME` — the filename of every multipart part that has one.
    MultipartFilename,
    /// `MULTIPART_FILENAME_CHARSET` — the charset of every `filename*`.
    MultipartFilenameCharset,
    /// `MULTIPART_FILENAME_LANGUAGE` — the language of every `filename*`
    /// that gives one.
    MultipartFilenameLanguage,
    /// `MULTIPART_DUPLICATE_PART_HEADER` — a part repeated a header or parameter.
    MultipartDuplicatePartHeader,

    // XML
    /// `XML`
    Xml,
    /// `REQUEST_XML` (Coraza): `XML` under its own name.
    RequestXml,

    // Web server
    /// `WEBSERVER_ERROR_LOG` — messages the web server logged for this transaction.
    WebserverErrorLog,
    /// `HIGHEST_SEVERITY`
    HighestSeverity,
    /// `STATUS_LINE`: the response status, as v3 gives it.
    StatusLine,
    /// `STATUS`: the response status (v3).
    Status,
    /// `RULE`: the running rule's `id`, `rev`, `severity`, `msg` and
    /// `logdata`.
    Rule,
    /// `URLENCODED_ERROR`: `1` when an argument of the query string or a
    /// urlencoded body has a `%` not followed by two hex digits.
    UrlencodedError,
    /// `MODSEC_BUILD`: the ModSecurity version this engine follows, as a
    /// number (v3's `MODSECURITY_VERSION_NUM` layout).
    ModsecBuild,
    /// `MSC_PCRE_ERROR`: a regex match failed (never: regexes here run in
    /// linear time, with no match limit to reach).
    MscPcreError,
    /// `MSC_PCRE_LIMITS_EXCEEDED`: a regex match hit PCRE's limits (never,
    /// as above).
    MscPcreLimitsExceeded,
    /// `SESSIONID`: the SESSION collection's key (`setsid`).
    SessionId,
    /// `USERID`: the USER collection's key (`setuid`).
    UserId,
    /// `WEBAPPID`: `SecWebAppId`.
    WebAppId,
    /// `MULTIPART_SEMICOLON_MISSING`: v3's other name for
    /// `MULTIPART_MISSING_SEMICOLON`.
    MultipartSemicolonMissing,
    /// `FULL_REQUEST`
    FullRequest,
    /// `FULL_REQUEST_LENGTH`
    FullRequestLength,

    // Auth
    /// `AUTH_TYPE`
    AuthType,

    // Request body processing
    /// `REQBODY_PROCESSOR`
    ReqBodyProcessor,
    /// `REQBODY_ERROR`
    ReqBodyError,
    /// `REQBODY_ERROR_MSG`
    ReqBodyErrorMsg,
    /// `REQBODY_PROCESSOR_ERROR`
    ReqBodyProcessorError,
    /// `REQBODY_PROCESSOR_ERROR_MSG`
    ReqBodyProcessorErrorMsg,

    // Multipart strict
    /// `MULTIPART_STRICT_ERROR`, as [`VariableName::MultipartStrictError`],
    /// which the parser now produces; resolved the same way.
    MultipartStrictCheck,
}

/// Which part of a flattened XML body an `XML:` selector refers to.
///
/// ModSecurity selects XML through XPath. This engine has no XPath evaluator
/// and flattens XML bodies into `ARGS` instead, but the two selectors the OWASP
/// CRS actually writes -- `XML:/*` for element content and `XML://@*` for
/// attributes -- map onto that flattening exactly, and between them account for
/// every `XML:` target in the stock rule set. Resolving those two costs nothing
/// at request time and needs no XPath engine.
///
/// Anything else is genuinely unsupported and is reported when the rules load,
/// rather than resolving to nothing and leaving the rule silently dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlTarget {
    /// `XML:/*` -- element text.
    Elements,
    /// `XML://@*` -- attribute values.
    Attributes,
    /// A bare `XML` with no selector: everything extracted from the body.
    All,
}

impl XmlTarget {
    /// Interpret an `XML:` selector, or `None` if this engine cannot express it.
    pub fn from_selection(selection: Option<&Selection>) -> Option<Self> {
        match selection {
            None => Some(XmlTarget::All),
            Some(Selection::Key(sel)) => match sel.trim() {
                "/*" => Some(XmlTarget::Elements),
                "//@*" => Some(XmlTarget::Attributes),
                _ => None,
            },
            // `XML:/foo/` parses as a regex selection because of the
            // delimiters, but an XPath expression is not a key regex.
            Some(Selection::Regex(_)) => None,
        }
    }
}

impl VariableName {
    /// Whether the resolver can produce a value for this variable.
    ///
    /// A variable the parser accepts but the resolver has no arm for silently
    /// resolves to nothing, which makes a rule targeting it dead. Callers use
    /// this to say so at load time instead of leaving it to be discovered from
    /// traffic. The match is deliberately exhaustive: a new variant will not
    /// compile until it has been classified here.
    pub fn is_implemented(&self) -> bool {
        match self {
            VariableName::Xml
            | VariableName::Args
            | VariableName::ArgsGet
            | VariableName::ArgsPost
            | VariableName::ArgsPath
            | VariableName::ArgsNames
            | VariableName::ArgsGetNames
            | VariableName::ArgsPostNames
            | VariableName::ArgsCombinedSize
            | VariableName::RequestUri
            | VariableName::RequestUriRaw
            | VariableName::RequestFilename
            | VariableName::RequestBasename
            | VariableName::PathInfo
            | VariableName::RequestLine
            | VariableName::FullRequest
            | VariableName::FullRequestLength
            | VariableName::RequestMethod
            | VariableName::RequestProtocol
            | VariableName::RequestHeaders
            | VariableName::RequestHeadersNames
            | VariableName::RequestCookies
            | VariableName::RequestCookiesNames
            | VariableName::RequestBody
            | VariableName::InboundDataError
            | VariableName::ArgumentsLimitReached
            | VariableName::UriParseError
            | VariableName::ResponseArgs
            | VariableName::ResponseXml
            | VariableName::Json
            | VariableName::ResBodyProcessor
            | VariableName::ResBodyError
            | VariableName::ResBodyErrorMsg
            | VariableName::ResBodyProcessorError
            | VariableName::ResBodyProcessorErrorMsg
            | VariableName::RequestXml
            | VariableName::RequestBodyLength
            | VariableName::QueryString
            | VariableName::ResponseStatus
            | VariableName::ResponseHeaders
            | VariableName::OutboundDataError
            | VariableName::ResponseBody
            | VariableName::ResponseContentType
            | VariableName::RemoteAddr
            | VariableName::RemotePort
            | VariableName::ServerAddr
            | VariableName::ServerPort
            | VariableName::ServerName
            | VariableName::Tx
            | VariableName::MatchedVar
            | VariableName::MatchedVars
            | VariableName::MatchedVarName
            | VariableName::MatchedVarsNames
            | VariableName::Files
            | VariableName::FilesNames
            | VariableName::FilesSizes
            | VariableName::FilesCombinedSize
            | VariableName::UniqueId
            | VariableName::MultipartPartHeaders
            | VariableName::MultipartName
            | VariableName::MultipartFilename
            | VariableName::MultipartFilenameCharset
            | VariableName::MultipartFilenameLanguage
            | VariableName::MultipartDuplicatePartHeader
            | VariableName::ReqBodyProcessor
            | VariableName::ReqBodyError
            | VariableName::ReqBodyErrorMsg
            | VariableName::ReqBodyProcessorError
            | VariableName::ReqBodyProcessorErrorMsg
            | VariableName::MultipartBoundaryQuoted
            | VariableName::MultipartBoundaryWhitespace
            | VariableName::MultipartCrlfLfLines
            | VariableName::MultipartDataAfter
            | VariableName::MultipartDataBefore
            | VariableName::MultipartFileLimitExceeded
            | VariableName::MultipartHeaderFolding
            | VariableName::MultipartInvalidHeaderFolding
            | VariableName::MultipartInvalidPart
            | VariableName::MultipartInvalidQuoting
            | VariableName::MultipartLfLine
            | VariableName::MultipartMissingSemicolon
            | VariableName::MultipartStrictError
            | VariableName::MultipartStrictCheck
            | VariableName::MultipartUnmatchedBoundary
            | VariableName::ResponseHeadersNames
            | VariableName::Time
            | VariableName::TimeEpoch
            | VariableName::TimeDay
            | VariableName::TimeHour
            | VariableName::TimeMin
            | VariableName::TimeSec
            | VariableName::TimeWday
            | VariableName::TimeMon
            | VariableName::TimeYear
            | VariableName::Duration
            | VariableName::RemoteHost
            | VariableName::AuthType
            | VariableName::ResponseProtocol
            | VariableName::ResponseContentLength
            | VariableName::RemoteUser
            | VariableName::Env
            | VariableName::WebserverErrorLog
            | VariableName::HighestSeverity
            | VariableName::StatusLine
            | VariableName::Status
            | VariableName::Rule
            | VariableName::UrlencodedError
            | VariableName::ModsecBuild
            | VariableName::MscPcreError
            | VariableName::MscPcreLimitsExceeded
            | VariableName::MultipartSemicolonMissing
            | VariableName::Session
            | VariableName::Ip
            | VariableName::Global
            | VariableName::Resource
            | VariableName::User
            | VariableName::SessionId
            | VariableName::UserId
            | VariableName::WebAppId
            | VariableName::Geo
            | VariableName::FilesTmpnames
            | VariableName::FilesTmpContent => true,

            VariableName::InboundAnomalyScore | VariableName::OutboundAnomalyScore => false,
        }
    }
}

/// The variable names of the rule language, each with its variant: what the
/// parser reads a name with, and the name a variant is reported under.
macro_rules! variable_names {
    ($($label:literal => VariableName::$variant:ident),* $(,)?) => {
        /// The variable an (upper-case) name stands for.
        fn variable_named(name: &str) -> Option<VariableName> {
            match name {
                $($label => Some(VariableName::$variant),)*
                _ => None,
            }
        }

        impl VariableName {
            /// The name a rule writes this variable with.
            pub fn seclang_name(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)*
                    // Variants no rule can name.
                    Self::InboundAnomalyScore => "INBOUND_ANOMALY_SCORE",
                    Self::MultipartStrictCheck => "MULTIPART_STRICT_ERROR",
                    Self::OutboundAnomalyScore => "OUTBOUND_ANOMALY_SCORE",
                }
            }
        }
    };
}

variable_names! {
    "ARGS" => VariableName::Args,
    "ARGS_GET" => VariableName::ArgsGet,
    "ARGS_POST" => VariableName::ArgsPost,
    "ARGS_PATH" => VariableName::ArgsPath,
    "ARGS_NAMES" => VariableName::ArgsNames,
    "ARGS_GET_NAMES" => VariableName::ArgsGetNames,
    "ARGS_POST_NAMES" => VariableName::ArgsPostNames,
    "ARGS_COMBINED_SIZE" => VariableName::ArgsCombinedSize,
    "REQUEST_URI" => VariableName::RequestUri,
    "REQUEST_URI_RAW" => VariableName::RequestUriRaw,
    "REQUEST_FILENAME" => VariableName::RequestFilename,
    "REQUEST_BASENAME" => VariableName::RequestBasename,
    "PATH_INFO" => VariableName::PathInfo,
    "REQUEST_LINE" => VariableName::RequestLine,
    "REQUEST_METHOD" => VariableName::RequestMethod,
    "REQUEST_PROTOCOL" => VariableName::RequestProtocol,
    "REQUEST_HEADERS" => VariableName::RequestHeaders,
    "REQUEST_HEADERS_NAMES" => VariableName::RequestHeadersNames,
    "REQUEST_COOKIES" => VariableName::RequestCookies,
    "REQUEST_COOKIES_NAMES" => VariableName::RequestCookiesNames,
    "REQUEST_BODY" => VariableName::RequestBody,
    "INBOUND_DATA_ERROR" => VariableName::InboundDataError,
    "ARGUMENTS_LIMIT_REACHED" => VariableName::ArgumentsLimitReached,
    "RESPONSE_ARGS" => VariableName::ResponseArgs,
    "JSON" => VariableName::Json,
    "RESPONSE_XML" => VariableName::ResponseXml,
    "RES_BODY_PROCESSOR" => VariableName::ResBodyProcessor,
    "RES_BODY_ERROR" => VariableName::ResBodyError,
    "RES_BODY_ERROR_MSG" => VariableName::ResBodyErrorMsg,
    "RES_BODY_PROCESSOR_ERROR" => VariableName::ResBodyProcessorError,
    "RES_BODY_PROCESSOR_ERROR_MSG" => VariableName::ResBodyProcessorErrorMsg,
    "URI_PARSE_ERROR" => VariableName::UriParseError,
    "OUTBOUND_DATA_ERROR" => VariableName::OutboundDataError,
    "REQUEST_BODY_LENGTH" => VariableName::RequestBodyLength,
    "QUERY_STRING" => VariableName::QueryString,
    "RESPONSE_STATUS" => VariableName::ResponseStatus,
    "RESPONSE_PROTOCOL" => VariableName::ResponseProtocol,
    "RESPONSE_HEADERS" => VariableName::ResponseHeaders,
    "RESPONSE_HEADERS_NAMES" => VariableName::ResponseHeadersNames,
    "RESPONSE_BODY" => VariableName::ResponseBody,
    "RESPONSE_CONTENT_TYPE" => VariableName::ResponseContentType,
    "RESPONSE_CONTENT_LENGTH" => VariableName::ResponseContentLength,
    "REMOTE_ADDR" => VariableName::RemoteAddr,
    "REMOTE_PORT" => VariableName::RemotePort,
    "REMOTE_HOST" => VariableName::RemoteHost,
    "REMOTE_USER" => VariableName::RemoteUser,
    "SERVER_ADDR" => VariableName::ServerAddr,
    "SERVER_PORT" => VariableName::ServerPort,
    "SERVER_NAME" => VariableName::ServerName,
    "TX" => VariableName::Tx,
    "SESSION" => VariableName::Session,
    "ENV" => VariableName::Env,
    "IP" => VariableName::Ip,
    "GLOBAL" => VariableName::Global,
    "RESOURCE" => VariableName::Resource,
    "USER" => VariableName::User,
    "GEO" => VariableName::Geo,
    "MATCHED_VAR" => VariableName::MatchedVar,
    "MATCHED_VARS" => VariableName::MatchedVars,
    "MATCHED_VAR_NAME" => VariableName::MatchedVarName,
    "MATCHED_VARS_NAMES" => VariableName::MatchedVarsNames,
    "TIME" => VariableName::Time,
    "TIME_EPOCH" => VariableName::TimeEpoch,
    "TIME_DAY" => VariableName::TimeDay,
    "TIME_HOUR" => VariableName::TimeHour,
    "TIME_MIN" => VariableName::TimeMin,
    "TIME_SEC" => VariableName::TimeSec,
    "TIME_WDAY" => VariableName::TimeWday,
    "TIME_MON" => VariableName::TimeMon,
    "TIME_YEAR" => VariableName::TimeYear,
    "FILES" => VariableName::Files,
    "FILES_SIZES" => VariableName::FilesSizes,
    "FILES_TMPNAMES" => VariableName::FilesTmpnames,
    "FILES_TMP_CONTENT" => VariableName::FilesTmpContent,
    "FILES_COMBINED_SIZE" => VariableName::FilesCombinedSize,
    "FILES_NAMES" => VariableName::FilesNames,
    "UNIQUE_ID" => VariableName::UniqueId,
    "DURATION" => VariableName::Duration,
    "HIGHEST_SEVERITY" => VariableName::HighestSeverity,
    "STATUS_LINE" => VariableName::StatusLine,
    "STATUS" => VariableName::Status,
    "RULE" => VariableName::Rule,
    "SESSIONID" => VariableName::SessionId,
    "USERID" => VariableName::UserId,
    "WEBAPPID" => VariableName::WebAppId,
    "URLENCODED_ERROR" => VariableName::UrlencodedError,
    "MODSEC_BUILD" => VariableName::ModsecBuild,
    "MSC_PCRE_ERROR" => VariableName::MscPcreError,
    "MSC_PCRE_LIMITS_EXCEEDED" => VariableName::MscPcreLimitsExceeded,
    "MULTIPART_SEMICOLON_MISSING" => VariableName::MultipartSemicolonMissing,
    "WEBSERVER_ERROR_LOG" => VariableName::WebserverErrorLog,
    "FULL_REQUEST" => VariableName::FullRequest,
    "FULL_REQUEST_LENGTH" => VariableName::FullRequestLength,
    "AUTH_TYPE" => VariableName::AuthType,
    "XML" => VariableName::Xml,
    "REQUEST_XML" => VariableName::RequestXml,
    "REQBODY_PROCESSOR" => VariableName::ReqBodyProcessor,
    "REQBODY_ERROR" => VariableName::ReqBodyError,
    "REQBODY_ERROR_MSG" => VariableName::ReqBodyErrorMsg,
    "REQBODY_PROCESSOR_ERROR" => VariableName::ReqBodyProcessorError,
    "REQBODY_PROCESSOR_ERROR_MSG" => VariableName::ReqBodyProcessorErrorMsg,
    "MULTIPART_STRICT_ERROR" => VariableName::MultipartStrictError,
    "MULTIPART_BOUNDARY_QUOTED" => VariableName::MultipartBoundaryQuoted,
    "MULTIPART_BOUNDARY_WHITESPACE" => VariableName::MultipartBoundaryWhitespace,
    "MULTIPART_CRLF_LF_LINES" => VariableName::MultipartCrlfLfLines,
    "MULTIPART_DATA_AFTER" => VariableName::MultipartDataAfter,
    "MULTIPART_DATA_BEFORE" => VariableName::MultipartDataBefore,
    "MULTIPART_FILE_LIMIT_EXCEEDED" => VariableName::MultipartFileLimitExceeded,
    "MULTIPART_HEADER_FOLDING" => VariableName::MultipartHeaderFolding,
    "MULTIPART_INVALID_HEADER_FOLDING" => VariableName::MultipartInvalidHeaderFolding,
    "MULTIPART_INVALID_PART" => VariableName::MultipartInvalidPart,
    "MULTIPART_INVALID_QUOTING" => VariableName::MultipartInvalidQuoting,
    "MULTIPART_LF_LINE" => VariableName::MultipartLfLine,
    "MULTIPART_MISSING_SEMICOLON" => VariableName::MultipartMissingSemicolon,
    "MULTIPART_UNMATCHED_BOUNDARY" => VariableName::MultipartUnmatchedBoundary,
    "MULTIPART_PART_HEADERS" => VariableName::MultipartPartHeaders,
    "MULTIPART_NAME" => VariableName::MultipartName,
    "MULTIPART_FILENAME" => VariableName::MultipartFilename,
    "MULTIPART_FILENAME_CHARSET" => VariableName::MultipartFilenameCharset,
    "MULTIPART_FILENAME_LANGUAGE" => VariableName::MultipartFilenameLanguage,
    "MULTIPART_DUPLICATE_PART_HEADER" => VariableName::MultipartDuplicatePartHeader,
}

impl VariableName {
    /// Parse a variable name from a string.
    // Not `std::str::FromStr`: an unrecognised SecLang token is a plain
    // `None` here, not a parse error with a payload, and callers branch on
    // that. Implementing the trait would force an error type nobody uses.
    #[allow(clippy::should_implement_trait)]
    #[inline]
    pub fn from_str(s: &str) -> Option<Self> {
        // Fast path: check if already uppercase ASCII
        if s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            return variable_named(s);
        }
        // Slow path: need to uppercase
        let mut buf = [0u8; 64];
        let len = s.len().min(64);
        for (i, b) in s.bytes().take(len).enumerate() {
            buf[i] = b.to_ascii_uppercase();
        }
        let upper = std::str::from_utf8(&buf[..len]).ok()?;
        variable_named(upper)
    }

    /// Check if this variable is a collection.
    #[inline]
    pub fn is_collection(&self) -> bool {
        matches!(
            self,
            Self::Args
                | Self::ArgsGet
                | Self::ArgsPost
                | Self::ArgsPath
                | Self::ResponseArgs
                | Self::ResponseXml
                | Self::Json
                | Self::ArgsNames
                | Self::RequestHeaders
                | Self::RequestHeadersNames
                | Self::RequestCookies
                | Self::RequestCookiesNames
                | Self::ResponseHeaders
                | Self::ResponseHeadersNames
                | Self::Tx
                | Self::Session
                | Self::Env
                | Self::Rule
                | Self::WebserverErrorLog
                | Self::Ip
                | Self::Global
                | Self::Resource
                | Self::User
                | Self::Geo
                | Self::MatchedVars
                | Self::MatchedVarsNames
                | Self::Files
                | Self::FilesSizes
                | Self::FilesTmpnames
                | Self::FilesTmpContent
                | Self::FilesNames
                | Self::MultipartPartHeaders
                | Self::MultipartName
                | Self::MultipartFilename
                | Self::MultipartFilenameCharset
                | Self::MultipartFilenameLanguage
        )
    }
}

/// What follows a collection's `:`.
enum KeySelector<'a> {
    Key(&'a str),
    /// The expression, without its slashes.
    Regex(&'a str),
}

/// Read a collection key: `key`, `/regex/`, or either in single quotes
/// (`'key'`, `'/regex/'`), which may hold a `|`. As in ModSecurity v3, a
/// quote left open, text after the closing quote, or a quoted expression that
/// is empty or lacks its closing slash is refused.
fn key_selector(sel: &str) -> Result<KeySelector<'_>> {
    let Some(quoted) = sel.strip_prefix('\'') else {
        return Ok(
            if sel.len() > 2 && sel.starts_with('/') && sel.ends_with('/') {
                KeySelector::Regex(&sel[1..sel.len() - 1])
            } else {
                KeySelector::Key(sel)
            },
        );
    };
    let invalid = || {
        Error::parse(
            format!("Invalid collection key selector: {sel}"),
            String::new(),
        )
    };
    let inner = quoted.strip_suffix('\'').ok_or_else(invalid)?;
    if inner.contains('\'') {
        return Err(invalid());
    }
    match inner.strip_prefix('/') {
        Some(pattern) => match pattern.strip_suffix('/') {
            Some(pattern) if !pattern.is_empty() => Ok(KeySelector::Regex(pattern)),
            _ => Err(invalid()),
        },
        None => Ok(KeySelector::Key(inner)),
    }
}

/// The targets of `input`, separated by `|` or, as v3's scanner reads it,
/// `,` (`ARGS:user,ARGS:comment`). Neither separates inside a quoted key;
/// a `,` does not inside an unquoted `/regex/` key either (`{1,3}`), which
/// ends at a `/` before a separator, a blank or the end.
fn split_targets(input: &str) -> impl Iterator<Item = &str> {
    let bytes = input.as_bytes();
    let mut quoted = false;
    let mut regex = false;
    let mut start = 0;
    let mut parts = Vec::new();
    for (i, &c) in bytes.iter().enumerate() {
        match c {
            b'\'' if !regex => quoted = !quoted,
            b'/' if !quoted && i > 0 && bytes[i - 1] == b':' => regex = true,
            b'/' if regex => {
                regex = !matches!(bytes.get(i + 1), None | Some(b'|' | b',' | b' ' | b'\t'));
            }
            b'|' if !quoted => {
                // A `|` ends the target even inside a regex, as in v3.
                regex = false;
                parts.push(&input[start..i]);
                start = i + 1;
            }
            b',' if !quoted && !regex => {
                parts.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
        .into_iter()
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

/// Parse a variable specification string.
#[inline]
pub fn parse_variables(input: &str) -> Result<Vec<VariableSpec>> {
    let mut variables = Vec::with_capacity(4);
    let mut exclusions: Vec<TargetExclusion> = Vec::new();

    // Split by | for OR conditions
    for part in split_targets(input) {
        // Handle exclusions (!VAR)
        if let Some(excluded) = part.strip_prefix('!') {
            exclusions.push(TargetExclusion::try_parse(excluded)?);
            continue;
        }

        let spec = parse_single_variable(part)?;
        variables.push(spec);
    }

    // Apply exclusions to all variables
    if !exclusions.is_empty() {
        for var in &mut variables {
            var.exclusions = exclusions.clone();
        }
    }

    Ok(variables)
}

/// Parse a `SecRuleUpdateTargetById`-style target list.
///
/// Unlike [`parse_variables`], exclusions (`!TARGET`) are returned separately
/// rather than being attached to the positive specs, because for a target
/// update they must be applied to the *existing* variables of the rule being
/// updated. Returns `(positive_specs, exclusion_strings)`.
pub fn parse_update_targets(input: &str) -> Result<(Vec<VariableSpec>, Vec<String>)> {
    let mut additions = Vec::new();
    let mut exclusions = Vec::new();

    for part in split_targets(input) {
        if let Some(excl) = part.strip_prefix('!') {
            // Validate the collection name so a typo'd exclusion is a load
            // error rather than a silently dead exclusion.
            let name_end = excl.find(':').unwrap_or(excl.len());
            let name_str = &excl[..name_end];
            if VariableName::from_str(name_str).is_none() {
                return Err(Error::UnknownVariable {
                    name: name_str.to_string(),
                });
            }
            TargetExclusion::try_parse(excl)?;
            exclusions.push(excl.to_string());
        } else {
            additions.push(parse_single_variable(part)?);
        }
    }

    Ok((additions, exclusions))
}

/// Parse a single variable specification.
#[inline]
pub(crate) fn parse_single_variable(input: &str) -> Result<VariableSpec> {
    let input = input.trim();
    let bytes = input.as_bytes();

    // Check for count mode (& prefix)
    let (count_mode, input) = if bytes.first() == Some(&b'&') {
        (true, &input[1..])
    } else {
        (false, input)
    };

    // Find colon for selection (use memchr-style search)
    let colon_pos = input.bytes().position(|b| b == b':');

    let (name_str, selection) = match colon_pos {
        Some(pos) => {
            let name = &input[..pos];
            let sel_str = &input[pos + 1..];

            let selection = Some(match key_selector(sel_str)? {
                KeySelector::Regex(pattern) => Selection::Regex(KeyRegex::new(pattern)),
                KeySelector::Key(key) => Selection::Key(key.to_string()),
            });

            (name, selection)
        }
        None => (input, None),
    };

    let name = VariableName::from_str(name_str).ok_or_else(|| Error::UnknownVariable {
        name: name_str.to_string(),
    })?;
    if name == VariableName::WebserverErrorLog {
        // v3 refuses it at load, Coraza does not know it; nothing here is a
        // web server that logs.
        return Err(Error::Config {
            message: "Variable VARIABLE_WEBSERVER_ERROR_LOG is not supported by libModSecurity"
                .to_string(),
        });
    }

    Ok(VariableSpec {
        name,
        selection,
        count_mode,
        exclusions: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_variable() {
        let vars = parse_variables("REQUEST_URI").unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].name, VariableName::RequestUri);
        assert!(vars[0].selection.is_none());
        assert!(!vars[0].count_mode);
    }

    #[test]
    fn a_quoted_key_may_hold_a_pipe_and_is_read_without_its_quotes() {
        let vars = parse_variables(
            "ARGS:'/^(url|next)$/'|REQUEST_COOKIES|REQUEST_HEADERS:'X-Next'|!ARGS:'id'",
        )
        .unwrap();
        assert_eq!(vars.len(), 3);
        assert!(
            matches!(&vars[0].selection, Some(Selection::Regex(r)) if r.as_str() == "^(url|next)$")
        );
        assert!(vars[1].selection.is_none());
        assert!(matches!(&vars[2].selection, Some(Selection::Key(k)) if k == "X-Next"));
        assert!(vars[0].exclusions[0].matches("ARGS", Some("ID")));
        let (_, exclusions) = parse_update_targets("!ARGS:'/^i/'").unwrap();
        assert!(TargetExclusion::parse(&exclusions[0]).matches("ARGS", Some("id")));
    }

    #[test]
    fn a_malformed_quoted_key_is_refused() {
        for bad in [
            "ARGS:'id",
            "ARGS:'id'x",
            "ARGS:'//'",
            "ARGS:'/a'|ARGS:'/b/'",
            "!ARGS:'id",
        ] {
            let error = parse_variables(bad).unwrap_err().to_string();
            assert!(
                error.contains("Invalid collection key selector"),
                "{bad}: {error}"
            );
        }
        // Quotes inside an unquoted XPath key are the expression's own.
        assert!(parse_variables("XML:/root/a[@b='c']").is_ok());
    }

    #[test]
    fn test_parse_variable_with_selection() {
        let vars = parse_variables("ARGS:username").unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].name, VariableName::Args);
        assert!(matches!(&vars[0].selection, Some(Selection::Key(k)) if k == "username"));
    }

    #[test]
    fn test_parse_variable_with_regex() {
        let vars = parse_variables("ARGS:/^user/").unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].name, VariableName::Args);
        assert!(matches!(&vars[0].selection, Some(Selection::Regex(r)) if r.as_str() == "^user"));
    }

    #[test]
    fn test_parse_multipart_part_headers() {
        // Used by CRS REQUEST-922; must parse rather than erroring as unknown.
        let vars = parse_variables("MULTIPART_PART_HEADERS").unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].name, VariableName::MultipartPartHeaders);
    }

    #[test]
    fn test_parse_count_mode() {
        let vars = parse_variables("&ARGS").unwrap();
        assert_eq!(vars.len(), 1);
        assert!(vars[0].count_mode);
    }

    #[test]
    fn test_parse_multiple_variables() {
        let vars = parse_variables("REQUEST_URI|ARGS|REQUEST_HEADERS").unwrap();
        assert_eq!(vars.len(), 3);
    }

    #[test]
    fn test_variable_lookup_case_insensitive() {
        assert_eq!(
            VariableName::from_str("REQUEST_URI"),
            Some(VariableName::RequestUri)
        );
        assert_eq!(
            VariableName::from_str("request_uri"),
            Some(VariableName::RequestUri)
        );
        assert_eq!(
            VariableName::from_str("Request_Uri"),
            Some(VariableName::RequestUri)
        );
    }
}
