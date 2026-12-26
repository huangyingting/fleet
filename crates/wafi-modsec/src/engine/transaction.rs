//! Transaction processing for ModSecurity.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

mod initial;
mod record;

pub(super) use initial::InitialState;
use record::{DataRecord, MatchDataLog, MessageRecord, Records, RuleAt};

use super::chain::ChainState;
use super::control::{CtlDirective, TransactionControls};
use super::intervention::{Intervention, RuleMessage};
use super::operand_macro::{self, OperandMacro};
use super::phase::Phase;
use super::plan::{RulePlan, TargetPlan, Widths};
use super::ruleset::{CompiledRule, CompiledRuleset, RuleEngineMode};
use super::scoring::ANOMALY_SCORE;
use super::values::ValueCache;
use crate::actions::{
    named_status, DisruptiveOutcome, FlowOutcome, SetVarOp as RuleSetVar, SetVarOperation,
};
use crate::error::Result;
use crate::operators::{compile_operator, Operator};
use crate::parser::{Action, DataAction, DisruptiveAction, OperatorSpec, VariableSpec};
use crate::transformations::TransformationPipeline;
use crate::variables::{
    since_epoch, Collection, MutableCollection, RequestData, ResolvedName, ResponseData,
    RuleContext, TransactionVars, TxCollection, VariableResolver, CAPTURE_KEYS,
};

fn is_rfc9110_tchar(b: u8) -> bool {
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
}

/// Skip RFC 2045 CFWS (linear whitespace and possibly nested `(...)` comments
/// with backslash escapes) starting at `i`. Returns the next byte offset.
fn skip_rfc2045_cfws(bytes: &[u8], mut i: usize) -> usize {
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'(' {
            let mut depth = 1usize;
            i += 1;
            let mut esc = false;
            while i < bytes.len() && depth > 0 {
                if esc {
                    esc = false;
                } else {
                    match bytes[i] {
                        b'\\' => esc = true,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                }
                i += 1;
            }
            continue;
        }
        break;
    }
    i
}

/// Extract the trimmed, lowercased leading media-type token (`type/subtype`,
/// tolerating RFC 2045 comments and whitespace before `type` and around `/`,
/// and stopping at the first non-tchar after `subtype`) from a `Content-Type`
/// header value so malformed headers like `application/xml ";charset=utf-7;"`,
/// `(x)application/xml; charset=utf-7`, `application(x)/xml; charset=utf-7`,
/// `application / xml; charset=utf-7`, or `application/json, text/plain` still
/// route to the corresponding processor (where strict RFC 9110 validation fails
/// closed) rather than falling through.
fn media_type_essence(ct: &str) -> String {
    let bytes = ct.as_bytes();
    let mut i = skip_rfc2045_cfws(bytes, 0);
    let type_start = i;
    while i < bytes.len() && is_rfc9110_tchar(bytes[i]) {
        i += 1;
    }
    let ty = &ct[type_start..i];
    if ty.is_empty() {
        return String::new();
    }
    let after_type = skip_rfc2045_cfws(bytes, i);
    if after_type < bytes.len() && bytes[after_type] == b'/' {
        let sub_start = skip_rfc2045_cfws(bytes, after_type + 1);
        let mut sub_end = sub_start;
        while sub_end < bytes.len() && is_rfc9110_tchar(bytes[sub_end]) {
            sub_end += 1;
        }
        let sub = &ct[sub_start..sub_end];
        let mut out = String::with_capacity(ty.len() + 1 + sub.len());
        out.push_str(&ty.to_ascii_lowercase());
        out.push('/');
        out.push_str(&sub.to_ascii_lowercase());
        out
    } else {
        ty.to_ascii_lowercase()
    }
}

/// Whether `text` starts with a media type, `type/subtype` (both parts
/// present).
fn is_media_type(text: &str) -> bool {
    media_type_essence(text)
        .split_once('/')
        .is_some_and(|(kind, subtype)| !kind.is_empty() && !subtype.is_empty())
}

/// Printable non-delimiter bytes permitted in an unquoted parameter value by
/// `split_unquoted_commas` without entering quoted-string mode or flagging a
/// quoting/comment syntax error. Excludes `"`, `(`, `)`, `,`, `;`, `\`,
/// whitespace, and non-ASCII/control bytes so stray quotes and RFC 2045
/// comments can never hide a folded comma, while preserving ModSecurity v3's
/// `MULTIPART_INVALID_QUOTING` (non-fatal) handling for unquoted RFC 2046
/// multipart boundaries containing `=` / `:` / `/` (e.g. `boundary=----=_Part_1`)
/// and keeping strict RFC 9110 `tchar` validation in JSON/XML body processors.
fn is_unquoted_param_value_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'"' | b'(' | b')' | b',' | b';' | b'\\')
}

/// Split a `Content-Type` header value on unquoted commas (RFC 9110 §5.3 header
/// folding) while enforcing RFC 9110 §5.6.6 parameter-quoting boundaries so
/// stray or comment-embedded `"` characters (such as
/// `text/plain; ("a), application/json; ("b)` or `image/png; "a, text/html; "b`)
/// can never toggle quote mode to hide a folded media type.
///
/// Returns `(parts, malformed_params)`. A `"` only enters quoted-string mode
/// immediately after `=` of a valid parameter name; any stray/unclosed quote,
/// RFC 2045 comment `(`/`)`, backslash outside quotes, bare parameter without
/// `=`, or trailing junk after a quoted value sets `malformed_params = true`.
/// Unquoted commas inside token values (e.g. RFC 2046
/// `multipart/form-data; boundary=ab,cd`) split without setting
/// `malformed_params = true`, leaving the caller to distinguish folded media
/// types (`is_media_type(p)`) from unquoted boundary commas.
fn split_unquoted_commas(value: &str) -> (Vec<&str>, bool) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        MediaType,
        ExpectParamName,
        InParamName,
        ExpectParamValue,
        InTokenValue,
        InQuotedValue,
        AfterParamValue,
        InvalidAfterParam,
    }

    let mut parts = Vec::new();
    let mut state = State::MediaType;
    let mut escaped = false;
    let mut malformed = false;
    let mut start = 0usize;

    for (i, &b) in value.as_bytes().iter().enumerate() {
        if state == State::InQuotedValue {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                b'"' => state = State::AfterParamValue,
                _ => {}
            }
            continue;
        }
        match state {
            State::MediaType => match b {
                b';' => state = State::ExpectParamName,
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                }
                b'"' | b'(' | b')' => malformed = true,
                _ => {}
            },
            State::ExpectParamName => match b {
                b' ' | b'\t' | b';' => {}
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b if is_rfc9110_tchar(b) => state = State::InParamName,
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::InParamName => match b {
                b if is_rfc9110_tchar(b) => {}
                b'=' => state = State::ExpectParamValue,
                b',' => {
                    malformed = true;
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b';' => {
                    malformed = true;
                    state = State::ExpectParamName;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::ExpectParamValue => match b {
                b'"' => state = State::InQuotedValue,
                b if is_unquoted_param_value_byte(b) => state = State::InTokenValue,
                b',' => {
                    malformed = true;
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b';' => {
                    malformed = true;
                    state = State::ExpectParamName;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::InTokenValue => match b {
                b if is_unquoted_param_value_byte(b) => {}
                b';' => state = State::ExpectParamName,
                b' ' | b'\t' => state = State::AfterParamValue,
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::AfterParamValue => match b {
                b' ' | b'\t' => {}
                b';' => state = State::ExpectParamName,
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                _ => {
                    malformed = true;
                    state = State::InvalidAfterParam;
                }
            },
            State::InvalidAfterParam => match b {
                b',' => {
                    parts.push(&value[start..i]);
                    start = i + 1;
                    state = State::MediaType;
                }
                b';' => state = State::ExpectParamName,
                _ => {}
            },
            State::InQuotedValue => unreachable!(),
        }
    }

    let unclosed_quote = state == State::InQuotedValue || escaped;
    if unclosed_quote || matches!(state, State::InParamName | State::ExpectParamValue) {
        malformed = true;
    }
    if unclosed_quote {
        for piece in value[start..].split(',') {
            parts.push(piece);
        }
    } else {
        parts.push(&value[start..]);
    }
    (parts, malformed)
}

/// Returns `true` if the leading media-type prefix before `;` is not strict
/// RFC 9110 `token/token` (e.g. RFC 2045 comments `(x)application/xml`,
/// whitespace around `/`, or stray quotes before `;`).
fn has_malformed_media_type_prefix(value: &str) -> bool {
    let media_part = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches([' ', '\t']);
    match media_part.split_once('/') {
        Some((ty, sub)) => {
            ty.is_empty()
                || sub.is_empty()
                || !ty.bytes().all(is_rfc9110_tchar)
                || !sub.bytes().all(is_rfc9110_tchar)
        }
        None => true,
    }
}

/// Returns `true` if a response `Content-Type` header contains an unquoted
/// comma, malformed RFC 9110 parameters (stray/unclosed quotes, RFC 2045
/// comments, missing `=`), or a non-RFC-9110 leading media type (such as
/// `(x)text/html` or `text / html`), so Phase 4 fails closed and inspects the
/// response body.
fn has_ambiguous_or_malformed_response_content_type(value: &str) -> bool {
    let (parts, malformed) = split_unquoted_commas(value);
    parts.len() > 1 || malformed || has_malformed_media_type_prefix(value)
}

/// Whether `Content-Type` denotes `multipart/form-data`, matching both the v3
/// case-insensitive prefix compare (`Transaction::addRequestHeader`) and
/// RFC 2045 CFWS variants (`(x)multipart/form-data`, `multipart / form-data`)
/// so malformed headers reach the multipart parser and raise
/// `MULTIPART_STRICT_ERROR` rather than falling through.
fn is_multipart_content_type(ct: &str) -> bool {
    const MIME: &str = "multipart/form-data";
    let trimmed = ct.trim_start();
    trimmed
        .get(..MIME.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(MIME))
        || media_type_essence(ct) == MIME
}

/// Whether `Content-Type` denotes `application/x-www-form-urlencoded`,
/// matching both the v3 prefix compare and RFC 2045 CFWS variants so
/// `SecRequestBodyNoFilesLimit` applies to them.
pub(crate) fn is_urlencoded_content_type(ct: &str) -> bool {
    const MIME: &str = "application/x-www-form-urlencoded";
    ct.trim_start()
        .get(..MIME.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(MIME))
        || media_type_essence(ct) == MIME
}

/// Whether a lowercased Content-Type denotes a JSON body.
///
/// Covers the `+json` structured suffix (RFC 6839) as well as `application/json`,
/// so `application/vnd.api+json`, `application/problem+json` and friends are
/// inspected rather than silently falling through to the urlencoded parser.
fn is_json_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/json" || media_type == "text/json" || media_type.ends_with("+json")
}

/// Whether a lowercased Content-Type denotes an XML body.
///
/// Covers the `+xml` structured suffix (RFC 6839), so SOAP
/// (`application/soap+xml`), Atom and friends are inspected rather than
/// falling through to a parser that finds nothing in them.
fn is_xml_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/xml" || media_type == "text/xml" || media_type.ends_with("+xml")
}

/// A ModSecurity transaction for processing a single request.
pub struct Transaction {
    /// Compiled ruleset reference.
    ruleset: Arc<CompiledRuleset>,
    /// Request data.
    request: RequestData,
    /// Response data.
    response: ResponseData,
    /// TX collection (mutable variables).
    tx: TxCollection,
    /// Current phase.
    phase: Phase,
    /// Intervention (if any).
    intervention: Option<Intervention>,
    /// Default block status.
    default_status: u16,
    /// The rules that matched, published as their ids.
    matched_rules: Records<RuleAt>,
    /// What an `allow` that matched leaves unevaluated, until a phase it
    /// does not cover begins.
    allow: Option<AllowType>,
    /// Matched variables for current rule evaluation.
    matched_vars: Vec<(String, String)>,
    /// The messages of the rules that matched (`RuleMessage`).
    messages: Records<MessageRecord>,
    /// Regex captures from last match.
    captures: Vec<String>,
    /// What `@restpath` and `@geoLookup` found while a rule ran, stored
    /// once it is over (the rule reads the request, so it cannot store
    /// into it).
    pending_effects: std::cell::RefCell<Vec<Effect>>,
    /// ENV (what `setenv` set), HIGHEST_SEVERITY and the persistent
    /// collections named.
    vars: TransactionVars,
    /// Where the persistent collections are kept: the engine's.
    store: Option<Arc<super::persistent::CollectionStore>>,
    /// The rule being evaluated, or acting for its chain (`RULE`,
    /// `%{rule.id}`).
    running_rule: Option<RuleAt>,
    /// A rule's `msg` or `logdata` is being expanded for `%{rule.msg}`:
    /// a macro in it naming them again expands to the text as written.
    expanding_rule_text: std::cell::Cell<bool>,
    /// Per-transaction `ctl:` overrides.
    controls: TransactionControls,
    /// Every variable that caused a rule to match, in order.
    ///
    /// Separate from `matched_vars`, which ModSecurity scopes to the current
    /// rule so that `MATCHED_VARS` reads correctly. This accumulates for the
    /// whole transaction, because audit logging wants to answer "what did
    /// rule 942100 actually see" after the fact.
    matched_data: MatchDataLog,
    /// What each `setvar` that ran did, in order. See [`SetVarEffect`].
    setvar_effects: Vec<SetVarEffect>,
    /// Whether `setvar_effects` is filled. Off by default.
    record_setvar_effects: bool,
    /// Whether no phase has run yet and the embedding application has not
    /// asked for `TX` to write to. Only then is the transaction in the state
    /// the ruleset's [`InitialState`] was prepared from.
    untouched: bool,
    /// The widths of the request's collections as the current phase found them.
    widths: Widths,
}

/// The variable a rule matched on.
#[derive(Debug, Clone)]
struct MatchedVariable {
    name: String,
    value: String,
    portion: Option<String>,
}

/// What an operator that stores into the transaction found, kept until
/// its rule is over.
enum Effect {
    /// An `ARGS_PATH` argument (`@restpath`).
    PathArgument(String, String),
    /// A `GEO` key (`@geoLookup`).
    Geo(&'static str, String),
}

/// The name of a value a rule tests, rendered only when the value matches.
enum TargetName<'a> {
    /// A resolved variable value.
    Value(ResolvedName<'a>),
    /// The count of a `&VARIABLE` target.
    Count(&'a VariableSpec),
}

impl TargetName<'_> {
    fn rendered(&self) -> String {
        match self {
            Self::Value(name) => name.rendered(),
            Self::Count(spec) => spec.counted_name(),
        }
    }
}

/// One variable value a rule's operator matched.
struct RuleMatch {
    captures: Vec<String>,
    matched_variable: Option<MatchedVariable>,
}

/// Where the record of the rule (or chain starter) that matched last is while
/// its variable and value are still only in `matched_vars`, the rule's first
/// match: an entry of the transaction's records, or of those held for a chain
/// that has not completed. It takes them when the rule is over
/// (`Transaction::close_rule`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenRecord {
    Recorded(usize),
    Held(usize),
}

/// The scope of an `allow`, as ModSecurity v3 names it
/// (`actions::disruptive::AllowType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllowType {
    /// `allow`: every phase but logging.
    FromNowOn,
    /// `allow:request`: the request phases.
    Request,
    /// `allow:phase`: the rest of the phase it matched in.
    Phase,
}

impl AllowType {
    /// The scope of the allow among a rule's actions: its last disruptive
    /// action, which is the one that runs.
    fn of(actions: &[Action]) -> Self {
        let last = actions.iter().rev().find_map(|action| match action {
            Action::Disruptive(disruptive) => Some(disruptive),
            _ => None,
        });
        match last {
            Some(DisruptiveAction::AllowRequest) => Self::Request,
            Some(DisruptiveAction::AllowPhase) => Self::Phase,
            _ => Self::FromNowOn,
        }
    }

    /// Whether the allow leaves `phase` unevaluated when the phase begins.
    fn covers(self, phase: Phase) -> bool {
        match self {
            Self::FromNowOn => phase != Phase::Logging,
            Self::Request => phase <= Phase::RequestBody,
            Self::Phase => false,
        }
    }
}

/// What a rule matched on.
///
/// `matched_rules()` gives rule IDs, which says a rule fired but not why.
/// Without the variable and value there is no way to tell a true positive
/// from a false one, or to write a useful audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedData {
    /// ID of the rule that matched, if it has one.
    pub rule_id: Option<String>,
    /// Name of the variable that matched, e.g. `ARGS:json.q`.
    pub variable: String,
    /// The variable's value, after transformations were applied.
    ///
    /// This is what `MATCHED_VAR` resolves to -- the whole value, not the
    /// portion the operator hit.
    pub value: String,
    /// The portion of the value the operator matched, when it reports one.
    ///
    /// `@contains evil` against `something-evil-here` gives `evil` here and
    /// the full string in `value`. Operators that match the whole value, or
    /// do not report a portion, leave this `None`.
    pub matched_portion: Option<String>,
}

/// What a `setvar` did to a collection.
///
/// The values are the ones that were applied: any `%{...}` macro in the rule
/// has been expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetVarChange {
    /// `setvar:tx.name=value`
    Set(String),
    /// `setvar:tx.name=+n`
    Increment(i64),
    /// `setvar:tx.name=-n`
    Decrement(i64),
    /// `setvar:!tx.name`
    Delete,
}

/// One `setvar` that ran, with the rule it belongs to.
///
/// The engine records these without interpreting them: it does not know which
/// variables a ruleset uses for scoring. A caller that wants "the rules that
/// raised the anomaly score" filters on `key` and `op` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetVarEffect {
    /// ID of the rule, or for a chain link without an id of its own, of the
    /// chain's starter.
    pub rule_id: String,
    /// Collection named by the rule, lowercased: `"tx"`.
    pub collection: String,
    /// Variable name as written in the rule, e.g. `inbound_anomaly_score_pl1`.
    pub key: String,
    /// The operation, with macros already expanded.
    pub op: SetVarChange,
}

impl Transaction {
    /// The rules this transaction runs.
    pub fn ruleset(&self) -> &CompiledRuleset {
        &self.ruleset
    }

    /// The audit mode selected by the last `ctl:auditEngine` action, if any.
    /// The embedding application is responsible for writing the audit log.
    pub fn audit_engine_override(&self) -> Option<super::control::AuditEngineMode> {
        self.controls.audit_engine()
    }

    /// Apply this transaction's `ctl:auditLogParts` actions to the writer's
    /// configured parts. No files are opened and no log is emitted by the engine.
    pub fn audit_log_parts(&self, base: &str) -> String {
        self.controls.audit_log_parts(base)
    }

    /// Create a new transaction.
    pub fn new(ruleset: Arc<CompiledRuleset>, default_status: u16) -> Self {
        let mut request = RequestData::new();
        request.started = Some(Instant::now());
        request.unique_id = generate_unique_id(since_epoch());
        // Under v2 body semantics REQBODY_PROCESSOR is empty, not absent,
        // when no processor ran: CRS 901340 (`!@rx`) relies on it to force
        // REQUEST_BODY for unknown content types.
        request.body_processor_empty_present = !ruleset.body_config().request_body_variable_always;
        request.limits = ruleset.body_config().limits;
        let uploads = &ruleset.body_config().uploads;
        if uploads.writes_files() {
            request.uploads = Some(Box::new(crate::variables::uploads::Uploads::new(
                Arc::clone(uploads),
            )));
        }
        Self {
            ruleset,
            request,
            response: ResponseData::new(),
            tx: TxCollection::new(),
            phase: Phase::RequestHeaders,
            intervention: None,
            default_status,
            matched_rules: Records::default(),
            allow: None,
            matched_vars: Vec::new(),
            messages: Records::default(),
            captures: Vec::new(),
            pending_effects: Default::default(),
            vars: TransactionVars::default(),
            store: None,
            running_rule: None,
            expanding_rule_text: std::cell::Cell::new(false),
            controls: TransactionControls::default(),
            matched_data: MatchDataLog::default(),
            setvar_effects: Vec::new(),
            record_setvar_effects: false,
            untouched: true,
            widths: Widths::default(),
        }
    }

    /// The identifier of this transaction, backing `UNIQUE_ID`.
    ///
    /// Generated when the transaction is created; see
    /// [`set_unique_id`](Self::set_unique_id) to use the embedding
    /// application's own request ID instead.
    pub fn unique_id(&self) -> &str {
        &self.request.unique_id
    }

    /// Replace the generated `UNIQUE_ID` with the caller's own request ID,
    /// so that rule logs and the application's logs share one identifier.
    ///
    /// Call it before processing the request: rules already evaluated have
    /// seen the previous value. An empty `id` is ignored.
    ///
    /// # Security
    ///
    /// The ID must not be under the client's control: do not pass a request
    /// header such as `X-Request-ID` taken as received. CRS derives its
    /// sampling decision from `UNIQUE_ID` (rule 901410), so with
    /// `tx.sampling_percentage` below 100 a client that chooses the ID can
    /// pick values that fall outside the sample and skip the CRS entirely.
    /// Use an ID the application or proxy generated itself, and that differs
    /// between requests.
    pub fn set_unique_id(&mut self, id: &str) {
        if !id.is_empty() {
            self.request.unique_id = id.to_string();
        }
    }

    /// Set the client address, backing `REMOTE_ADDR` and `REMOTE_PORT`.
    ///
    /// Without this there is no way for a caller to populate them, so every
    /// IP-based rule -- `@ipMatch`, CRS IP reputation, allow and deny lists --
    /// evaluated against an empty string and never matched.
    pub fn set_client_addr(&mut self, ip: &str, port: u16) {
        self.request.client_ip = ip.to_string();
        self.request.client_port = port;
    }

    /// Set the local address, backing `SERVER_ADDR` and `SERVER_PORT`.
    pub fn set_server_addr(&mut self, ip: &str, port: u16) {
        self.request.server_addr = ip.to_string();
        self.request.server_port = port;
    }

    /// Set the server name, backing `SERVER_NAME`.
    pub fn set_server_name(&mut self, name: &str) {
        self.request.server_name = name.to_string();
    }

    /// Every variable that caused a rule to match, in order.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules): that says which
    /// rules fired, this says what they saw.
    pub fn matched_data(&self) -> &[MatchedData] {
        self.matched_data.as_slice(&self.ruleset)
    }

    /// Record what every `setvar` does, for [`setvar_effects`](Self::setvar_effects).
    ///
    /// Off by default: a rule that matches many values runs its `setvar` for
    /// each, so a request with hundreds of arguments records thousands of
    /// entries (about 250 KB with stock CRS at paranoia 1 for 200 arguments
    /// that each trip several rules). Call this before processing the request.
    pub fn set_record_setvar_effects(&mut self, enabled: bool) {
        self.record_setvar_effects = enabled;
    }

    /// Every `setvar` that ran in this transaction, in order of execution.
    ///
    /// Empty unless [`set_record_setvar_effects`](Self::set_record_setvar_effects)
    /// was enabled first. A rule over several values (`ARGS`, request headers)
    /// runs its `setvar` once per matching value, as libmodsecurity does, and
    /// each run is an entry.
    ///
    /// A `setvar` on a chain link runs when that link matches, so a chain that
    /// fails later still leaves the effects of its earlier links here; they are
    /// attributed to the chain's starter. A `setvar` of a rule with no id is
    /// not listed.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules) and
    /// [`matched_data`](Self::matched_data): those say which rules fired and
    /// what they saw, this says what they did to TX.
    pub fn setvar_effects(&self) -> &[SetVarEffect] {
        &self.setvar_effects
    }

    /// Process the request URI.
    ///
    /// `protocol` is recorded as `REQUEST_PROTOCOL` as given, so pass it as
    /// v3 records it, `HTTP/1.1`. v3's `processURI` takes the bare version a
    /// connector reads (`1.1`) and prefixes `HTTP/` itself
    /// (`Transaction::processURI`, `src/transaction.cc`); CRS 920430 checks
    /// the result against `tx.allowed_http_versions`.
    pub fn process_uri(&mut self, uri: &str, method: &str, protocol: &str) -> Result<()> {
        // The request's own text (crate::bytes)
        self.request.set_method(&crate::bytes::text_str(method));
        self.request.set_uri(&crate::bytes::text_str(uri));
        self.request.set_protocol(&crate::bytes::text_str(protocol));
        Ok(())
    }

    /// Process the request line supplied as HTTP bytes, as v3's
    /// `processURI(const char *uri, const char *method, const char *http_version)`,
    /// except that `protocol` already carries `HTTP/`, as for
    /// [`process_uri`](Self::process_uri).
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters, as
    /// with [`add_request_header_bytes`](Self::add_request_header_bytes).
    pub fn process_uri_bytes(&mut self, uri: &[u8], method: &[u8], protocol: &[u8]) -> Result<()> {
        // Made text once: process_uri would escape the stand-ins again
        self.request.set_method(&crate::bytes::text_cow(method));
        self.request.set_uri(&crate::bytes::text_cow(uri));
        self.request.set_protocol(&crate::bytes::text_cow(protocol));
        Ok(())
    }

    /// Add a request header.
    pub fn add_request_header(&mut self, name: &str, value: &str) -> Result<()> {
        // The request's own text (crate::bytes)
        self.request.add_header(
            &crate::bytes::text_str(name),
            &crate::bytes::text_str(value),
        );
        Ok(())
    }

    /// Add a request header supplied as HTTP bytes.
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters. This
    /// has the same matching semantics and limitations as body byte input; it
    /// does not change the engine's internal string-based collections.
    pub fn add_request_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        // Made text once: add_request_header would escape the stand-ins again
        self.request.add_header(
            &crate::bytes::text_cow(name),
            &crate::bytes::text_cow(value),
        );
        Ok(())
    }

    /// Process request headers (Phase 1).
    pub fn process_request_headers(&mut self) -> Result<()> {
        self.phase = Phase::RequestHeaders;
        // v3 chooses the multipart and urlencoded processors from the
        // Content-Type while processing headers (Transaction::
        // processRequestHeaders), so phase-1 rules see REQBODY_PROCESSOR:
        // CRS 920400 limits multipart uploads by Content-Length there.
        if self
            .controls
            .request_body_access_with_default(self.ruleset.body_config().request_access)
        {
            let all_cts = self.request.headers.values("content-type");
            let ct_parts: Vec<&str> = all_cts
                .iter()
                .flat_map(|ct| split_unquoted_commas(ct).0)
                .collect();
            if ct_parts.iter().any(|p| is_multipart_content_type(p)) {
                self.request.body_processor = "MULTIPART".to_string();
            } else if ct_parts.iter().any(|p| is_urlencoded_content_type(p)) {
                self.request.body_processor = "URLENCODED".to_string();
            }
        }
        self.run_phase(Phase::RequestHeaders)?;
        Ok(())
    }

    /// Append data to request body.
    pub fn append_request_body(&mut self, data: &[u8]) -> Result<()> {
        self.append_limited_body(data, true);
        Ok(())
    }

    /// Process request body (Phase 2).
    pub fn process_request_body(&mut self) -> Result<()> {
        self.phase = Phase::RequestBody;

        let all_cts: Vec<String> = self.request.headers.values("content-type").to_vec();
        let content_type = all_cts.first().cloned();
        let mut ct_parts: Vec<&str> = Vec::new();
        let mut has_malformed_quotes = false;
        let mut has_folded_media_type = false;
        for ct in &all_cts {
            let (parts, malformed) = split_unquoted_commas(ct);
            has_malformed_quotes |= malformed;
            has_folded_media_type |= parts.iter().skip(1).any(|p| is_media_type(p));
            ct_parts.extend(parts);
        }
        let has_malformed_media_prefix =
            all_cts.iter().any(|ct| has_malformed_media_type_prefix(ct));
        // Ambiguous: several Content-Type headers, unclosed quotes, or one
        // folding a second media type in after a comma. A comma inside a
        // parameter, such as an unquoted multipart boundary (RFC 2046 allows
        // it there), is not folding: the multipart parser flags its quoting,
        // and v3 reports no request body error for it.
        let has_ambiguous_ct = all_cts.len() > 1 || has_folded_media_type || has_malformed_quotes;

        // ctl:requestBodyAccess=Off, typically set in phase 1, suppresses body
        // parsing entirely. Phase 2 rules still run; they just find no ARGS_POST
        // or FILES, which is what disabling body access means.
        let body_access = self
            .controls
            .request_body_access_with_default(self.ruleset.body_config().request_access);
        self.request.full_request = Some(body_access);
        if !body_access {
            self.decide_body_variable();
            self.run_phase(Phase::RequestBody)?;
            return Ok(());
        }

        // ctl:requestBodyProcessor overrides Content-Type sniffing. CRS relies
        // on this to force a processor when the header is absent or lying.
        if let Some(forced) = self.controls.request_body_processor() {
            match forced {
                "MULTIPART" => {
                    let mp_ct = if all_cts.len() == 1 && !has_ambiguous_ct {
                        content_type.as_deref()
                    } else {
                        ct_parts
                            .iter()
                            .copied()
                            .find(|p| is_multipart_content_type(p))
                            .map(str::trim)
                            .or(content_type.as_deref())
                    };
                    self.process_multipart_body(mp_ct);
                }
                "URLENCODED" => {
                    self.request.parse_form_body_with_limit(true);
                    self.request.body_processor = "URLENCODED".to_string();
                }
                "JSON" => self.process_json_body(),
                "XML" => self.process_xml_body(),
                // CtlDirective::parse admits no other value.
                other => debug_assert!(false, "unsupported forced body processor: {other}"),
            }
            if !all_cts.is_empty()
                && (has_ambiguous_ct || has_malformed_media_prefix)
                && !self.request.body.is_empty()
            {
                self.request.body_error.get_or_insert_with(|| {
                    "Request body error: ambiguous or malformed Content-Type header.".to_string()
                });
                if let Some(flags) = self.request.multipart.as_mut() {
                    flags.fatal = true;
                }
            }
            self.decide_body_variable();
            self.run_phase(Phase::RequestBody)?;
            return Ok(());
        }

        if let Some(&mp_part) = ct_parts.iter().find(|p| is_multipart_content_type(p)) {
            // Multipart body processor: populates ARGS_POST, FILES,
            // MULTIPART_PART_HEADERS and the MULTIPART_* flags. Never fall
            // back to the urlencoded parser for multipart payloads — that
            // would produce bogus ARGS.
            // One header: the parser gets all of it, so a comma in an
            // unquoted boundary is its to flag (MULTIPART_INVALID_QUOTING,
            // as v3); a folded media type or malformed header still raises
            // REQBODY_ERROR below.
            let mp_ct = if all_cts.len() == 1 && !has_ambiguous_ct {
                content_type.as_deref()
            } else {
                Some(mp_part.trim())
            };
            self.process_multipart_body(mp_ct);
            if has_ambiguous_ct || has_malformed_media_prefix {
                self.request.body_error.get_or_insert_with(|| {
                    "Multipart parsing error: ambiguous or malformed Content-Type header."
                        .to_string()
                });
                if let Some(flags) = self.request.multipart.as_mut() {
                    flags.fatal = true;
                }
            }
        } else if ct_parts
            .iter()
            .any(|p| is_xml_content_type(&media_type_essence(p)))
        {
            self.process_xml_body();
        } else if ct_parts
            .iter()
            .any(|p| is_json_content_type(&media_type_essence(p)))
        {
            // JSON bodies previously fell through to the urlencoded parser,
            // which extracts nothing usable from them -- so ARGS was empty and
            // rules like CRS 942100 (`SecRule ARGS "@detectSQLi"`) had nothing
            // to inspect. An injection payload was blocked in a form body and
            // passed unexamined in a JSON body.
            self.process_json_body();
        } else if ct_parts.iter().any(|p| is_urlencoded_content_type(p)) {
            self.request.parse_form_body_with_limit(true);
            self.request.body_processor = "URLENCODED".to_string();
        } else {
            self.request.body_processor.clear();
            self.request.parse_form_body_with_limit(false);
        }

        // Enforce REQBODY_ERROR uniformly across all non-multipart branches
        // (XML, JSON, URLENCODED, and fallback) when an ambiguous or malformed
        // Content-Type header accompanies a non-empty body so comma-folding or
        // CFWS/stray-quote parser differentials never pass with REQBODY_ERROR=0.
        if (has_ambiguous_ct || has_malformed_media_prefix) && !self.request.body.is_empty() {
            self.request.body_error.get_or_insert_with(|| {
                "Request body error: ambiguous or malformed Content-Type header.".to_string()
            });
        }

        self.decide_body_variable();
        self.run_phase(Phase::RequestBody)?;
        Ok(())
    }

    /// Under `SecRequestBodyVariable Processor`, expose `REQUEST_BODY` as
    /// ModSecurity v2 does: for the URLENCODED processor, or when no
    /// processor ran and `ctl:forceRequestBodyVariable=On`.
    fn decide_body_variable(&mut self) {
        if self.ruleset.body_config().request_body_variable_always {
            return;
        }
        let processor = self.request.body_processor.as_str();
        let exposed = processor == "URLENCODED"
            || (processor.is_empty() && self.controls.force_request_body_variable());
        self.request.body_variable_hidden = !exposed;
    }

    /// Run the multipart body processor, recording any failure.
    ///
    /// As with JSON and XML, a failure is not fatal: phase 2 still runs so
    /// rules testing `REQBODY_ERROR` or `MULTIPART_STRICT_ERROR` can act on
    /// it. Not a warning: the client chooses the body, per request.
    fn process_multipart_body(&mut self, content_type: Option<&str>) {
        if !self
            .request
            .parse_multipart_body(content_type.unwrap_or_default())
        {
            tracing::debug!(
                error = ?self.request.body_error,
                "multipart body could not be processed; REQBODY_ERROR is set"
            );
        }
        if self.request.multipart_filename_mismatch {
            self.tx
                .set("MSC_MULTIPART_FILENAME_MISMATCH".to_owned(), "1".to_owned());
        }
    }

    /// Run the XML body processor, recording any failure.
    ///
    /// As with JSON, a failure is not fatal: phase 2 still runs so a rule
    /// testing `REQBODY_ERROR` can act on it.
    fn process_xml_body(&mut self) {
        let mode = self
            .controls
            .xml_args_with_default(self.ruleset.body_config().xml_args);
        if let Err(e) = self.request.parse_xml_body(mode) {
            tracing::debug!(
                error = %e,
                "request body could not be processed as XML; REQBODY_ERROR is set"
            );
        }
    }

    /// Run the JSON body processor, recording any failure.
    ///
    /// A failure is deliberately not fatal: the request still goes through
    /// phase 2 so that rules testing `REQBODY_ERROR` can act on it, which is
    /// how CRS rule 200002 blocks bodies it could not parse. Dropping the
    /// request here instead would take that decision away from the ruleset.
    fn process_json_body(&mut self) {
        let v2_names = self.ruleset.body_config().json_v2_names;
        if let Err(e) = self.request.parse_json_body(v2_names) {
            tracing::debug!(
                error = %e,
                "request body could not be processed as JSON; REQBODY_ERROR is set"
            );
        }
    }

    /// Set the response's status code and protocol (`RESPONSE_STATUS`,
    /// `RESPONSE_PROTOCOL`), before `process_response_headers`.
    pub fn set_response_status(&mut self, status: u16, protocol: &str) {
        self.response.set_status(status);
        self.response.set_protocol(protocol);
    }

    /// Add a response header.
    pub fn add_response_header(&mut self, name: &str, value: &str) -> Result<()> {
        // The response's own text (crate::bytes)
        self.response.add_header(
            &crate::bytes::text_str(name),
            &crate::bytes::text_str(value),
        );
        Ok(())
    }

    /// Add a response header supplied as HTTP bytes.
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters. This
    /// has the same matching semantics and limitations as body byte input; it
    /// does not change the engine's internal string-based collections.
    pub fn add_response_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        // Made text once: add_response_header would escape the stand-ins again
        let invalid_utf8 = std::str::from_utf8(value).is_err();
        self.response.add_header_raw(
            &crate::bytes::text_cow(name),
            &crate::bytes::text_cow(value),
            invalid_utf8,
        );
        Ok(())
    }

    /// Process response headers (Phase 3).
    pub fn process_response_headers(&mut self) -> Result<()> {
        self.phase = Phase::ResponseHeaders;
        self.run_phase(Phase::ResponseHeaders)?;
        Ok(())
    }

    /// Append data to response body.
    pub fn append_response_body(&mut self, data: &[u8]) -> Result<()> {
        self.append_limited_body(data, false);
        Ok(())
    }

    /// Whether the response body is inspected: SecResponseBodyAccess, and
    /// a media type SecResponseBodyMimeType lists (or none listed, or one
    /// that cannot be told: several Content-Types, or one not UTF-8).
    fn inspects_response_body(&self) -> bool {
        let config = self.ruleset.body_config();
        let mime_allowed = config.response_mime_types.is_empty()
            || self.response.has_invalid_content_type
            || self.response.content_types.len() > 1
            || self.response.content_types.iter().any(|ct| {
                if has_ambiguous_or_malformed_response_content_type(ct) {
                    return true;
                }
                let media = media_type_essence(ct);
                config
                    .response_mime_types
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(&media))
            })
            || (self.response.content_types.is_empty()
                && !self.response.content_type.is_empty()
                && (has_ambiguous_or_malformed_response_content_type(&self.response.content_type)
                    || {
                        let media = media_type_essence(&self.response.content_type);
                        config
                            .response_mime_types
                            .iter()
                            .any(|t| t.eq_ignore_ascii_case(&media))
                    }));
        self.controls
            .response_body_access_with_default(config.response_access)
            && (mime_allowed || self.controls.force_response_body_variable())
    }

    fn append_limited_body(&mut self, data: &[u8], request: bool) {
        use super::body::BodyLimitAction;
        let config = self.ruleset.body_config();
        let (body, flag, limit, action, phase) = if request {
            if !self
                .controls
                .request_body_access_with_default(config.request_access)
            {
                return;
            }
            (
                &mut self.request.body,
                &mut self.request.inbound_data_error,
                self.controls
                    .request_body_limit()
                    .unwrap_or(config.request_limit),
                config.request_limit_action,
                Phase::RequestBody,
            )
        } else {
            if !self.inspects_response_body() {
                return;
            }
            (
                &mut self.response.body,
                &mut self.response.outbound_data_error,
                self.controls
                    .response_body_limit()
                    .unwrap_or(config.response_limit),
                config.response_limit_action,
                Phase::ResponseBody,
            )
        };
        let remaining = if limit == 0 {
            usize::MAX
        } else {
            limit.saturating_sub(body.len())
        };
        if data.len() > remaining {
            *flag = true;
            // The body up to the limit is inspected whatever the action;
            // without one, v3 rejects (`RulesSetProperties`).
            body.extend_from_slice(&data[..remaining]);
            if action.unwrap_or(BodyLimitAction::Reject) == BodyLimitAction::Reject
                && self.engine_mode() == RuleEngineMode::On
                && self.intervention.is_none()
            {
                let mut intervention = Intervention::new(403, phase);
                intervention.log = Some(
                    if request {
                        "Request body limit exceeded"
                    } else {
                        "Response body limit exceeded"
                    }
                    .into(),
                );
                self.intervention = Some(intervention);
            }
        } else {
            body.extend_from_slice(data);
        }
    }

    /// Process response body (Phase 4).
    pub fn process_response_body(&mut self) -> Result<()> {
        self.phase = Phase::ResponseBody;
        // RESPONSE_CONTENT_LENGTH is the inspected body's, as v3 sets it.
        self.response.inspected_length = self
            .inspects_response_body()
            .then_some(self.response.body.len());
        // The response body processor (Coraza's), on an inspected body: its
        // arguments have SecArgumentsLimit to themselves.
        if self.response.inspected_length.is_some() {
            let limits = &self.ruleset.body_config().limits;
            let room = limits.arguments.unwrap_or(usize::MAX);
            if self.response.process_body(room, limits.response_json_depth) {
                self.request.arguments_limit_reached = true;
            }
        }
        self.run_phase(Phase::ResponseBody)?;
        Ok(())
    }

    /// Process logging phase (Phase 5).
    pub fn process_logging(&mut self) -> Result<()> {
        self.phase = Phase::Logging;
        self.run_phase(Phase::Logging)?;
        Ok(())
    }

    /// Get current intervention (if any).
    pub fn intervention(&self) -> Option<&Intervention> {
        self.intervention.as_ref()
    }

    /// Check if there's an intervention.
    pub fn has_intervention(&self) -> bool {
        self.intervention.is_some()
    }

    /// Clear any pending intervention (used when replaying an already-admitted
    /// request through Phases 1-2 before inspecting response Phases 3-4).
    pub fn clear_intervention(&mut self) {
        self.intervention = None;
    }

    /// The messages of the rules that matched, in order, as ModSecurity logs
    /// them (`RuleMessage::log_line`).
    pub fn messages(&self) -> &[RuleMessage] {
        self.messages.as_slice(&self.ruleset)
    }

    /// Why the request body processor could not process the body
    /// (`REQBODY_ERROR_MSG`), if it could not.
    pub fn request_body_error(&self) -> Option<&str> {
        self.request.body_error.as_deref()
    }

    /// Get matched rule IDs.
    pub fn matched_rules(&self) -> &[String] {
        self.matched_rules.as_slice(&self.ruleset)
    }

    /// Get the anomaly score: the value of `TX:anomaly_score`, or 0 when no
    /// rule has set it.
    pub fn anomaly_score(&self) -> i32 {
        self.tx
            .get(ANOMALY_SCORE)
            .and_then(|values| values.first()?.parse().ok())
            .unwrap_or(0)
    }

    /// Get the TX collection.
    pub fn tx(&self) -> &TxCollection {
        &self.tx
    }

    /// Get mutable TX collection.
    pub fn tx_mut(&mut self) -> &mut TxCollection {
        self.untouched = false;
        &mut self.tx
    }

    /// The engine mode in force for this transaction, as v3's
    /// `Transaction::getRuleEngineState` (`src/transaction.cc`) gives it to an
    /// audit log writer.
    ///
    /// `ctl:ruleEngine` overrides the ruleset's configured mode for the
    /// remainder of the transaction; with no override this is the ruleset's
    /// own mode.
    pub fn engine_mode(&self) -> RuleEngineMode {
        self.controls.engine_mode(self.ruleset.engine_mode())
    }

    /// Run rules for a specific phase.
    fn run_phase(&mut self, phase: Phase) -> Result<()> {
        let mut open_record = None;
        let result = self.run_rules(phase, &mut open_record);
        self.close_rule(&mut open_record);
        result
    }

    /// A rule (or a chain, links and all) is over: as ModSecurity v3 clears
    /// MATCHED_VAR, MATCHED_VARS and their names after each rule
    /// (`RulesSet::cleanMatchedVars`), the rule's record takes its first
    /// match's variable and value from them, and they are emptied.
    fn close_rule(&mut self, open_record: &mut Option<OpenRecord>) {
        if let Some(OpenRecord::Recorded(at)) = *open_record {
            if let (Some((variable, value)), Some((name, matched))) =
                (self.matched_data.get_mut(at), self.matched_vars.first_mut())
            {
                *variable = std::mem::take(name);
                *value = std::mem::take(matched);
            }
            *open_record = None;
        }
        self.matched_vars.clear();
    }

    /// Run the rules of a phase. `open_record` is set while the last record
    /// still waits for its variable and value (see [`OpenRecord`]).
    fn run_rules(&mut self, phase: Phase, open_record: &mut Option<OpenRecord>) -> Result<()> {
        let untouched = std::mem::take(&mut self.untouched);
        // As in ModSecurity v3 (src/rules_set.cc:131-144): an allow leaves
        // the phases it covers unevaluated, and is over once a phase it does
        // not cover begins.
        if self.allow.is_some_and(|allow| allow.covers(phase)) {
            return Ok(());
        }
        self.allow = None;
        // The logging phase runs for a transaction a rule intervened in: v3
        // clears the intervention when the connector reads it
        // (src/transaction.cc:1386) and evaluates the logging phase
        // regardless (src/transaction.cc:1312). A rule that intervenes there
        // ends the phase and leaves the transaction's answer as it is.
        if self.intervention.is_some() && phase != Phase::Logging {
            return Ok(());
        }

        // ctl:ruleEngine overrides the ruleset's mode for this transaction, so
        // the effective mode has to be re-read rather than captured once: a
        // rule in an earlier phase may have switched it off.
        if self.engine_mode() == RuleEngineMode::Off {
            return Ok(());
        }

        // Keep the immutable ruleset alive independently of mutable transaction state.
        let ruleset = Arc::clone(&self.ruleset);
        let rules = ruleset.rules_for_phase(phase);
        let plans = ruleset.plans_for_phase(phase);
        self.widths = Widths::of(&self.request);

        // The leading rules of phase 1 that read only TX leave the same state
        // behind in every transaction that starts them with nothing in it, so
        // that state was prepared when the ruleset loaded. A caller that wants
        // the `setvar` effects gets them from the rules themselves.
        let start = match ruleset.initial_state() {
            Some(initial)
                if phase == Phase::RequestHeaders && untouched && !self.record_setvar_effects =>
            {
                initial.restore(self, open_record)
            }
            _ => 0,
        };
        let mut values = ValueCache::take();
        let result = self.run_rules_from(rules, plans, start, phase, open_record, &mut values);
        values.give_back();
        result
    }

    /// Run `rules`, the rules of `phase`, from the one at `start`. `plans`
    /// holds their plans by position; a rule past its end runs without one.
    fn run_rules_from(
        &mut self,
        rules: &[CompiledRule],
        plans: &[RulePlan],
        start: usize,
        phase: Phase,
        open_record: &mut Option<OpenRecord>,
        values: &mut ValueCache,
    ) -> Result<()> {
        let mut chain_state = ChainState::new();
        // A chain is one logical rule: the starter's actions fire only when
        // every link matches, so matched link indices are held here until the
        // chain completes. The starter provides the disruptive action, flow and
        // metadata, while `setenv`, `expirevar`, and `ctl:` run for every link
        // in chain order.
        let mut pending_chain_links: Vec<usize> = Vec::new();
        // What each link matched, held with the starter's id: a chain that
        // fails part-way did not match, so it leaves nothing in matched_data.
        let mut pending_chain_data: Vec<DataRecord> = Vec::new();
        let mut skip_count: u32 = 0;
        // Set by a matched `skipAfter`: where to resume, which is `None` when
        // the marker does not exist. Resolved at load time
        // (`CompiledRule::skip_after_index`).
        let mut skip_after: Option<Option<usize>> = None;

        // Every match is consumed before advancing the rule cursor. Reuse
        // the allocation for later rules that match several values.
        let mut matches = Vec::new();
        let mut idx = start;
        while idx < rules.len() {
            // Each rule starts with no MATCHED_VARS but its own; a chain's
            // links add theirs to the starter's.
            if !chain_state.in_chain {
                self.close_rule(open_record);
            }

            // Handle skip. A chain is one rule, as in ModSecurity v3, whose
            // links are children of their starter: its links are passed over
            // with it.
            if skip_count > 0 {
                skip_count -= 1;
                idx += 1;
                while idx < rules.len() && rules[idx - 1].is_chain {
                    idx += 1;
                }
                continue;
            }

            // Handle skipAfter
            if let Some(target) = skip_after {
                if let Some(marker_idx) = target {
                    // `idx` is already the rule after the one that jumped, so
                    // a marker directly behind that rule sits exactly here.
                    if marker_idx >= idx {
                        idx = marker_idx;
                        skip_after = None;
                        continue;
                    }
                }
                // The marker is unknown, or sits behind the rule that jumped:
                // ModSecurity does not jump backwards, so the rest of the
                // phase is skipped.
                idx += 1;
                continue;
            }

            // A ctl:ruleEngine=Off from an earlier rule stops this phase where
            // it stands, rather than only taking effect from the next phase.
            if self.engine_mode() == RuleEngineMode::Off {
                return Ok(());
            }

            let rule = &rules[idx];

            // ctl:ruleRemoveById or ctl:ruleRemoveByTag excluded this rule for
            // this transaction. Skip it as though it were not in the ruleset --
            // including its chain links, which cannot fire without their
            // starter. A removal selects a chain by its starter: the id or a
            // tag of a link takes nothing out of a chain that is running.
            if !chain_state.in_chain
                && self.controls.removes_rules()
                && self.controls.removes_rule(
                    rule.id_number,
                    rule.tag_bloom,
                    rule.tags(),
                    rule.metadata.msg.as_deref(),
                )
            {
                if rule.is_chain {
                    chain_state.reset();
                    pending_chain_links.clear();
                    pending_chain_data.clear();
                    open_record.take_if(|open| matches!(open, OpenRecord::Held(_)));
                    idx += 1;
                    while idx < rules.len() && rules[idx - 1].is_chain {
                        idx += 1;
                    }
                    continue;
                }
                idx += 1;
                continue;
            }

            // Handle chain continuation
            if chain_state.in_chain && !rule.is_chain && rule.chain_next.is_none() {
                // End of chain, check if previous rules in chain matched
                if !chain_state.chain_matched {
                    chain_state.reset();
                    pending_chain_links.clear();
                    idx += 1;
                    continue;
                }
            }

            // Evaluate rule
            let plan = plans.get(idx);
            let comparison = plan
                .and_then(|plan| plan.shared_comparison.as_deref())
                .filter(|comparison| {
                    !chain_state.in_chain
                        && self.ruleset.initial_state().is_some_and(|initial| {
                            self.tx.uses_default(initial.tx(), comparison.position)
                        })
                        && !(self.controls.removes_targets()
                            && (self.controls.has_target_removals(rule.id.as_deref())
                                || self.controls.may_remove_targets_by_tag(rule.tag_bloom)
                                    && self.controls.has_tag_target_removals(rule.tags())
                                || self
                                    .controls
                                    .has_msg_target_removals(rule.metadata.msg.as_deref())))
                });
            if comparison.is_none() && !plan.is_some_and(|plan| plan.rules_out_rule(&self.widths)) {
                // `%{rule.*}` in the operator's argument names this rule; a
                // match records the acting rule itself (below).
                if rule.operand_has_macro {
                    self.running_rule = Some(RuleAt { phase, index: idx });
                }
                // A link's exclusions are its starter's.
                let owner = match chain_state.chain_start {
                    Some(start) if chain_state.in_chain => &rules[start],
                    _ => rule,
                };
                self.evaluate_rule(rule, owner, plan, &mut matches, values)?;
                if matches!(
                    rule.operator_spec.name,
                    crate::parser::OperatorName::RestPath | crate::parser::OperatorName::GeoLookup
                ) {
                    self.store_effects(values);
                }
                if rule.operand_has_macro && self.vars.regex_error.get() {
                    self.tx.set_str("MSC_PCRE_ERROR", "1".to_string());
                }
            }
            let prepared = comparison.and_then(|comparison| comparison.record.as_ref());
            let matched = prepared.is_some() || !matches.is_empty();
            // What the rule left behind for the chain: the last match's captures.
            let mut captures = Vec::new();

            if matched {
                // MATCHED_VARS hold the matches of this rule, and of the
                // links before it in a chain (`close_rule` empties them when
                // a rule is over).
                if let Some(record) = prepared {
                    self.matched_data
                        .push_prepared(RuleAt { phase, index: idx }, &self.ruleset);
                    self.matched_vars
                        .push((record.variable.clone(), record.value.clone()));
                }

                // What a match does was worked out when the rules loaded.
                let on_match = &rule.on_match;
                let capture = rule
                    .actions
                    .iter()
                    .any(|a| matches!(a, Action::Data(DataAction::Capture)));
                let link_rule_id = rule.id.as_deref().or_else(|| {
                    pending_chain_links
                        .first()
                        .and_then(|&start| rules[start].id.as_deref())
                });
                // The rule whose id that is, for the records.
                let link_rule = if rule.id.is_some() {
                    Some(RuleAt { phase, index: idx })
                } else {
                    pending_chain_links
                        .first()
                        .copied()
                        .filter(|&start| rules[start].id.is_some())
                        .map(|start| RuleAt {
                            phase,
                            index: start,
                        })
                };

                // `capture` and `setvar` run once for each variable the
                // operator matched, in order, as libmodsecurity does
                // (`rule_with_operator.cc:255-317`; the TX:N stores are in
                // `operators/rx.cc:104-113`): CRS 920450 sets
                // `tx.header_name_920450_<name>` for every request header so
                // that its chained `@within` can look the restricted ones up.
                // `setvar` runs as soon as its own link matches, whether or
                // not the rest of the chain does (`executeActionsIndependent
                // OfChainedRuleResult`), and CRS relies on it (a starter's
                // `setvar:tx.x=%{MATCHED_VAR}` is read by the links after it).
                // Every other action waits for the whole chain. A continuation
                // link has no id; its effects belong to the chain's starter.
                for (n, m) in matches.drain(..).enumerate() {
                    let mut whole = None;
                    if let Some(var) = m.matched_variable {
                        whole = var.portion;
                        // The audit record keeps the first match only: one
                        // entry per rule, however many values it hit. A rule's
                        // or a chain starter's variable and value stay in
                        // `matched_vars` until the rule is over
                        // (`OpenRecord`); a later link's are copied.
                        // A chain link's entry waits for the chain to complete.
                        if n == 0 {
                            let link = chain_state.in_chain;
                            let entry = DataRecord {
                                rule: link_rule,
                                variable: if link {
                                    var.name.clone()
                                } else {
                                    String::new()
                                },
                                value: if link {
                                    var.value.clone()
                                } else {
                                    String::new()
                                },
                                matched_portion: if capture { whole.clone() } else { whole.take() },
                            };
                            if link {
                                pending_chain_data.push(entry);
                            } else if rule.is_chain {
                                pending_chain_data.push(entry);
                                *open_record = Some(OpenRecord::Held(pending_chain_data.len() - 1));
                            } else {
                                let at = self.matched_data.len();
                                self.matched_data.push(entry, &self.ruleset);
                                *open_record = Some(OpenRecord::Recorded(at));
                            }
                        }
                        self.matched_vars.push((var.name, var.value));
                    }
                    // TX:0 (the whole match) and TX:1..TX:9, before any setvar
                    // reads `%{tx.N}`.
                    if capture {
                        self.store_captures(whole, &m.captures);
                    }
                    if !on_match.setvar_ops.is_empty() {
                        // `%{rule.*}` in a setvar names this rule.
                        self.running_rule = Some(RuleAt { phase, index: idx });
                    }
                    // A rule's initcol and setsid name the records its own
                    // setvars write to.
                    if !on_match.collection_ops.is_empty() {
                        self.name_collections(&on_match.collection_ops);
                    }
                    for op in &on_match.setvar_ops {
                        self.apply_setvar(op, link_rule_id);
                    }
                    captures = m.captures;
                }

                if rule.is_chain {
                    // A link that expects more links after it. Hold the
                    // starter's remaining actions: nothing else may fire until
                    // the whole chain has matched. The starter's id is held
                    // back too, so a chain that later fails does not count as
                    // a match.
                    if !chain_state.in_chain {
                        chain_state.start_chain(idx);
                        pending_chain_links.clear();
                    }
                    pending_chain_links.push(idx);
                    chain_state.continue_chain(true, &captures);
                    idx += 1;
                    continue;
                }

                // Either a standalone rule, or the final link of a chain that
                // has now matched in full. A completed chain keeps the
                // starter's disruptive action, flow and metadata, and runs the
                // `setenv`, `expirevar`, and `ctl:` of every link.
                let record_id = !chain_state.in_chain || !pending_chain_links.is_empty();
                let acting_index = if chain_state.in_chain {
                    chain_state.reset();
                    let base = self.matched_data.len();
                    self.matched_data
                        .append(&mut pending_chain_data, &self.ruleset);
                    if let Some(OpenRecord::Held(at)) = *open_record {
                        *open_record = Some(OpenRecord::Recorded(base + at));
                    }
                    pending_chain_links.push(idx);
                    pending_chain_links[0]
                } else {
                    idx
                };
                let acting_rule = &rules[acting_index];
                let acting_at = RuleAt {
                    phase,
                    index: acting_index,
                };
                if record_id && acting_rule.id.is_some() {
                    self.matched_rules.push(acting_at, &self.ruleset);
                }
                self.after_full_match(acting_at, acting_rule);
                if !pending_chain_links.is_empty() {
                    for &link_idx in &pending_chain_links[1..] {
                        self.after_full_match_link(&rules[link_idx]);
                    }
                }
                // An update's setvar runs once the rule has matched, before
                // its message is expanded (`executeActionsAfterFullMatch`,
                // `src/rule_with_actions.cc`).
                for op in &acting_rule.full_match_setvars {
                    self.apply_setvar(op, acting_rule.id.as_deref());
                }

                // The acting rule's metadata, prepared at load, with its
                // message's macros expanded now, while MATCHED_VAR and TX:0 are
                // this match's: for a match that logs (every rule but a nolog
                // one, as v3's m_saveMessage) or intervenes, and the
                // intervention below carries the same text
                let prepared = &acting_rule.metadata;
                let logs = !prepared.nolog;
                let disruptive = acting_rule.on_match.disruptive.is_some();
                // A text without a macro is the rule's own and is not copied.
                let expand = |text: &Option<String>| {
                    text.as_ref()
                        .filter(|text| text.contains("%{"))
                        .map(|text| self.expand_operator_macros(text).into_owned())
                };
                let mut texts = (logs || disruptive)
                    .then(|| (expand(&prepared.msg), expand(&prepared.logdata)));
                if logs {
                    // The texts are copied only when an intervention may
                    // carry them too.
                    let (msg, data) = if disruptive {
                        texts.clone()
                    } else {
                        texts.take()
                    }
                    .unwrap_or_default();
                    let record = MessageRecord {
                        rule: acting_at,
                        msg,
                        data,
                    };
                    self.messages.push(record, &self.ruleset);
                }
                // What an intervention carries, made only if there is one.
                let metadata = move || {
                    let mut meta = prepared.clone();
                    if let Some((msg, logdata)) = texts {
                        meta.msg = msg.or(meta.msg);
                        meta.logdata = logdata.or(meta.logdata);
                    }
                    meta
                };

                // Apply ctl: overrides before the disruptive action below, so
                // that ctl:ruleEngine=DetectionOnly on the same rule governs
                // whether that rule blocks. For a chain, run every link's ctl
                // in chain order.
                if pending_chain_links.is_empty() {
                    for ctl in &on_match.control_ops {
                        self.apply_control(CtlDirective::parse(ctl));
                    }
                } else {
                    for link_idx in pending_chain_links.drain(..) {
                        for ctl in &rules[link_idx].on_match.control_ops {
                            self.apply_control(CtlDirective::parse(ctl));
                        }
                    }
                }

                // Handle flow control
                match &acting_rule.on_match.flow {
                    FlowOutcome::Chain => {
                        if !chain_state.in_chain {
                            chain_state.start_chain(idx);
                        }
                        chain_state.continue_chain(true, &captures);
                    }
                    FlowOutcome::Skip(n) => {
                        skip_count = *n;
                    }
                    FlowOutcome::SkipAfter(_) => {
                        // The flow outcome is the last flow action of the
                        // rule it came from, which is the one resolved.
                        skip_after = Some(acting_rule.skip_after_index);
                    }
                    FlowOutcome::Continue => {}
                }

                // Handle disruptive action
                if let Some(outcome) = &acting_rule.on_match.disruptive {
                    // Only apply if not in detection-only mode
                    let should_block = self.engine_mode() == RuleEngineMode::On;

                    match outcome {
                        DisruptiveOutcome::Deny(status) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::deny(*status, phase, rule.id.clone());
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Block => {
                            if should_block {
                                let mut intervention =
                                    Intervention::deny(self.default_status, phase, rule.id.clone());
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        // An allow is disruptive, so it runs only while the
                        // engine is On (src/rule_with_actions.cc:315-323),
                        // and ends the phase whatever its scope
                        // (src/rules_set.cc:162).
                        DisruptiveOutcome::Allow => {
                            if should_block {
                                self.allow = Some(AllowType::of(&acting_rule.actions));
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Redirect(url) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::redirect(url.clone(), phase, rule.id.clone());
                                // ModSecurity v3 keeps a redirect status the
                                // rule names (actions/disruptive/redirect.cc).
                                if let Some(status) = named_status(&acting_rule.actions)
                                    .filter(|status| (301..=307).contains(status))
                                {
                                    intervention.status = status;
                                }
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Drop => {
                            if should_block {
                                let mut intervention = Intervention::drop(phase, rule.id.clone());
                                // ModSecurity v3 keeps any status the rule
                                // names but 200 (actions/disruptive/drop.cc).
                                if let Some(status) = named_status(&acting_rule.actions)
                                    .filter(|&status| status != 200)
                                {
                                    intervention.status = status;
                                }
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Pass => {
                            // Continue processing
                        }
                    }
                }
            } else {
                // Rule didn't match. If it belongs to a chain, the chain as a
                // whole cannot match: drop the starter's held actions and skip
                // past the remaining links so they are never evaluated on
                // their own.
                if chain_state.in_chain || rule.is_chain {
                    chain_state.reset();
                    pending_chain_links.clear();
                    pending_chain_data.clear();
                    open_record.take_if(|open| matches!(open, OpenRecord::Held(_)));
                    while idx < rules.len() && rules[idx].is_chain {
                        idx += 1;
                    }
                    idx += 1;
                    continue;
                }
            }

            // End chain if this is the last rule in chain
            if chain_state.in_chain && !rule.is_chain {
                chain_state.end_chain();
            }

            idx += 1;
        }

        Ok(())
    }

    /// Evaluate a single rule.
    ///
    /// Inlined into the loop over a phase's rules: preparing the initial
    /// state at load calls it too, and a second caller would otherwise make
    /// it a function of its own on the request path.
    #[inline]
    fn evaluate_rule(
        &self,
        rule: &CompiledRule,
        owner: &CompiledRule,
        plan: Option<&RulePlan>,
        matches: &mut Vec<RuleMatch>,
        values: &mut ValueCache,
    ) -> Result<()> {
        let context = RuleContext {
            vars: &self.vars,
            rule: Some(&rule.metadata),
            web_app: self.ruleset.web_app_id(),
        };
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            // MATCHED_VAR is the value the previous rule matched on. This was
            // a literal `None`, so a rule reading MATCHED_VAR could never
            // fire, however many rules had matched before it.
            self.matched_vars.last().map(|(_, value)| value.as_str()),
            &self.matched_vars,
            &self.captures,
        )
        .with_context(&context);

        // A rule with no variable specs at all (i.e. SecAction) runs its
        // operator unconditionally — this is how CRS sets up TX thresholds.
        if rule.variables.is_empty() {
            let result = rule.operator.execute("");
            let matched = if rule.operator_negated {
                !result.matched
            } else {
                result.matched
            };
            // A SecAction has no variable, so there is nothing to report
            // as the match target.
            if matched {
                matches.push(RuleMatch {
                    captures: result.captures,
                    matched_variable: None,
                });
            }
            return Ok(());
        }

        // If the operator argument references runtime macros (e.g.
        // `@ge %{tx.inbound_anomaly_score_threshold}`), expand them against the
        // current TX state and recompile the operator so the comparison runs
        // against the resolved value. Otherwise use the precompiled operator,
        // which for an operand the engine cannot resolve is one that never
        // matches. The expansion waits for the first value: a rule whose
        // targets resolve to nothing never runs its operator.
        let expands_operand = !rule.operand_unresolvable && rule.operand_has_macro;
        let mut within_list = None;
        let mut dynamic_operator: Option<Option<Arc<dyn Operator>>> = None;
        // A numeric comparison is built in place rather than compiled.
        let mut numeric_operator: Option<Option<crate::operators::comparison::Numeric>> = None;

        // Apply transformations and match every value, as the resolver
        // produces it: no target's values are gathered first.
        //
        // Variables that resolve to nothing (e.g. an absent header) leave
        // nothing to test. ModSecurity does not run the operator when there
        // is no value to run it against, so the rule does not match --
        // including when the operator is negated. Reporting a negated
        // operator as a match there inverts "this variable is absent" into
        // "every request matches", which is how an unimplemented variable
        // turned CRS 920100 (`REQUEST_LINE "!@rx ..."`) into a rule that
        // denied all traffic. Absence is tested with `&VAR "@eq 0"`, which
        // always has a value, the count. The same holds for a rule whose
        // targets `ctl:` exclusions removed entirely.
        let too_short = plan.and_then(|plan| plan.too_short.as_ref());
        let chain = rule.transformations.id();
        let literal_slot = plan
            .and_then(|plan| plan.literal_slot)
            .and_then(|(group, slot)| Some((self.ruleset.chain_literals(group)?, slot)));
        // The last value (by where the request holds it) the rule did not
        // match.
        let mut last_miss: Option<(usize, usize)> = None;
        let mut test = |name: TargetName<'_>,
                        variable: crate::parser::VariableName,
                        value: Cow<'_, str>,
                        cacheable: bool,
                        values: &mut ValueCache| {
            let operator: &dyn Operator = if !expands_operand {
                rule.operator.as_ref()
            } else if let Some(key) = plan.and_then(|p| p.within_tx_key.as_deref()) {
                within_list.get_or_insert_with(|| {
                    let list = self.tx.values(key).first().map_or("", String::as_str);
                    crate::operators::WithinList::new(list)
                })
            } else if let Some(numeric) = numeric_operator.get_or_insert_with(|| {
                use crate::parser::OperatorName::{Eq, Ge, Gt, Le, Lt};
                matches!(rule.operator_spec.name, Eq | Gt | Lt | Ge | Le)
                    .then(|| {
                        let expanded = self.expand_operator_macros(&rule.operator_spec.argument);
                        crate::operators::comparison::Numeric::new(
                            rule.operator_spec.name,
                            &expanded,
                        )
                    })
                    .flatten()
            }) {
                numeric.as_operator()
            } else {
                let compiled = dynamic_operator.get_or_insert_with(|| {
                    let expanded = self.expand_operator_macros(&rule.operator_spec.argument);
                    compile_operator(&OperatorSpec {
                        negated: rule.operator_spec.negated,
                        name: rule.operator_spec.name,
                        argument: expanded.into_owned(),
                    })
                    // An expanded argument can come from the request
                    // (`@rx %{request_headers.x}`), so it may not compile.
                    // ModSecurity v3 treats that as neither a match nor a
                    // mismatch: the rule does not fire, negated or not, and
                    // evaluation goes on (operators/rx.cc,
                    // owasp-modsecurity/ModSecurity#3123). Returning the
                    // error instead would end the phase, and the rules after
                    // this one, the blocking evaluation among them, would
                    // never run.
                    .map_err(|err| {
                        // MSC_PCRE_ERROR, and TX:MSC_PCRE_ERROR after the
                        // rule (v3's reportRegexCompileError).
                        self.vars.regex_error.set(true);
                        tracing::debug!(
                            rule_id = rule.id.as_deref().unwrap_or("-"),
                            error = %err,
                            "expanded operator argument does not compile; the rule does not match"
                        );
                    })
                    .ok()
                });
                match compiled.as_deref() {
                    Some(operator) => operator,
                    None => return,
                }
            };

            // What the operator made of the value, transformed: the match is
            // recorded with the variable's name and that text.
            // Whether the value matched (and was recorded).
            let mut record = |transformed: &str, result: crate::operators::OperatorResult| {
                let hit = result.matched != rule.operator_negated;
                if hit {
                    let matched = MatchedVariable {
                        name: name.rendered(),
                        // ModSecurity's MATCHED_VAR is the *variable's* value,
                        // not the portion the operator hit. The portion is
                        // reported separately, since an audit log wants both:
                        // the value to judge the match, the portion to see
                        // what triggered it.
                        value: transformed.to_owned(),
                        portion: result.matched_value,
                    };
                    matches.push(RuleMatch {
                        captures: result.captures,
                        matched_variable: Some(matched),
                    });
                }
                hit
            };

            // `@restpath` reads the variable's value with the request's raw
            // target and stores what its placeholders took (ARGS_PATH).
            if let Some(rest_path) = (rule.operator_spec.name
                == crate::parser::OperatorName::RestPath)
                .then(|| operator.as_rest_path())
                .flatten()
            {
                let transformed = rule.transformations.apply(&value);
                let found = rest_path.evaluate(
                    variable,
                    &transformed,
                    &self.request.uri_raw,
                    &self.request.method,
                );
                let result = match found {
                    Some(args) => {
                        self.pending_effects
                            .borrow_mut()
                            .extend(args.into_iter().map(|(k, v)| Effect::PathArgument(k, v)));
                        crate::operators::OperatorResult::matched(transformed.to_string())
                    }
                    None => crate::operators::OperatorResult::no_match(),
                };
                record(&transformed, result);
                return;
            }

            // `@rbl` asks the engine's resolver whether the value is listed
            // (as v3: no answer, no match; TX:0 the value with `capture`).
            if let Some(rbl) = (rule.operator_spec.name == crate::parser::OperatorName::Rbl)
                .then(|| operator.as_rbl())
                .flatten()
            {
                let transformed = rule.transformations.apply(&value);
                let listed = rbl
                    .query(&transformed, self.ruleset.httpbl_key())
                    .zip(self.ruleset.dns())
                    .is_some_and(|(name, dns)| dns.resolve_ipv4(&name).is_some());
                let result = if listed {
                    crate::operators::OperatorResult::matched(transformed.to_string())
                } else {
                    crate::operators::OperatorResult::no_match()
                };
                record(&transformed, result);
                return;
            }

            // `@geoLookup` finds the value, an address, in the
            // SecGeoLookupDb database and fills GEO (as v3: no database, no
            // match).
            if rule.operator_spec.name == crate::parser::OperatorName::GeoLookup {
                let transformed = rule.transformations.apply(&value);
                let found = self
                    .ruleset
                    .geo_db()
                    .and_then(|db| crate::operators::geo_lookup(db, &transformed));
                let result = match found {
                    Some(fields) => {
                        self.pending_effects
                            .borrow_mut()
                            .extend(fields.into_iter().map(|(k, v)| Effect::Geo(k, v)));
                        crate::operators::OperatorResult::matched(transformed.to_string())
                    }
                    None => crate::operators::OperatorResult::no_match(),
                };
                record(&transformed, result);
                return;
            }

            // A value the request holds is transformed once per chain in a
            // phase, and the profile of what that made of it answers the
            // operator's checks for every rule with the chain
            // (super::values).
            // A value the request holds that this rule found no match in
            // before (the same string, as a repeated argument name is) is
            // not tested again: its result is the same.
            let held = match &value {
                Cow::Borrowed(value) if cacheable => Some((value.as_ptr() as usize, value.len())),
                _ => None,
            };
            if held.is_some() && held == last_miss {
                return;
            }

            // multiMatch: see `match_stages`.
            if let (Cow::Borrowed(value), true) = (&value, cacheable && rule.multi_match) {
                match match_stages(values, value, rule, operator, too_short) {
                    Ok(Some((stage, result))) => {
                        record(values.get(stage, value).0, result);
                        return;
                    }
                    Ok(None) => {
                        last_miss = held;
                        return;
                    }
                    // The cache is full: every stage again, uncached.
                    Err(()) => {}
                }
            }

            if let (Cow::Borrowed(value), true) = (&value, cacheable && !rule.multi_match) {
                let entry = match values.find(value, chain) {
                    Some(entry) => entry,
                    None => {
                        // A value the rule's regex cannot match whatever the
                        // transformations make of it is not transformed.
                        if let Some(bounds) = too_short {
                            let ruled_out = match values.untransformed(value) {
                                Some(profile) => bounds.rules_out_profile(profile),
                                None => bounds.rules_out(value.as_bytes()),
                            };
                            if ruled_out {
                                last_miss = held;
                                return;
                            }
                        }
                        match values.insert(value, chain, rule.transformations.apply(value)) {
                            Ok(entry) => entry,
                            Err(transformed) => {
                                let result =
                                    operator.execute_for_rule(&transformed, rule.operator_negated);
                                if !record(&transformed, result) {
                                    last_miss = held;
                                }
                                return;
                            }
                        }
                    }
                };
                // A rule whose regex needs a string the value does not hold
                // does not match (super::literals). The strings are looked
                // for once a rule's own checks leave the value in question.
                let profile = *values.get(entry, value).1;
                let ruled_out = operator.rules_out_profile(&profile)
                    || literal_slot.is_some_and(|(literals, slot)| {
                        !values.has_literal(entry, value, literals, slot)
                    });
                let (transformed, profile) = values.get(entry, value);
                let hit = record(
                    transformed,
                    if ruled_out {
                        crate::operators::OperatorResult::no_match()
                    } else {
                        operator.execute_profiled(transformed, rule.operator_negated, profile)
                    },
                );
                if !hit {
                    last_miss = held;
                }
                return;
            }

            // A value the rule's regex cannot match whatever the
            // transformations make of it is not transformed.
            if too_short.is_some_and(|bounds| bounds.rules_out(value.as_bytes())) {
                return;
            }

            // multiMatch: the operator at every stage of the pipeline, the
            // first stage that matches being the match (CRS 930110 finds
            // `..\` before t:cmdLine deletes the backslash)
            let (transformed, result) = if rule.multi_match {
                let Some(hit) = rule.transformations.find_stage(&value, |stage| {
                    let result = operator.execute_for_rule(stage, rule.operator_negated);
                    (result.matched != rule.operator_negated).then_some(result)
                }) else {
                    return;
                };
                hit
            } else {
                let transformed = rule.transformations.apply(&value);
                let result = operator.execute_for_rule(&transformed, rule.operator_negated);
                (transformed, result)
            };
            record(&transformed, result);
        };

        // A spec in count mode (`&VAR`) contributes the *number* of matching
        // values as a single value — 0 when the variable is absent — rather
        // than the values themselves. This matches ModSecurity's `&VARIABLE`
        // semantics and is what CRS's `SecRule &TX:x "@eq 0"` initialization
        // relies on.
        //
        // ctl:ruleRemoveTargetById, ByTag and ByMsg drop individual targets
        // from this rule for this transaction; a chain's links are named by
        // its starter (`owner`), as Coraza names them. The checks are hoisted
        // so rules with no exclusion -- effectively all of them -- pay one
        // comparison rather than a scan per variable.
        let owner_msg = owner.metadata.msg.as_deref();
        let removes = self.controls.removes_targets();
        let filter_by_id = removes && self.controls.has_target_removals(owner.id.as_deref());
        let filter_by_tag = removes
            && self.controls.may_remove_targets_by_tag(owner.tag_bloom)
            && self.controls.has_tag_target_removals(owner.tags());
        let filter_by_msg = removes && self.controls.has_msg_target_removals(owner_msg);
        let rule_has_removals = filter_by_id || filter_by_tag || filter_by_msg;

        for (position, spec) in rule.variables.iter().enumerate() {
            // An exclusion reduces the count, which is what a rule like
            // `SecRule &ARGS:x "@eq 0"` is asking about.
            let mut count = 0usize;
            if plan.is_some_and(|plan| plan.rules_out_target(position, &self.widths)) {
                continue;
            }
            // An exclusion names one variable, so it can only take values of
            // a target with that variable: the others are not filtered.
            let filter_targets = rule_has_removals
                && self.controls.removes_from_variable(
                    owner.id.as_deref(),
                    owner.tags(),
                    owner_msg,
                    spec,
                );
            let cacheable = chain != 0 && super::values::holds_request_data(spec.name);
            // A rule that no value of the target can match, by what the
            // values hold together, passes over the whole target: its
            // operator's checks of the values' profiles, and the strings its
            // regex needs (super::literals). A negated one would match every
            // value, and a count counts them.
            if cacheable
                && spec.selection.is_none()
                && !spec.count_mode
                && !rule.operator_negated
                && !rule.multi_match
                && !expands_operand
            {
                let summary = values.summary(
                    spec.name,
                    &rule.transformations,
                    literal_slot.map(|(literals, _)| literals),
                    |visit| resolver.visit_all(spec.name, |_, value| visit(value)),
                );
                if summary.is_some_and(|summary| {
                    summary
                        .profile
                        .is_some_and(|profile| rule.operator.rules_out_profile(profile))
                        || literal_slot.is_some_and(|(_, slot)| !summary.holds(slot))
                }) {
                    continue;
                }
            }
            let each = |name: ResolvedName<'_>, value: Cow<'_, str>| {
                // Rendered only for a target a `ctl:` exclusion can concern.
                if filter_targets && self.removes_value(owner, spec, &name.rendered()) {
                    return;
                }
                if spec.count_mode {
                    count += 1;
                } else {
                    test(TargetName::Value(name), spec.name, value, cacheable, values);
                }
            };
            // A target the plan prepared is read where the plan says; the
            // resolver finds any other, and every target without a plan.
            match plan.map(|plan| plan.target(position)) {
                Some(TargetPlan::TxKey {
                    key,
                    lowered,
                    position,
                }) => resolver.visit_tx_key(key, lowered, *position, each),
                Some(TargetPlan::TxRegex { pattern, positions }) => resolver.visit_tx_regex(
                    spec,
                    pattern,
                    positions,
                    self.ruleset.initial_state().map(|state| state.tx()),
                    each,
                ),
                Some(TargetPlan::HeaderKey { key, lowered }) => {
                    resolver.visit_header_key(key, lowered, each)
                }
                Some(TargetPlan::Resolver) | None => resolver.visit(spec, each),
            }
            if spec.count_mode {
                let mut digits = [0u8; 20];
                test(
                    TargetName::Count(spec),
                    spec.name,
                    Cow::Borrowed(decimal(count, &mut digits)),
                    false,
                    values,
                );
            }
        }

        Ok(())
    }

    /// Whether a `ctl:` target removal by the id, a tag or the message of
    /// `owner` (a rule, or the starter of the chain a link is in) takes the
    /// value named `name` of target `spec`.
    #[inline(never)]
    fn removes_value(&self, owner: &CompiledRule, spec: &VariableSpec, name: &str) -> bool {
        let controls = &self.controls;
        controls.is_target_removed(owner.id.as_deref(), spec, name)
            || controls.may_remove_targets_by_tag(owner.tag_bloom)
                && controls.is_target_removed_by_tag(owner.tags(), spec, name)
            || controls.is_target_removed_by_msg(owner.metadata.msg.as_deref(), spec, name)
    }

    /// Apply a `ctl:` action. v3's `ctl:requestBodyProcessor` sets
    /// REQBODY_PROCESSOR at once, so later phase-1 rules see the choice. A
    /// body setting changes only before its body is read, as Coraza takes
    /// it: the request's in phase 1, the response's up to phase 3.
    fn apply_control(&mut self, directive: CtlDirective) {
        let too_late = match directive {
            CtlDirective::RequestBodyLimit(_) => self.phase > Phase::RequestHeaders,
            CtlDirective::ResponseBodyAccess(_)
            | CtlDirective::ResponseBodyLimit(_)
            | CtlDirective::ResponseBodyProcessor(_) => self.phase > Phase::ResponseHeaders,
            _ => false,
        };
        if too_late {
            tracing::debug!(?directive, "a body ctl: after its body was read is ignored");
            return;
        }
        if let CtlDirective::RequestBodyProcessor(processor) = &directive {
            self.request.body_processor = processor.to_string();
        }
        if let CtlDirective::ResponseBodyProcessor(processor) = &directive {
            self.response.processor.get_or_insert_default().name = processor.to_string();
        }
        self.controls.apply(directive);
    }

    /// Store what `@restpath` and `@geoLookup` found in the rule just run:
    /// `ARGS_PATH` and `GEO` (a key at a time, as v3 sets them). When the
    /// request's arguments changed, their widths are taken again and the
    /// values transformed so far are forgotten: both describe `ARGS`.
    fn store_effects(&mut self, values: &mut ValueCache) {
        let found = std::mem::take(&mut *self.pending_effects.borrow_mut());
        if found.is_empty() {
            return;
        }
        let mut added = false;
        for effect in found {
            match effect {
                Effect::PathArgument(name, value) => {
                    added |= self.request.add_path_argument(&name, &value);
                }
                Effect::Geo(key, value) => {
                    self.request.geo.get_or_insert_default().set_ref(key, value);
                }
            }
        }
        if added {
            self.widths = Widths::of(&self.request);
            values.clear();
        }
    }

    /// Expand `%{...}` macros in an operator argument, or a rule's message,
    /// against the transaction as it is now.
    ///
    /// Any variable expands, as in libmodsecurity: `MATCHED_VAR` and
    /// `MATCHED_VAR_NAME`, the `TX` collection (thresholds,
    /// `tx.allowed_methods`), `REQUEST_HEADERS.<name>`, a member of any other
    /// collection (CRS 920650 compares REQUEST_METHOD with `%{ARGS._method}`)
    /// and a bare variable name (`%{REQUEST_METHOD}`), else a TX key of that
    /// name. A variable this engine does not resolve expands to nothing.
    fn expand_operator_macros<'a>(&'a self, arg: &'a str) -> Cow<'a, str> {
        let tx =
            |name: &str| Cow::Borrowed(self.tx.values(name).first().map_or("", String::as_str));
        operand_macro::expand(arg, |operand| match operand {
            OperandMacro::MatchedVar => {
                Cow::Borrowed(self.matched_vars.last().map_or("", |(_, v)| v.as_str()))
            }
            OperandMacro::MatchedVarName => {
                Cow::Borrowed(self.matched_vars.last().map_or("", |(n, _)| n.as_str()))
            }
            OperandMacro::Tx(name) => tx(name),
            OperandMacro::Bare(name) => self
                .macro_variable(&name.to_ascii_uppercase())
                .map(Cow::Owned)
                .unwrap_or_else(|| tx(name)),
            OperandMacro::RequestHeader(name) => Cow::Borrowed(
                self.request
                    .headers
                    .values(&name.to_ascii_lowercase())
                    .first()
                    .map_or("", String::as_str),
            ),
            OperandMacro::Member(collection, name) if collection.eq_ignore_ascii_case("rule") => {
                Cow::Owned(self.rule_field(name))
            }
            OperandMacro::Member(collection, name) => Cow::Owned(
                self.macro_variable(&format!("{}:{}", collection.to_ascii_uppercase(), name))
                    .unwrap_or_default(),
            ),
        })
    }

    /// The first value of a variable written as a rule target (`ARGS:_method`,
    /// `REQUEST_METHOD`), for a macro. `None` when the name is not a variable
    /// this engine resolves.
    fn macro_variable(&self, target: &str) -> Option<String> {
        let spec = crate::parser::parse_single_variable(target).ok()?;
        if !spec.name.is_implemented() {
            return None;
        }
        let context = RuleContext {
            vars: &self.vars,
            rule: self.running_metadata(),
            web_app: self.ruleset.web_app_id(),
        };
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            self.matched_vars.last().map(|(_, value)| value.as_str()),
            &self.matched_vars,
            &self.captures,
        )
        .with_context(&context);
        Some(
            resolver
                .resolve(&spec)
                .into_iter()
                .next()
                .map(|(_, v)| v)
                .unwrap_or_default(),
        )
    }

    /// Publish the captures of a `capture` rule as `TX:0`..`TX:9`.
    ///
    /// `whole` is the text the operator matched (TX:0); `groups` are the regex
    /// groups, in order (TX:1...). Slots the match did not fill are removed so
    /// a stale value from an earlier rule cannot be read.
    ///
    /// Clearing all ten slots first is deliberate, and differs from
    /// libmodsecurity v3: there each capture is stored on its own and nothing
    /// is removed (`operators/rx.cc:104-113`), so a higher slot written by an
    /// earlier rule survives a match that did not fill it. A rule that reads
    /// `%{tx.3}` after a match with two groups then sees the old value. No
    /// ruleset should depend on a leftover like that, so the stale read is
    /// closed here.
    fn store_captures(&mut self, whole: Option<String>, groups: &[String]) {
        self.tx.delete_captures();
        if let Some(w) = whole {
            self.tx.set(CAPTURE_KEYS[0].to_owned(), w);
        }
        for (i, g) in groups.iter().take(9).enumerate() {
            self.tx.set(CAPTURE_KEYS[i + 1].to_owned(), g.clone());
        }
    }

    /// v3's actions after a full match that this engine keeps on the
    /// transaction: the running rule (for `%{rule.*}`), the severity (so
    /// the rule's own message sees HIGHEST_SEVERITY with it), then
    /// `setenv`. Out of line: the rule loop stays as small as it was.
    #[inline(never)]
    fn after_full_match(&mut self, at: RuleAt, rule: &CompiledRule) {
        self.running_rule = Some(at);
        if let Some(severity) = rule.metadata.severity {
            self.vars.highest_severity = self.vars.highest_severity.min(severity);
        }
        self.after_full_match_link(rule);
    }

    #[inline(never)]
    fn after_full_match_link(&mut self, rule: &CompiledRule) {
        for text in &rule.on_match.env_ops {
            self.apply_setenv(text);
        }
        if !rule.on_match.collection_ops.is_empty() {
            self.name_collections(&rule.on_match.collection_ops);
            self.expire_variables(&rule.on_match.collection_ops);
        }
    }

    /// Give the transaction the engine's store of persistent collections.
    pub(crate) fn set_collection_store(&mut self, store: Arc<super::persistent::CollectionStore>) {
        self.store = Some(store);
    }

    /// `initcol`, `setsid`, `setuid`, `setrsc`: the record each collection
    /// uses from now on, its variables loaded. Naming the record it already
    /// uses does nothing.
    fn name_collections(&mut self, ops: &[crate::actions::CollectionOp]) {
        use crate::actions::CollectionOp;
        for op in ops {
            let CollectionOp::Name(collection, raw) = op else {
                continue;
            };
            let key = if raw.contains("%{") {
                self.expand_operator_macros(raw).into_owned()
            } else {
                raw.clone()
            };
            let persistent = self.vars.persistent.get_or_insert_default();
            let slot = collection.index();
            if persistent.keys[slot].as_deref() == Some(key.as_str()) {
                continue;
            }
            let mut values = crate::variables::HashMapCollection::default();
            if let Some(store) = &self.store {
                for (name, value) in store.load(*collection, self.ruleset.web_app_id(), &key) {
                    values.add(name, value);
                }
            }
            let persistent = self.vars.persistent.get_or_insert_default();
            persistent.keys[slot] = Some(key);
            persistent.values[slot] = values;
        }
    }

    /// `expirevar:ip.hits=60`: in a collection this transaction named.
    fn expire_variables(&mut self, ops: &[crate::actions::CollectionOp]) {
        use crate::actions::CollectionOp;
        for op in ops {
            let CollectionOp::Expire(var, seconds) = op else {
                continue;
            };
            let expand = |text: &str| {
                if text.contains("%{") {
                    self.expand_operator_macros(text).into_owned()
                } else {
                    text.to_string()
                }
            };
            let (var, seconds) = (expand(var), expand(seconds));
            let Some((collection, name)) = var.split_once('.') else {
                continue;
            };
            let Some(collection) = super::persistent::Persistent::named(collection) else {
                continue;
            };
            let seconds = leading_int(&seconds).max(0) as u64;
            let (Some(store), Some(key)) = (
                &self.store,
                self.vars
                    .persistent
                    .as_deref()
                    .and_then(|p| p.keys[collection.index()].as_deref()),
            ) else {
                continue;
            };
            store.expire(
                collection,
                self.ruleset.web_app_id(),
                key,
                &name.to_ascii_lowercase(),
                seconds,
            );
        }
    }

    /// A setvar on a persistent collection: applied to its record in the
    /// store, under the record's lock, and to this transaction's copy. A
    /// collection no rule named takes nothing (as ModSecurity v2; v3 would
    /// write to one record every request shares).
    fn apply_persistent_setvar(
        &mut self,
        collection: super::persistent::Persistent,
        name: &str,
        change: SetVarChange,
    ) {
        use super::persistent::Change;
        let slot = collection.index();
        let Some(key) = self
            .vars
            .persistent
            .as_deref()
            .and_then(|p| p.keys[slot].clone())
        else {
            tracing::debug!(
                collection = collection.name(),
                variable = name,
                "setvar on a collection no rule named (initcol, setsid, setuid); skipped"
            );
            return;
        };
        let name = name.to_ascii_lowercase();
        let change = match change {
            SetVarChange::Set(value) => Change::Set(value),
            SetVarChange::Increment(n) => Change::Add(n),
            SetVarChange::Decrement(n) => Change::Add(n.saturating_neg()),
            SetVarChange::Delete => Change::Delete,
        };
        let value = match &self.store {
            Some(store) => store.apply(collection, self.ruleset.web_app_id(), &key, &name, change),
            // A transaction made without an engine: kept in the
            // transaction.
            None => {
                let current = self
                    .vars
                    .persistent
                    .as_deref()
                    .and_then(|p| p.values[slot].values(&name).first().cloned());
                match change {
                    Change::Set(value) => Some(value),
                    Change::Add(n) => Some(
                        current
                            .as_deref()
                            .map_or(0, leading_int)
                            .saturating_add(n)
                            .to_string(),
                    ),
                    Change::Delete => None,
                }
            }
        };
        let Some(persistent) = self.vars.persistent.as_deref_mut() else {
            return;
        };
        let values = &mut persistent.values[slot];
        match value {
            Some(value) => values.set(name, value),
            None => values.delete(&name),
        }
    }

    /// The running rule's metadata, if a rule is running.
    fn running_metadata(&self) -> Option<&crate::actions::RuleMetadata> {
        let at = self.running_rule?;
        self.ruleset
            .rules_for_phase(at.phase)
            .get(at.index)
            .map(|rule| &rule.metadata)
    }

    /// `%{rule.<name>}`: the running rule's `id`, `rev`, `severity`, and its
    /// `msg` and `logdata` with their own macros expanded, as v3 gives them.
    fn rule_field(&self, name: &str) -> String {
        let Some(meta) = self.running_metadata() else {
            return String::new();
        };
        let text = match name.to_ascii_lowercase().as_str() {
            "id" => return meta.id.clone().unwrap_or_default(),
            "rev" => return meta.rev.clone().unwrap_or_default(),
            "severity" => return meta.severity.map(|s| s.to_string()).unwrap_or_default(),
            "msg" => meta.msg.as_deref(),
            "logdata" => meta.logdata.as_deref(),
            _ => return String::new(),
        };
        let text = text.unwrap_or_default();
        if !text.contains("%{") || self.expanding_rule_text.replace(true) {
            return text.to_string();
        }
        let expanded = self.expand_operator_macros(text).into_owned();
        self.expanding_rule_text.set(false);
        expanded
    }

    /// `setenv:name=value`: `ENV:name` for the rest of the transaction.
    /// Without a `=` nothing is set (v3 returns early too).
    fn apply_setenv(&mut self, text: &str) {
        let text = if text.contains("%{") {
            self.expand_operator_macros(text).into_owned()
        } else {
            text.to_string()
        };
        if let Some((name, value)) = text.split_once('=') {
            self.vars
                .env
                .get_or_insert_default()
                .set(name.to_string(), value.to_string());
        }
    }

    /// Apply a setvar operation.
    fn apply_setvar(&mut self, op: &RuleSetVar, rule_id: Option<&str>) {
        // The variable name may carry a macro too (CRS 920450:
        // `tx.header_name_920450_%{tx.0}`, one variable per request header);
        // without expanding it every header would overwrite one variable.
        let name = if op.name.contains("%{") {
            Cow::Owned(self.expand_operator_macros(&op.name).into_owned())
        } else {
            Cow::Borrowed(op.name.as_str())
        };
        // A macro-bearing value (e.g. `+%{tx.critical_anomaly_score}`) is
        // resolved here, where TX state is available. Which operation it is
        // comes from the text as written, before any expansion.
        let change = match &op.operation {
            SetVarOperation::Macro(raw) => {
                let (kind, operand) = split_setvar_rhs(raw);
                let operand = self.expand_operator_macros(operand);
                match kind {
                    SetVarKind::Set => SetVarChange::Set(operand.into_owned()),
                    SetVarKind::Add => SetVarChange::Increment(leading_int(&operand)),
                    SetVarKind::Subtract => SetVarChange::Decrement(leading_int(&operand)),
                }
            }
            SetVarOperation::Set(value) => SetVarChange::Set(value.clone()),
            SetVarOperation::Increment(n) => SetVarChange::Increment(*n),
            SetVarOperation::Decrement(n) => SetVarChange::Decrement(*n),
            SetVarOperation::Delete => SetVarChange::Delete,
        };

        if let Some(rule_id) = rule_id.filter(|_| self.record_setvar_effects) {
            self.setvar_effects.push(SetVarEffect {
                rule_id: rule_id.to_string(),
                collection: op.collection.to_ascii_lowercase(),
                key: name.to_string(),
                op: change.clone(),
            });
        }

        // Collection names are lower case from the parser.
        if op.collection != "tx" {
            if let Some(collection) = super::persistent::Persistent::named(&op.collection) {
                self.apply_persistent_setvar(collection, &name, change);
            }
            return;
        }
        // The rule's own text is copied only where TX has to own it.
        match change {
            SetVarChange::Set(value) => self.tx.set_str(&name, value),
            SetVarChange::Increment(n) => self.tx.increment(&name, n),
            SetVarChange::Decrement(n) => self.tx.decrement(&name, n),
            SetVarChange::Delete => self.tx.delete(&name),
        }
    }
}

/// `n` in decimal, written into `digits`.
fn decimal(mut n: usize, digits: &mut [u8; 20]) -> &str {
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    std::str::from_utf8(&digits[at..]).expect("ASCII digits")
}

/// The first stage of `value` at which `rule`'s `operator` (with the rule's
/// negation) matches, a `multiMatch` rule's match, as
/// `TransformationPipeline::find_stage` finds it: the value before any
/// transformation, then after each transformation that changed it. Each
/// stage is the entry of the chain of the transformations so far
/// (`CompiledRule::stage_pipelines`), made from the stage before and kept for
/// the other rules with that chain. The entry of the stage that matched and
/// the operator's result; `Err` when the cache is full.
#[inline(never)]
fn match_stages(
    values: &mut ValueCache,
    value: &str,
    rule: &CompiledRule,
    operator: &dyn Operator,
    too_short: Option<&super::plan::TooShort>,
) -> std::result::Result<Option<(usize, crate::operators::OperatorResult)>, ()> {
    if too_short.is_some_and(|bounds| {
        values
            .untransformed(value)
            .is_some_and(|profile| bounds.rules_out_profile(profile))
    }) {
        return Ok(None);
    }
    let mut stage = values.untransformed_entry(value).ok_or(())?;
    let mut changed = true;
    let mut stages = rule
        .stage_pipelines
        .get(1..)
        .unwrap_or_default()
        .iter()
        .map(TransformationPipeline::id)
        .zip(rule.transformations.transformations());
    loop {
        if changed {
            let (text, profile) = values.get(stage, value);
            // A stage holding none of the strings the operator needs is
            // not searched.
            let result = if operator.rules_out_profile(profile)
                || operator.rules_out_bytes(&profile.bytes(text))
            {
                crate::operators::OperatorResult::no_match()
            } else {
                operator.execute_profiled(text, rule.operator_negated, profile)
            };
            if result.matched != rule.operator_negated {
                return Ok(Some((stage, result)));
            }
        }
        let Some((chain, transformation)) = stages.next() else {
            return Ok(None);
        };
        let (next, stage_changed) = values
            .derive(value, stage, chain, transformation)
            .ok_or(())?;
        changed = stage_changed;
        stage = next;
    }
}

/// How a `setvar` right-hand side changes its variable.
enum SetVarKind {
    /// `setvar:tx.x=value`
    Set,
    /// `setvar:tx.x=+n`
    Add,
    /// `setvar:tx.x=-n`
    Subtract,
}

/// Split a `setvar` right-hand side, as written in the rule, into the
/// operation and the text of its operand.
///
/// libmodsecurity fixes the operation when it parses the rule: `=+` and `=-`
/// are tokens of their own (`seclang-scanner.ll:489-490`, `726-728`, mapped
/// to `sumAndSetOperation` and `substractAndSetOperation` at
/// `seclang-parser.yy:3145-3152`), and only the operand after them is a
/// run-time string. So `setvar:tx.x=%{tx.0}` is an assignment even when
/// `TX:0` expands to `-7`; reading the sign after expansion would turn it into
/// a decrement.
fn split_setvar_rhs(raw: &str) -> (SetVarKind, &str) {
    if let Some(rest) = raw.strip_prefix('+') {
        (SetVarKind::Add, rest)
    } else if let Some(rest) = raw.strip_prefix('-') {
        (SetVarKind::Subtract, rest)
    } else {
        (SetVarKind::Set, raw)
    }
}

/// The integer at the start of an expanded operand, or 0 when there is none.
///
/// libmodsecurity reads the operand with `stoi` and takes 0 if that throws
/// (`set_var.cc:93-100`), so `5abc` is 5, `abc` and the empty string are 0,
/// and a sign belongs to the number: `=+%{tx.0}` with `TX:0` = `-7` adds -7.
/// (Not identical to `stoi`: that is 32-bit, this is 64-bit, and `trim_start`
/// skips Unicode whitespace where `stoi` skips the C locale's `isspace`.)
pub(crate) fn leading_int(s: &str) -> i64 {
    let s = s.trim_start();
    let digits = s
        .strip_prefix(['+', '-'])
        .unwrap_or(s)
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    let sign = s.len() - s.strip_prefix(['+', '-']).unwrap_or(s).len();
    s[..sign + digits].parse().unwrap_or(0)
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("phase", &self.phase)
            .field("has_intervention", &self.intervention.is_some())
            .field("anomaly_score", &self.anomaly_score())
            .field("matched_rules", &self.matched_rules())
            .finish()
    }
}

/// A fresh identifier for a new transaction, backing `UNIQUE_ID`.
///
/// Three parts: the creation time `now` in microseconds, so IDs stay distinct
/// across restarts; a process-wide sequence number, so two transactions
/// created in the same microsecond still differ; and a random part, so the
/// value cannot be predicted. CRS hashes it to decide which requests fall
/// inside its sampling percentage (rule 901410), and a client able to
/// predict it could choose to fall outside the sample.
///
/// The random part comes from the standard library's per-process hash seed,
/// which avoids a dependency on a random number crate for a value that does
/// not need to be cryptographically strong.
fn generate_unique_id(now: std::time::Duration) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u128(now.as_nanos());
    format!(
        "{}{:06}-{:x}-{:016x}",
        now.as_secs(),
        now.subsec_micros(),
        seq,
        hasher.finish()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variables::Collection;

    #[test]
    fn counts_are_written_in_decimal() {
        for n in [0, 7, 10, 4096, usize::MAX] {
            assert_eq!(super::decimal(n, &mut [0; 20]), n.to_string());
        }
    }

    fn make_ruleset(rules: &str) -> Arc<CompiledRuleset> {
        Arc::new(CompiledRuleset::from_string(rules).unwrap())
    }

    #[test]
    fn test_basic_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(tx.has_intervention());
        let intervention = tx.intervention().unwrap();
        assert_eq!(intervention.status, 403);
    }

    #[test]
    fn test_no_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/public/index.html", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
    }

    #[test]
    fn test_setvar() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /test" "id:1,phase:1,pass,setvar:TX.score=5"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/test/page", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
        let score = tx
            .tx()
            .get("score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(score, Some("5".to_string()));
    }

    #[test]
    fn test_operator_arg_macro_ge_threshold() {
        // @ge with a %{tx.*} argument must compare against the resolved value.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.has_intervention(),
            "score 10 >= threshold 5 should block"
        );
    }

    #[test]
    fn test_operator_arg_macro_ge_below_threshold() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=3"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            !tx.has_intervention(),
            "score 3 < threshold 5 should not block"
        );
    }

    #[test]
    fn test_negated_within_macro_does_not_block_allowed() {
        // Regression for the 911100 case: a negated @within whose argument is a
        // resolvable macro must not block when the value IS in the list.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(!tx.has_intervention(), "GET is allowed, must not block");
    }

    #[test]
    fn test_negated_within_macro_blocks_disallowed() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "POST is not allowed, must block");
    }

    #[test]
    fn test_secaction_sets_tx_and_macro_resolves() {
        // CRS-style: SecAction (no variables) seeds a TX threshold that a later
        // rule's operator macro resolves against.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let threshold = tx
            .tx()
            .get("threshold")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            threshold,
            Some("5".to_string()),
            "SecAction setvar must apply"
        );
        assert!(tx.has_intervention(), "10 >= 5 should block");
    }

    #[test]
    fn test_request_header_named_selector_matches() {
        // REQUEST_HEADERS:User-Agent must match regardless of header-name case.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("User-Agent", "sqlmap/1.0").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "User-Agent selector should match");
    }

    #[test]
    fn test_setvar_value_macro_accumulates() {
        // CRS-style score accumulation: setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'
        // must add the resolved delta (5), and twice must yield 10.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.critical_anomaly_score=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
            SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("10".to_string()),
            "two +5 macro increments should total 10"
        );
    }

    #[test]
    fn test_setvar_value_macro_unresolved_is_noop() {
        // An unresolved macro delta must not silently increment by 1.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.missing}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("0".to_string()),
            "unresolved macro increment should be a no-op"
        );
    }

    #[test]
    fn test_detection_only_mode() {
        let _ruleset = make_ruleset(
            r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(
            Arc::new(
                CompiledRuleset::from_string(
                    r#"
                SecRuleEngine DetectionOnly
                SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            "#,
                )
                .unwrap(),
            ),
            403,
        );
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        // Should match but not block
        assert!(!tx.has_intervention());
        assert!(tx.matched_rules().contains(&"1".to_string()));
    }
}
