//! Protocol-aware Layer-4.5 proxy engines for PostgreSQL, MySQL, Redis, and SSH.
//!
//! When a `[[tcp]]` listener configures `protocol = "raw"` (the default), this
//! module is never invoked and raw L4 relays pay zero overhead. When set to
//! `postgres`, `mysql`, `redis`, or `ssh`, this module provides:
//!
//! * **Pre-connect handshake inspection** (PostgreSQL `SSLRequest` /
//!   `StartupMessage`, SSH-2.0 banner validation & tarpit) before touching an
//!   upstream backend — enabling database-name routing and blocking abusive
//!   peers before upstream sockets are consumed.
//! * **Streaming incremental wire-protocol framing** with strict per-frame
//!   memory bounds (`MAX_INSPECT_FRAME`) so large `COPY`/BLOB/bulk payloads
//!   stream through without buffering unbounded RAM.
//! * **Policy enforcement with real wire-protocol errors** (PostgreSQL
//!   `ErrorResponse` + `ReadyForQuery`, MySQL `ERR_Packet`, pipeline-safe Redis
//!   RESP `-ERR`) so blocked commands keep healthy client sessions alive.
//! * **Low-cardinality Prometheus metrics & structured audit events** for
//!   commands, blocks, upstream errors, and slow queries/commands.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{ProtocolPolicy, TcpProtocol};
use crate::metrics::Metrics;

/// Maximum wire frame buffered in memory for inspection (1 MiB).
/// Larger frames (e.g., Postgres COPY / MySQL BLOB / Redis bulk values) stream
/// through in skip-mode without accumulating RAM.
const MAX_INSPECT_FRAME: usize = 1024 * 1024;
const MAX_PENDING_TIMESTAMPS: usize = 1024;
const MAX_TRACKED_PG_OBJECTS: usize = 1024;

/// Compiled, case-normalized protocol policy shared across connections on one
/// `[[tcp]]` listener.
pub struct CompiledProtocolPolicy {
    pub protocol: TcpProtocol,
    pub listener: String,
    pub allowed_users: Vec<String>,
    pub allowed_databases: Vec<String>,
    /// Uppercase blocked commands / SQL verbs.
    pub blocked_commands: Vec<String>,
    pub read_only: bool,
    pub slow_command_ms: u64,
    pub max_auth_failures: u32,
    pub postgres_reject_ssl: bool,
    /// True when the owning `[[tcp]]` listener defines named `routes` pools
    /// (e.g., PostgreSQL database routing), requiring inspection of startup
    /// handshakes rather than fail-open native SSL passthrough.
    pub has_routes: bool,
    pub ssh_require_v2: bool,
    pub ssh_allowed_clients: Vec<String>,
    pub ssh_blocked_clients: Vec<String>,
    pub ssh_banner_timeout: Duration,
    pub ssh_tarpit: Duration,
}

impl CompiledProtocolPolicy {
    pub fn compile(listener: &str, protocol: TcpProtocol, raw: &ProtocolPolicy) -> Arc<Self> {
        Self::compile_with_routes(listener, protocol, raw, false)
    }

    pub fn compile_with_routes(
        listener: &str,
        protocol: TcpProtocol,
        raw: &ProtocolPolicy,
        has_routes: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            protocol,
            listener: listener.to_string(),
            allowed_users: raw.allowed_users.clone(),
            allowed_databases: raw.allowed_databases.clone(),
            blocked_commands: raw
                .blocked_commands
                .iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect(),
            read_only: raw.read_only,
            slow_command_ms: raw.slow_command_ms,
            max_auth_failures: raw.max_auth_failures,
            postgres_reject_ssl: raw.postgres_reject_ssl,
            has_routes,
            ssh_require_v2: raw.ssh_require_v2,
            ssh_allowed_clients: raw
                .ssh_allowed_clients
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            ssh_blocked_clients: raw
                .ssh_blocked_clients
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            ssh_banner_timeout: Duration::from_millis(raw.ssh_banner_timeout_ms.max(100)),
            ssh_tarpit: Duration::from_millis(raw.ssh_tarpit_ms),
        })
    }

    #[inline]
    fn user_allowed(&self, user: &str) -> bool {
        self.allowed_users.is_empty() || self.allowed_users.iter().any(|u| u == user)
    }

    #[inline]
    fn database_allowed(&self, db: &str) -> bool {
        self.allowed_databases.is_empty() || self.allowed_databases.iter().any(|d| d == db)
    }

    #[inline]
    fn has_sql_policy(&self) -> bool {
        self.read_only || !self.blocked_commands.is_empty()
    }

    #[inline]
    fn has_mysql_policy(&self) -> bool {
        !self.allowed_users.is_empty()
            || !self.allowed_databases.is_empty()
            || self.has_sql_policy()
    }

    #[inline]
    fn must_reject_postgres_ssl(&self) -> bool {
        self.postgres_reject_ssl
            || !self.allowed_users.is_empty()
            || !self.allowed_databases.is_empty()
            || self.has_sql_policy()
            || self.has_routes
    }

    #[inline]
    fn has_redis_policy(&self) -> bool {
        self.read_only || !self.blocked_commands.is_empty() || self.max_auth_failures > 0
    }

    #[inline]
    fn sql_verb_blocked(&self, verb_upper: &str) -> bool {
        if self.blocked_commands.iter().any(|b| b == verb_upper) {
            return true;
        }
        // In read-only mode, fail closed via an explicit allowlist of safe
        // read-only / transaction verbs so newly added, administrative, or
        // dynamic verbs (PREPARE, EXECUTE, SET, SHUTDOWN, KILL, FLUSH, etc.)
        // cannot bypass read-only enforcement.
        if self.read_only && !is_sql_read_only(verb_upper) {
            return true;
        }
        // Dynamic SQL execution (`PREPARE`/`EXECUTE`/`DO`) can execute
        // arbitrary SQL built at runtime (e.g., `PREPARE s FROM @q`), which
        // inherently bypasses static `blocked_commands` filtering.
        if !self.blocked_commands.is_empty() && matches!(verb_upper, "PREPARE" | "EXECUTE" | "DO") {
            return true;
        }
        false
    }

    #[inline]
    fn redis_cmd_blocked(&self, cmd_upper: &str) -> bool {
        if self.blocked_commands.iter().any(|b| b == cmd_upper) {
            return true;
        }
        self.read_only && !is_redis_read_only(cmd_upper)
    }
}

/// Outcome of the optional pre-connect handshake stage (before touching any
/// upstream backend).
pub enum PreConnectOutcome {
    /// Proceed to connect to upstream. `route_key` (if `Some`) selects a named
    /// pool from `tcp.routes` (e.g., Postgres database name); `prefetched`
    /// contains exact client wire bytes already read that must be flushed to
    /// the upstream immediately after connect.
    Continue {
        route_key: Option<String>,
        prefetched: Bytes,
        inspector: Box<dyn ProtocolInspector>,
    },
    /// Rejected during pre-connect handshake (upstream was never contacted).
    Blocked(&'static str),
}

/// Action produced by a [`ProtocolInspector`] for one chunk of stream traffic.
#[derive(Default)]
pub struct InspectAction {
    /// Bytes to forward to the opposite peer (upstream for client chunks,
    /// client for upstream chunks).
    pub forward: Bytes,
    /// Optional synthetic wire reply sent back to the *client* (e.g.,
    /// PostgreSQL `ErrorResponse`, MySQL `ERR_Packet`, Redis `-ERR`).
    pub reply_to_client: Bytes,
    /// Close the connection immediately after flushing `forward` / `reply_to_client`.
    pub close: bool,
    /// Optional outcome label override when closing due to policy/auth block.
    pub close_outcome: Option<&'static str>,
}

/// Streaming per-connection protocol state machine.
pub trait ProtocolInspector: Send {
    fn on_client(&mut self, data: &[u8]) -> InspectAction;
    fn on_upstream(&mut self, data: &[u8]) -> InspectAction;
    /// When `true`, all remaining traffic can be relayed untouched without
    /// framing overhead (e.g., SSH after banner inspection, or TLS-upgraded
    /// Postgres/MySQL connections).
    fn is_passthrough(&self) -> bool {
        false
    }
}

struct PassthroughInspector;
impl ProtocolInspector for PassthroughInspector {
    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }
    fn on_upstream(&mut self, data: &[u8]) -> InspectAction {
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }
    fn is_passthrough(&self) -> bool {
        true
    }
}

/// Lightweight `Clone`-able handle to the 4 protocol Prometheus counters.
#[derive(Clone)]
pub struct ProtocolMetrics {
    pub commands: wafi_common::metrics::IntCounterVec,
    pub blocked: wafi_common::metrics::IntCounterVec,
    pub errors: wafi_common::metrics::IntCounterVec,
    pub slow_commands: wafi_common::metrics::IntCounterVec,
}

impl ProtocolMetrics {
    pub fn from_metrics(m: &Metrics) -> Self {
        Self {
            commands: m.protocol_commands.clone(),
            blocked: m.protocol_blocked.clone(),
            errors: m.protocol_errors.clone(),
            slow_commands: m.protocol_slow_commands.clone(),
        }
    }
}

/// Run protocol-specific pre-connect inspection on `client` (before selecting
/// or dialing an upstream) and return the per-session [`ProtocolInspector`].
pub async fn pre_connect<S>(
    client: &mut S,
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    handshake_timeout: Duration,
) -> anyhow::Result<PreConnectOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match policy.protocol {
        TcpProtocol::Raw => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: Box::new(PassthroughInspector),
        }),
        TcpProtocol::Postgres => {
            pre_connect_postgres(client, peer, policy, metrics, handshake_timeout).await
        }
        TcpProtocol::Mysql => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: Box::new(MysqlInspector::new(peer, policy, metrics)),
        }),
        TcpProtocol::Redis => Ok(PreConnectOutcome::Continue {
            route_key: None,
            prefetched: Bytes::new(),
            inspector: Box::new(RedisInspector::new(peer, policy, metrics)),
        }),
        TcpProtocol::Ssh => pre_connect_ssh(client, peer, policy, metrics).await,
    }
}

// ============================================================================
// SQL Helpers (dialect-aware, comment-aware multi-statement verb extraction)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlDialect {
    Postgres,
    Mysql,
}

fn is_sql_mutating(verb: &str) -> bool {
    matches!(
        verb,
        "INSERT"
            | "UPDATE"
            | "DELETE"
            | "DROP"
            | "ALTER"
            | "TRUNCATE"
            | "CREATE"
            | "GRANT"
            | "REVOKE"
            | "MERGE"
            | "REPLACE"
            | "COPY"
            | "VACUUM"
            | "REINDEX"
            | "LOCK"
            | "CALL"
            | "DO"
            | "LOAD"
            | "RENAME"
            | "PREPARE"
            | "EXECUTE"
            | "SET"
            | "SHUTDOWN"
            | "RESTART"
            | "KILL"
            | "FLUSH"
            | "PURGE"
            | "RESET"
            | "INSTALL"
            | "UNINSTALL"
            | "HANDLER"
            | "OPTIMIZE"
            | "REPAIR"
            | "BINLOG"
            | "XA"
            | "INTO"
            | "REFRESH"
    )
}

/// Explicit read-only SQL allowlist used when `read_only = true` so newly
/// introduced, administrative, or dynamic-execution SQL verbs fail closed.
fn is_sql_read_only(verb: &str) -> bool {
    matches!(
        verb,
        "SELECT"
            | "WITH"
            | "TABLE"
            | "VALUES"
            | "SHOW"
            | "EXPLAIN"
            | "DESCRIBE"
            | "DESC"
            | "HELP"
            | "CHECKSUM"
            | "USE"
            | "BEGIN"
            | "START"
            | "COMMIT"
            | "ROLLBACK"
            | "SAVEPOINT"
            | "RELEASE"
            | "FETCH"
            | "MOVE"
            | "DECLARE"
            | "CLOSE"
    )
}

fn sql_verb_bucket(verb: &str) -> &'static str {
    match verb {
        "SELECT" | "WITH" | "TABLE" | "VALUES" | "SHOW" | "EXPLAIN" | "DESCRIBE" | "DESC" => {
            "select"
        }
        "INSERT" | "REPLACE" | "COPY" => "insert",
        "UPDATE" | "MERGE" => "update",
        "DELETE" => "delete",
        "CREATE" | "ALTER" | "DROP" | "TRUNCATE" | "RENAME" | "GRANT" | "REVOKE" => "ddl",
        "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" | "SET" | "RESET" => {
            "tx"
        }
        _ => "other",
    }
}

/// Extract leading uppercase SQL verbs across `;`-separated statements using
/// PostgreSQL string-quoting rules by default.
pub fn sql_statement_verbs(sql: &str) -> Vec<String> {
    sql_statement_verbs_for(sql, SqlDialect::Postgres)
}

/// Dialect-aware extraction of leading uppercase SQL verbs across every
/// `;`-separated statement in `sql`, plus embedded mutating verbs inside
/// writable CTEs (`WITH ... AS (DELETE ...)`), `EXPLAIN ANALYZE <mutating>`,
/// and `PREPARE ... AS <mutating>`.
///
/// Handles:
/// - `--` line comments (requiring trailing whitespace/control in MySQL, plus `#`),
/// - `/* ... */` block comments (nested in PostgreSQL; inspects executable
///   MySQL `/*!50000 ... */` and MariaDB `/*M! ... */` conditional comments),
/// - standard PostgreSQL `'...'` strings (where `\'` closes the string unless
///   written as `E'...'` escape strings), MySQL `'...'` strings (inspected
///   under both default backslash-escape and `NO_BACKSLASH_ESCAPES` modes when
///   `\` is present), double-quoted `"..."`, MySQL backtick `` `...` ``, and
///   PostgreSQL `$tag$...$tag$` dollar-quoted literals (respecting `$` inside
///   unquoted identifiers like `a$$`).
#[inline]
fn has_mysql_conditional_comment(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| w == b"/*!" || w == b"/*M" || w == b"/*m")
}

/// Monotonic version thresholds for MySQL (`/*!VER ... */`) and MariaDB
/// (`/*M!VER ... */`) conditional comments. `None` skips all comments of that
/// dialect; `Some(max)` expands comments with version `<= max` (unversioned
/// comments have version `0`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct MysqlCondConfig {
    mysql_max: Option<u32>,
    mariadb_max: Option<u32>,
}

const MAX_MYSQL_COND_COMBINATIONS: usize = 16;

/// Parse a MySQL/MariaDB conditional comment opener at `bytes[i..]` into
/// `(is_mariadb, version, body_start)`. Returns `Err` if a conditional comment
/// uses an ambiguous non-standard digit length (1..=4 or >= 7 digits).
#[inline]
fn parse_mysql_cond_opener(
    bytes: &[u8],
    i: usize,
) -> Result<Option<(bool, u32, usize)>, &'static str> {
    if i + 2 >= bytes.len() || bytes[i] != b'/' || bytes[i + 1] != b'*' {
        return Ok(None);
    }
    let (is_mariadb, dig_start) = if bytes[i + 2] == b'!' {
        (false, i + 3)
    } else if i + 3 < bytes.len() && matches!(bytes[i + 2], b'M' | b'm') && bytes[i + 3] == b'!' {
        (true, i + 4)
    } else {
        return Ok(None);
    };
    let mut j = dig_start;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    let dig_len = j - dig_start;
    let ver = match dig_len {
        0 => 0u32,
        5 | 6 => {
            let mut v = 0u32;
            for &b in &bytes[dig_start..j] {
                v = v.saturating_mul(10).saturating_add((b - b'0') as u32);
            }
            v
        }
        // 1..=4 or >= 7 digits behave inconsistently across MySQL/MariaDB versions.
        _ => return Err("MALFORMED_CONDITIONAL_COMMENT"),
    };
    Ok(Some((is_mariadb, ver, j)))
}

/// Enumerate every distinct monotonic `(mysql_max, mariadb_max)` execution
/// threshold combination possible for the conditional comments in `sql`.
/// Rejects queries with malformed version digits or > 16 distinct combinations.
fn collect_mysql_cond_configs(sql: &str) -> Result<Vec<MysqlCondConfig>, &'static str> {
    let bytes = sql.as_bytes();
    if !has_mysql_conditional_comment(bytes) {
        return Ok(vec![MysqlCondConfig {
            mysql_max: None,
            mariadb_max: None,
        }]);
    }
    let mut mysql_vers: Vec<u32> = Vec::new();
    let mut mariadb_vers: Vec<u32> = Vec::new();
    let mut saw_mysql = false;
    let mut saw_mariadb = false;
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'/'
            && bytes[i + 1] == b'*'
            && let Some((is_mariadb, ver, next_i)) = parse_mysql_cond_opener(bytes, i)?
        {
            if is_mariadb {
                saw_mariadb = true;
                if !mariadb_vers.contains(&ver) {
                    mariadb_vers.push(ver);
                }
            } else {
                saw_mysql = true;
                if !mysql_vers.contains(&ver) {
                    mysql_vers.push(ver);
                }
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    mysql_vers.sort_unstable();
    mariadb_vers.sort_unstable();

    let mut mysql_opts: Vec<Option<u32>> = vec![None];
    if saw_mysql {
        if !mysql_vers.contains(&0) {
            mysql_opts.push(Some(0));
        }
        mysql_opts.extend(mysql_vers.into_iter().map(Some));
    }
    let mut mariadb_opts: Vec<Option<u32>> = vec![None];
    if saw_mariadb {
        if !mariadb_vers.contains(&0) {
            mariadb_opts.push(Some(0));
        }
        mariadb_opts.extend(mariadb_vers.into_iter().map(Some));
    }
    if mysql_opts.len().saturating_mul(mariadb_opts.len()) > MAX_MYSQL_COND_COMBINATIONS {
        return Err("EXCESSIVE_CONDITIONAL_COMMENTS");
    }
    let mut configs = Vec::with_capacity(mysql_opts.len() * mariadb_opts.len());
    for &m in &mysql_opts {
        for &mb in &mariadb_opts {
            configs.push(MysqlCondConfig {
                mysql_max: m,
                mariadb_max: mb,
            });
        }
    }
    Ok(configs)
}

#[derive(Clone, Copy)]
struct QuoteEscapeMode {
    single_bs: bool,
    double_bs: bool,
}

/// Check if `bytes[pos..]` matches PostgreSQL's `<xqs>{quotecontinue}` rule:
/// horizontal whitespace and `--` line comments containing at least one
/// newline (`\n` or `\r`), immediately followed by `'`.
fn pg_quote_continuation_at(bytes: &[u8], mut pos: usize) -> Option<usize> {
    let len = bytes.len();
    let mut saw_newline = false;
    while pos < len {
        match bytes[pos] {
            b' ' | b'\t' | 0x0b | 0x0c => pos += 1,
            b'\n' | b'\r' => {
                saw_newline = true;
                pos += 1;
            }
            b'-' if pos + 1 < len && bytes[pos + 1] == b'-' => {
                pos += 2;
                while pos < len && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
                    pos += 1;
                }
            }
            b'\'' if saw_newline => return Some(pos),
            _ => return None,
        }
    }
    None
}

/// Run SQL lexing across every ambiguous server-mode interpretation:
/// - Both backslash-escape modes when `\` appears (MySQL `NO_BACKSLASH_ESCAPES`
///   and PostgreSQL `standard_conforming_strings=off`), plus MySQL `ANSI_QUOTES`
///   asymmetric quoting (`'` escapes on, `"` escapes off) when `\` and `"` appear.
/// - Every monotonic `(mysql_version, mariadb_version)` conditional-comment
///   threshold combination so mixed-version payloads like
///   `/*!99999 ' */ /*!50000 DROP TABLE users */ /*!99999 ' */` are caught.
fn sql_lex_verbs_multi(
    sql: &str,
    dialect: SqlDialect,
) -> Result<(Vec<String>, bool), &'static str> {
    let primary_mode = if dialect == SqlDialect::Mysql {
        QuoteEscapeMode {
            single_bs: true,
            double_bs: true,
        }
    } else {
        QuoteEscapeMode {
            single_bs: false,
            double_bs: false,
        }
    };
    let has_bs = sql.as_bytes().contains(&b'\\');
    let has_dq = sql.as_bytes().contains(&b'"');
    let cond_configs = if dialect == SqlDialect::Mysql {
        collect_mysql_cond_configs(sql)?
    } else {
        vec![MysqlCondConfig {
            mysql_max: None,
            mariadb_max: None,
        }]
    };

    let mut verbs = Vec::new();
    let mut primary_unterminated = false;

    for &cfg in &cond_configs {
        let (v, unterm) = sql_lex_verbs(sql, dialect, primary_mode, cfg);
        if unterm {
            primary_unterminated = true;
        }
        for verb in v {
            if !verbs.contains(&verb) {
                verbs.push(verb);
            }
        }
        if has_bs {
            // Do not propagate `unterminated` from alternate server modes so
            // legitimate escaped literals (e.g., MySQL `'O\'Brien'` or Postgres
            // `'C:\'`) stay accepted while any breakout verb is still captured.
            let alt_mode = if dialect == SqlDialect::Mysql {
                QuoteEscapeMode {
                    single_bs: false,
                    double_bs: false,
                }
            } else {
                QuoteEscapeMode {
                    single_bs: true,
                    double_bs: false,
                }
            };
            let (alt_v, _) = sql_lex_verbs(sql, dialect, alt_mode, cfg);
            for verb in alt_v {
                if !verbs.contains(&verb) {
                    verbs.push(verb);
                }
            }
            if dialect == SqlDialect::Mysql && has_dq {
                // MySQL `ANSI_QUOTES`: `'` interprets `\`, `"` is an identifier
                // without backslash escaping.
                let ansi_mode = QuoteEscapeMode {
                    single_bs: true,
                    double_bs: false,
                };
                let (ansi_v, _) = sql_lex_verbs(sql, dialect, ansi_mode, cfg);
                for verb in ansi_v {
                    if !verbs.contains(&verb) {
                        verbs.push(verb);
                    }
                }
            }
        }
    }

    Ok((verbs, primary_unterminated))
}

pub fn sql_statement_verbs_for(sql: &str, dialect: SqlDialect) -> Vec<String> {
    sql_lex_verbs_multi(sql, dialect)
        .map(|(verbs, _)| verbs)
        .unwrap_or_default()
}

/// Inspect SQL verbs for policy enforcement, failing closed on unterminated
/// string/dollar-quote/comment literals and malformed/excessive conditional
/// comments when `strict` is set.
fn inspect_sql_verbs(
    sql: &str,
    dialect: SqlDialect,
    strict: bool,
) -> Result<Vec<String>, &'static str> {
    match sql_lex_verbs_multi(sql, dialect) {
        Ok((verbs, unterminated)) => {
            if strict && unterminated {
                return Err("UNTERMINATED_SQL_LITERAL");
            }
            Ok(verbs)
        }
        Err(reason) => {
            if strict {
                Err(reason)
            } else {
                Ok(Vec::new())
            }
        }
    }
}

#[inline]
fn is_mysql_dash_comment(bytes: &[u8], i: usize) -> bool {
    i + 1 < bytes.len()
        && bytes[i] == b'-'
        && bytes[i + 1] == b'-'
        && bytes
            .get(i + 2)
            .is_none_or(|&b| is_c_space(b) || b.is_ascii_control())
}

#[inline]
fn mysql_conditional_comment_skip(bytes: &[u8], i: usize, cfg: MysqlCondConfig) -> Option<usize> {
    let Ok(Some((is_mariadb, ver, next_i))) = parse_mysql_cond_opener(bytes, i) else {
        return None;
    };
    let expand = if is_mariadb {
        cfg.mariadb_max.is_some_and(|max| ver <= max)
    } else {
        cfg.mysql_max.is_some_and(|max| ver <= max)
    };
    expand.then_some(next_i)
}

fn sql_lex_verbs(
    sql: &str,
    dialect: SqlDialect,
    quote_mode: QuoteEscapeMode,
    cond_cfg: MysqlCondConfig,
) -> (Vec<String>, bool) {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut verbs = Vec::new();
    let mut want_verb = true;
    let mut unterminated = false;
    // When a statement begins with WITH / EXPLAIN / PREPARE, also inspect
    // clause-starting keywords (after `(`, `)`, `AS`, `EXPLAIN`, `ANALYZE`,
    // `VERBOSE`) and track top-level CTE exits (`in_with` + `paren_depth == 0`)
    // so writable CTEs, SEARCH/CYCLE clauses, EXPLAIN ANALYZE, and PREPARE
    // cannot smuggle mutating DML/DDL past read-only or blocked-command policies.
    let mut inspect_nested = false;
    let mut nested_clause_ready = false;
    let mut in_explain = false;
    let mut explain_seeking_stmt = false;
    let mut in_with = false;
    let mut paren_depth = 0usize;
    let mut with_awaiting_main_query = false;
    let mut in_select_or_with = false;
    let mut check_start_target = false;
    let mut in_mysql_cond_comment = false;

    while i < len {
        if is_c_space(bytes[i]) {
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_control() {
            // Unexpected non-whitespace ASCII control byte outside strings or
            // comments (e.g. NUL, 0x01..0x08, 0x0E..0x1F, 0x7F): fail closed
            // so lexer differentials cannot smuggle statements past policy.
            unterminated = true;
            i += 1;
            continue;
        }
        if in_mysql_cond_comment && i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            in_mysql_cond_comment = false;
            i += 2;
            continue;
        }
        if dialect == SqlDialect::Postgres
            && i + 1 < len
            && bytes[i] == b'-'
            && bytes[i + 1] == b'-'
        {
            i += 2;
            // PostgreSQL `scan.l`: `newline [\n\r]` terminates `--` comments.
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && is_mysql_dash_comment(bytes, i) {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && bytes[i] == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if dialect == SqlDialect::Mysql
                && let Some(next_i) = mysql_conditional_comment_skip(bytes, i, cond_cfg)
            {
                i = next_i;
                in_mysql_cond_comment = true;
                continue;
            }
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if dialect == SqlDialect::Postgres && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                unterminated = true;
                break;
            }
            continue;
        }
        if bytes[i] == b';' {
            want_verb = true;
            inspect_nested = false;
            nested_clause_ready = false;
            in_explain = false;
            explain_seeking_stmt = false;
            in_with = false;
            paren_depth = 0;
            with_awaiting_main_query = false;
            in_select_or_with = false;
            check_start_target = false;
            i += 1;
            continue;
        }
        // PostgreSQL Unicode delimited identifiers (`U&"..."`) and Unicode
        // string literals (`U&'...'`): skip the `U&` prefix so the quote
        // scanner consumes the entire literal/identifier as a single token.
        // Inside PostgreSQL `EXPLAIN (...)`, any `U&"..."` option identifier
        // can spell `"analyze"` with arbitrary Unicode escapes/UESCAPE, so
        // conservatively flag `"ANALYZE"`.
        if dialect == SqlDialect::Postgres
            && matches!(bytes[i], b'U' | b'u')
            && i + 2 < len
            && bytes[i + 1] == b'&'
            && matches!(bytes[i + 2], b'"' | b'\'')
        {
            if bytes[i + 2] == b'"'
                && in_explain
                && explain_seeking_stmt
                && paren_depth > 0
                && !verbs.iter().any(|v| v == "ANALYZE")
            {
                verbs.push("ANALYZE".to_string());
            }
            i += 2;
            continue;
        }
        // Single-quoted string literal.
        if bytes[i] == b'\'' {
            let backslash_escapes = match dialect {
                SqlDialect::Mysql => quote_mode.single_bs,
                SqlDialect::Postgres => {
                    // PostgreSQL `E'...'` / `e'...'` always interprets backslash
                    // escapes; `quote_mode.single_bs = true` additionally checks
                    // `standard_conforming_strings=off` mode.
                    quote_mode.single_bs
                        || (i > 0
                            && matches!(bytes[i - 1], b'E' | b'e')
                            && (i == 1
                                || !(bytes[i - 2].is_ascii_alphanumeric()
                                    || bytes[i - 2] == b'_'
                                    || bytes[i - 2] == b'$'
                                    || bytes[i - 2] >= 0x80)))
                }
            };
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            loop {
                i += 1;
                let mut closed = false;
                while i < len {
                    if backslash_escapes && bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\'' {
                        i += 1;
                        if i < len && bytes[i] == b'\'' {
                            i += 1;
                            continue;
                        }
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    unterminated = true;
                    break;
                }
                // PostgreSQL `<xqs>{quotecontinue}` keeps `<xe>` backslash
                // escaping active across newline-separated literal segments
                // continuing an `E'...'` string.
                if dialect == SqlDialect::Postgres
                    && backslash_escapes
                    && let Some(next_q) = pg_quote_continuation_at(bytes, i)
                {
                    i = next_q;
                    continue;
                }
                break;
            }
            continue;
        }
        // Double-quoted identifier / string.
        if bytes[i] == b'"' {
            let check_pg_explain_opt = dialect == SqlDialect::Postgres
                && in_explain
                && explain_seeking_stmt
                && paren_depth > 0;
            let mut quoted_opt = if check_pg_explain_opt {
                Some(Vec::new())
            } else {
                None
            };
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            i += 1;
            let mut closed = false;
            while i < len {
                if dialect == SqlDialect::Mysql
                    && quote_mode.double_bs
                    && bytes[i] == b'\\'
                    && i + 1 < len
                {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    if i < len && bytes[i] == b'"' {
                        if let Some(buf) = quoted_opt.as_mut()
                            && buf.len() < 32
                        {
                            buf.push(b'"');
                        }
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                if let Some(buf) = quoted_opt.as_mut()
                    && buf.len() < 32
                {
                    buf.push(bytes[i]);
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            } else if let Some(buf) = quoted_opt
                && (buf.eq_ignore_ascii_case(b"analyze") || buf.eq_ignore_ascii_case(b"analyse"))
                && !verbs.iter().any(|v| v == "ANALYZE")
            {
                verbs.push("ANALYZE".to_string());
            }
            continue;
        }
        // MySQL backtick-quoted identifier.
        if dialect == SqlDialect::Mysql && bytes[i] == b'`' {
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'`' {
                    i += 1;
                    if i < len && bytes[i] == b'`' {
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        // Postgres dollar-quoted literal `$tag$...$tag$`.
        if dialect == SqlDialect::Postgres
            && bytes[i] == b'$'
            && let Some(tag_end) = find_dollar_tag(bytes, i)
        {
            want_verb = false;
            nested_clause_ready = false;
            check_start_target = false;
            let tag = &bytes[i..=tag_end];
            i = tag_end + 1;
            let mut closed = false;
            while i + tag.len() <= len {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
                break;
            }
            continue;
        }

        if bytes[i] == b'(' || bytes[i] == b')' {
            if bytes[i] == b'(' {
                paren_depth = paren_depth.saturating_add(1);
            } else {
                paren_depth = paren_depth.saturating_sub(1);
                if in_with && paren_depth == 0 {
                    with_awaiting_main_query = true;
                }
            }
            if inspect_nested {
                nested_clause_ready = true;
            }
            check_start_target = false;
            if want_verb && bytes[i] == b'(' {
                i += 1;
                continue;
            }
            i += 1;
            continue;
        }

        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] >= 0x80 {
            let start = i;
            // Both PostgreSQL (`ident_cont`) and MySQL permit `$` and UTF-8
            // non-ASCII bytes inside unquoted identifiers (`a$$`, `col$1`), so
            // consuming them as one identifier prevents `a$$` from triggering
            // PostgreSQL dollar-quote scanning.
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'$'
                    || bytes[i] >= 0x80)
            {
                i += 1;
            }
            let word = sql[start..i].to_ascii_uppercase();
            if want_verb {
                // MariaDB `ANALYZE [FORMAT=JSON] <DML>` executes the wrapped
                // statement (like `EXPLAIN ANALYZE`), so treat leading
                // `ANALYZE` in MySQL/MariaDB as an explain-style wrapper
                // (while `ANALYZE [LOCAL|NO_WRITE_TO_BINLOG] TABLE ...`
                // cleanly exits `explain_seeking_stmt` on `TABLE`).
                let is_explain = matches!(word.as_str(), "EXPLAIN" | "DESCRIBE" | "DESC")
                    || (dialect == SqlDialect::Mysql && word == "ANALYZE");
                if is_explain || matches!(word.as_str(), "WITH" | "PREPARE") {
                    inspect_nested = true;
                    nested_clause_ready = is_explain;
                }
                in_explain = is_explain;
                explain_seeking_stmt = is_explain;
                in_with = word == "WITH";
                in_select_or_with = matches!(
                    word.as_str(),
                    "SELECT"
                        | "WITH"
                        | "EXPLAIN"
                        | "DESCRIBE"
                        | "DESC"
                        | "ANALYZE"
                        | "PREPARE"
                        | "TABLE"
                        | "VALUES"
                );
                check_start_target = word == "START";
                verbs.push(word);
                want_verb = false;
            } else if check_start_target {
                check_start_target = false;
                if word != "TRANSACTION" {
                    verbs.push(word);
                }
            } else {
                // `SELECT/TABLE/VALUES ... INTO` creates tables in PostgreSQL
                // and writes server files (`INTO OUTFILE` / `INTO DUMPFILE`) or
                // session variables in MySQL; flag it so `read_only` blocks it.
                if in_select_or_with && word == "INTO" && !verbs.iter().any(|v| v == "INTO") {
                    verbs.push("INTO".to_string());
                }
                if inspect_nested {
                    // `EXPLAIN`/`DESCRIBE`/`DESC` may carry options (`FORMAT = TREE`,
                    // `FOR SCHEMA db`, `(ANALYZE, BUFFERS)`) before the inner verb.
                    // `ANALYZE`/`ANALYSE` actually executes the target statement,
                    // so record `"ANALYZE"` (blocked under `read_only = true`) and
                    // keep scanning until the inner statement verb is extracted.
                    if in_explain && explain_seeking_stmt {
                        if matches!(word.as_str(), "ANALYZE" | "ANALYSE") {
                            if !verbs.iter().any(|v| v == "ANALYZE") {
                                verbs.push("ANALYZE".to_string());
                            }
                            nested_clause_ready = true;
                            continue;
                        }
                        if paren_depth == 0 {
                            if word == "WITH" {
                                in_with = true;
                                explain_seeking_stmt = false;
                                nested_clause_ready = false;
                                continue;
                            }
                            if matches!(word.as_str(), "SELECT" | "TABLE" | "VALUES") {
                                explain_seeking_stmt = false;
                                nested_clause_ready = false;
                                continue;
                            }
                            if is_sql_mutating(&word) {
                                verbs.push(word);
                                explain_seeking_stmt = false;
                                nested_clause_ready = false;
                                continue;
                            }
                        }
                    }
                    // `EXPLAIN ANALYZE WITH ...` / `EXPLAIN (ANALYZE) WITH ...` /
                    // `PREPARE p AS WITH ...` start a top-level CTE after the
                    // leading verb; enable `in_with` so SEARCH/CYCLE clauses
                    // cannot mask an outer DML/DDL verb.
                    if word == "WITH" && paren_depth == 0 {
                        in_with = true;
                    }
                    // After closing a top-level CTE body (`paren_depth == 0`),
                    // any CTE SEARCH/CYCLE clauses precede the main statement.
                    // Because `SELECT`/`TABLE` are reserved keywords in
                    // PostgreSQL while DML verbs (`DELETE`/`UPDATE`/`INSERT`/
                    // `MERGE`) are never syntax keywords inside SEARCH/CYCLE,
                    // scanning until `SELECT`/`TABLE` catches every mutating
                    // outer statement regardless of column names (`SET`) or
                    // Unicode identifiers (`U&"..." UESCAPE '...'`).
                    if in_with && with_awaiting_main_query && paren_depth == 0 {
                        if matches!(word.as_str(), "SELECT" | "TABLE") {
                            with_awaiting_main_query = false;
                            nested_clause_ready = false;
                            continue;
                        }
                        if matches!(
                            word.as_str(),
                            "INSERT"
                                | "UPDATE"
                                | "DELETE"
                                | "MERGE"
                                | "DROP"
                                | "ALTER"
                                | "TRUNCATE"
                                | "CREATE"
                                | "GRANT"
                                | "REVOKE"
                                | "COPY"
                                | "CALL"
                                | "DO"
                                | "EXECUTE"
                        ) {
                            verbs.push(word);
                            with_awaiting_main_query = false;
                            nested_clause_ready = false;
                            continue;
                        }
                    }
                    if nested_clause_ready && is_sql_mutating(&word) {
                        verbs.push(word);
                        nested_clause_ready = false;
                    } else {
                        nested_clause_ready = matches!(
                            word.as_str(),
                            "AS" | "ANALYZE" | "ANALYSE" | "VERBOSE" | "EXPLAIN" | "RECURSIVE"
                        );
                    }
                }
            }
            continue;
        }

        if want_verb {
            want_verb = false;
        }
        nested_clause_ready = false;
        check_start_target = false;
        i += 1;
    }
    (verbs, unterminated)
}

/// Extract target database names referenced by any `USE <db>` statement inside
/// a MySQL `COM_QUERY` payload so `allowed_databases` cannot be bypassed via
/// SQL `USE`. Evaluates both backslash-escape modes when `\` appears and every
/// monotonic `(mysql_version, mariadb_version)` conditional-comment threshold,
/// failing closed on malformed or excessive conditional comments.
fn extract_mysql_use_databases_checked(sql: &str) -> Result<Vec<String>, &'static str> {
    let has_bs = sql.as_bytes().contains(&b'\\');
    let has_dq = sql.as_bytes().contains(&b'"');
    let cond_configs = collect_mysql_cond_configs(sql)?;
    let mut dbs = Vec::new();
    let mut modes = vec![QuoteEscapeMode {
        single_bs: true,
        double_bs: true,
    }];
    if has_bs {
        modes.push(QuoteEscapeMode {
            single_bs: false,
            double_bs: false,
        });
    }
    if has_dq {
        modes.push(QuoteEscapeMode {
            single_bs: true,
            double_bs: false,
        });
    }
    for &cfg in &cond_configs {
        for &mode in &modes {
            for db in extract_mysql_use_databases_inner(sql, mode, cfg)? {
                if !dbs.contains(&db) {
                    dbs.push(db);
                }
            }
        }
    }
    Ok(dbs)
}

#[cfg(test)]
fn extract_mysql_use_databases(sql: &str) -> Vec<String> {
    extract_mysql_use_databases_checked(sql).unwrap_or_default()
}

fn extract_mysql_use_databases_inner(
    sql: &str,
    quote_mode: QuoteEscapeMode,
    cond_cfg: MysqlCondConfig,
) -> Result<Vec<String>, &'static str> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut at_stmt_start = true;
    let mut expect_db = false;
    let mut dbs = Vec::new();
    let mut in_cond = false;

    while i < len {
        if is_c_space(bytes[i]) {
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_control() {
            return Err("UNEXPECTED_SQL_CONTROL_BYTE");
        }
        if in_cond && i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
            in_cond = false;
            i += 2;
            continue;
        }
        if is_mysql_dash_comment(bytes, i) || bytes[i] == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if let Some(next_i) = mysql_conditional_comment_skip(bytes, i, cond_cfg) {
                i = next_i;
                in_cond = true;
                continue;
            }
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if bytes[i] == b';' {
            at_stmt_start = true;
            expect_db = false;
            i += 1;
            continue;
        }
        if expect_db {
            let db = if bytes[i] == b'`' || (bytes[i] == b'"' && !quote_mode.double_bs) {
                let delim = bytes[i];
                i += 1;
                let mut raw = Vec::new();
                while i < len {
                    if bytes[i] == delim {
                        i += 1;
                        if i < len && bytes[i] == delim {
                            raw.push(delim);
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    raw.push(bytes[i]);
                    i += 1;
                }
                String::from_utf8_lossy(&raw).into_owned()
            } else {
                let start = i;
                while i < len
                    && !is_c_space(bytes[i])
                    && !bytes[i].is_ascii_control()
                    && bytes[i] != b';'
                    && bytes[i] != b'*'
                {
                    i += 1;
                }
                sql[start..i].to_string()
            };
            if !db.is_empty() {
                dbs.push(db);
            }
            expect_db = false;
            at_stmt_start = false;
            continue;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' || bytes[i] == b'`' {
            let q = bytes[i];
            let q_bs = match q {
                b'\'' => quote_mode.single_bs,
                b'"' => quote_mode.double_bs,
                _ => false,
            };
            at_stmt_start = false;
            i += 1;
            while i < len {
                if q_bs && bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    if i < len && bytes[i] == q {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        if at_stmt_start && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            if sql[start..i].eq_ignore_ascii_case("USE") {
                expect_db = true;
            }
            at_stmt_start = false;
            continue;
        }
        at_stmt_start = false;
        i += 1;
    }
    Ok(dbs)
}

fn find_dollar_tag(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    if j >= bytes.len() {
        return None;
    }
    if bytes[j] == b'$' {
        return Some(j);
    }
    // PostgreSQL `dolq_start`: first tag character must be ASCII letter, `_`,
    // or non-ASCII byte >= 0x80 (never a digit, so `$1` parameters are excluded).
    if !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_' || bytes[j] >= 0x80) {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'$' {
            return Some(j);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80) {
            return None;
        }
        j += 1;
    }
    None
}

// ============================================================================
// PostgreSQL Wire Protocol v3
// ============================================================================

const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
const PG_GSSENC_REQUEST_CODE: u32 = 80_877_104;
const PG_CANCEL_REQUEST_CODE: u32 = 80_877_102;
const PG_PROTOCOL_V3: u32 = 196_608; // 3.0

/// Match C `isspace()` used by PostgreSQL's `pg_split_opts()` (unlike Rust's
/// `u8::is_ascii_whitespace()`, C `isspace()` includes vertical tab `0x0B`).
#[inline]
fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Replicate PostgreSQL's `pg_split_opts()` (`src/backend/utils/init/postinit.c`):
/// split an `options` StartupMessage value on unescaped C `isspace()` bytes
/// while unescaping backslash-escaped characters (`\x` -> `x`).
fn pg_split_opts(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::new();
    while i < len {
        while i < len && is_c_space(bytes[i]) {
            i += 1;
        }
        if i >= len {
            break;
        }
        let mut tok = Vec::new();
        while i < len && !is_c_space(bytes[i]) {
            if bytes[i] == b'\\' {
                i += 1;
                if i < len {
                    tok.push(bytes[i]);
                    i += 1;
                }
            } else {
                tok.push(bytes[i]);
                i += 1;
            }
        }
        tokens.push(String::from_utf8_lossy(&tok).into_owned());
    }
    tokens
}

/// Allow only UTF-8 / SQL_ASCII client encodings under a SQL policy so
/// multibyte encodings with `0x5C` trailing bytes (SJIS, BIG5, GBK, UHC,
/// JOHAB) cannot smuggle quotes past `E'...'` lexing.
fn is_safe_pg_client_encoding(val: &str) -> bool {
    let norm: String = val
        .trim()
        .bytes()
        .filter(|b| !matches!(b, b'-' | b'_'))
        .map(|b| b.to_ascii_lowercase() as char)
        .collect();
    matches!(norm.as_str(), "utf8" | "unicode" | "sqlascii")
}

fn is_blocked_pg_startup_guc(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "standard_conforming_strings"
            | "backslash_quote"
            | "default_transaction_read_only"
            | "transaction_read_only"
            | "session_authorization"
            | "role"
            | "search_path"
            | "session_preload_libraries"
            | "local_preload_libraries"
            | "replication"
    )
}

/// Inspect a PostgreSQL StartupMessage `options` parameter after running
/// PostgreSQL's exact `pg_split_opts()` C-`isspace` backslash-unescaping
/// tokenizer.
///
/// Only permits explicit `-c name=value`, `-cname=value`, and `--name=value`
/// forms for safe GUCs; fails closed on bundled `getopt()` flags (such as
/// `-ec ...` or `-e-...`), unknown flags, trailing `-c` without an argument,
/// blocked security GUCs, or unsafe `client_encoding` values.
fn pg_options_contains_blocked_guc(val: &str) -> bool {
    let tokens = pg_split_opts(val);
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        let assignment = if tok == "-c" {
            i += 1;
            match tokens.get(i) {
                Some(v) => v.as_str(),
                None => return true,
            }
        } else if let Some(rest) = tok.strip_prefix("-c") {
            rest
        } else if let Some(rest) = tok.strip_prefix("--") {
            if rest.is_empty() {
                return true;
            }
            rest
        } else {
            // Fail closed on bundled getopt switches (`-ec...`, `-e-...`),
            // unknown switches, or bare positional tokens.
            return true;
        };
        let (guc_raw, guc_val) = assignment.split_once('=').unwrap_or((assignment, ""));
        let guc_norm = guc_raw.trim().to_ascii_lowercase().replace('-', "_");
        if guc_norm.is_empty()
            || is_blocked_pg_startup_guc(&guc_norm)
            || (guc_norm == "client_encoding" && !is_safe_pg_client_encoding(guc_val))
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Build a valid PostgreSQL v3 `ErrorResponse` (`'E'`) wire message.
pub fn pg_error_response(severity: &str, sqlstate: &str, message: &str) -> Bytes {
    let body_len =
        (1 + severity.len() + 1) + (1 + sqlstate.len() + 1) + (1 + message.len() + 1) + 1;
    let total_len = (4 + body_len) as u32;
    let mut buf = BytesMut::with_capacity(1 + 4 + body_len);
    buf.put_u8(b'E');
    buf.put_u32(total_len);
    buf.put_u8(b'S');
    buf.put_slice(severity.as_bytes());
    buf.put_u8(0);
    buf.put_u8(b'C');
    buf.put_slice(sqlstate.as_bytes());
    buf.put_u8(0);
    buf.put_u8(b'M');
    buf.put_slice(message.as_bytes());
    buf.put_u8(0);
    buf.put_u8(0);
    buf.freeze()
}

/// Build `ErrorResponse` followed by `ReadyForQuery('I')` so the client's
/// session stays synchronized after an inline SimpleQuery block.
fn pg_query_rejected_reply(message: &str) -> Bytes {
    let err = pg_error_response("ERROR", "42501", message);
    let mut buf = BytesMut::with_capacity(err.len() + 6);
    buf.put_slice(&err);
    buf.put_slice(&[b'Z', 0, 0, 0, 5, b'I']);
    buf.freeze()
}

async fn pre_connect_postgres<S>(
    client: &mut S,
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    timeout: Duration,
) -> anyhow::Result<PreConnectOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + timeout;
    let mut seen_ssl = false;
    let mut seen_gss = false;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                .inc();
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        };
        let mut hdr = [0u8; 8];
        match tokio::time::timeout(rem, client.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => {
                metrics
                    .blocked
                    .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                    .inc();
                return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
            }
        }
        let msg_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let code = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

        if !(8..=16_384).contains(&msg_len) {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                .inc();
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "08P01",
                    "invalid startup packet length",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        // GSSENCRequest (PostgreSQL 12+ libpq sends this before SSLRequest when
        // gssencmode=prefer): reply 'N' once so the client proceeds cleanly.
        if msg_len == 8 && code == PG_GSSENC_REQUEST_CODE && !seen_gss {
            seen_gss = true;
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
            };
            if !matches!(
                tokio::time::timeout(rem, client.write_all(b"N")).await,
                Ok(Ok(()))
            ) {
                return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
            }
            continue;
        }

        // SSLRequest: client asks whether server supports TLS upgrade.
        if msg_len == 8 && code == PG_SSL_REQUEST_CODE && !seen_ssl {
            seen_ssl = true;
            if policy.must_reject_postgres_ssl() {
                // Reply 'N' (no SSL) so the client sends its cleartext StartupMessage next
                // (required whenever any policy or database routing is active; use gateway
                // `tls = "terminate"` for encrypted client sessions).
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
                };
                if !matches!(
                    tokio::time::timeout(rem, client.write_all(b"N")).await,
                    Ok(Ok(()))
                ) {
                    return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
                }
                continue;
            }
            // Pass SSLRequest through to upstream (only when no policy or routes exist).
            return Ok(PreConnectOutcome::Continue {
                route_key: None,
                prefetched: Bytes::copy_from_slice(&hdr),
                inspector: Box::new(PassthroughInspector),
            });
        }

        // Read the remaining body of the startup/cancel packet.
        let mut raw = vec![0u8; msg_len];
        raw[..8].copy_from_slice(&hdr);
        if msg_len > 8 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                metrics
                    .blocked
                    .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                    .inc();
                return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
            };
            match tokio::time::timeout(rem, client.read_exact(&mut raw[8..])).await {
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => {
                    metrics
                        .blocked
                        .with_label_values(&[policy.listener.as_str(), "postgres", "bad_startup"])
                        .inc();
                    return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
                }
            }
        }

        if msg_len == 16 && code == PG_CANCEL_REQUEST_CODE {
            return Ok(PreConnectOutcome::Continue {
                route_key: None,
                prefetched: Bytes::from(raw),
                inspector: Box::new(PassthroughInspector),
            });
        }

        if code != PG_PROTOCOL_V3 {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "unsupported_version"])
                .inc();
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "0A000",
                    "unsupported PostgreSQL protocol version",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        // Parse NUL-terminated key/value pairs in StartupMessage.
        let mut user = String::new();
        let mut database = String::new();
        let mut blocked_startup_param: Option<String> = None;
        let mut iter = raw[8..].split(|&b| b == 0);
        while let Some(k) = iter.next() {
            if k.is_empty() {
                break;
            }
            let Some(v) = iter.next() else {
                break;
            };
            let key = String::from_utf8_lossy(k);
            let val = String::from_utf8_lossy(v);
            if key == "user" {
                user = val.into_owned();
            } else if key == "database" {
                database = val.into_owned();
            } else {
                let key_l = key.to_ascii_lowercase();
                if key_l == "replication"
                    && (policy.has_sql_policy() || !policy.allowed_databases.is_empty())
                    && !matches!(
                        val.trim().to_ascii_lowercase().as_str(),
                        "false" | "off" | "no" | "0"
                    )
                {
                    blocked_startup_param = Some("replication".into());
                } else if policy.has_sql_policy() {
                    if is_blocked_pg_startup_guc(&key_l) {
                        blocked_startup_param = Some(key_l);
                    } else if key_l == "client_encoding" && !is_safe_pg_client_encoding(&val) {
                        blocked_startup_param = Some("client_encoding".into());
                    } else if key_l == "options" && pg_options_contains_blocked_guc(&val) {
                        blocked_startup_param = Some("options".into());
                    }
                }
            }
        }
        if database.is_empty() {
            database = user.clone();
        }
        if let Some(param) = blocked_startup_param {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "startup_param"])
                .inc();
            tracing::warn!(
                listener = %policy.listener,
                protocol = "postgres",
                %peer,
                %user,
                %database,
                %param,
                "blocked PostgreSQL session startup parameter by gateway policy"
            );
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "42501",
                    &format!("startup parameter '{param}' is not allowed by gateway policy"),
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        if !policy.user_allowed(&user) {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "user"])
                .inc();
            tracing::warn!(
                listener = %policy.listener,
                protocol = "postgres",
                %peer,
                %user,
                %database,
                "blocked PostgreSQL user by gateway policy"
            );
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "28000",
                    "user is not allowed by gateway policy",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }
        if !policy.database_allowed(&database) {
            metrics
                .blocked
                .with_label_values(&[policy.listener.as_str(), "postgres", "database"])
                .inc();
            tracing::warn!(
                listener = %policy.listener,
                protocol = "postgres",
                %peer,
                %user,
                %database,
                "blocked PostgreSQL database by gateway policy"
            );
            let _ = client
                .write_all(&pg_error_response(
                    "FATAL",
                    "3D000",
                    "database is not allowed by gateway policy",
                ))
                .await;
            return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
        }

        tracing::info!(
            listener = %policy.listener,
            protocol = "postgres",
            %peer,
            %user,
            %database,
            "PostgreSQL session accepted"
        );
        let route_key = (!database.is_empty()).then_some(database.clone());
        return Ok(PreConnectOutcome::Continue {
            route_key,
            prefetched: Bytes::from(raw),
            inspector: Box::new(PostgresInspector::new(
                peer, user, database, policy, metrics,
            )),
        });
    }
}

struct PostgresInspector {
    peer: SocketAddr,
    user: String,
    database: String,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    client_buf: BytesMut,
    client_skip: usize,
    upstream_buf: BytesMut,
    upstream_skip: usize,
    pending_queries: VecDeque<Instant>,
    /// True only after the server has sent its initial post-startup
    /// `ReadyForQuery` (`'Z'`). Rejects premature client queries under active
    /// SQL policy and prevents the startup `'Z'` from decrementing barriers.
    seen_startup_ready: bool,
    /// Exact count of forwarded `Simple Query` (`'Q'`) and `Sync` (`'S'`)
    /// frames awaiting a server `ReadyForQuery` (`'Z'`).
    in_flight_ready: usize,
    /// Monotonic epoch incremented on each forwarded `'Q'` / `'S'` (`client`)
    /// and each post-startup upstream `'Z'` (`upstream`) so `ErrorResponse`
    /// (`'E'`) discards only pending removals belonging to the aborted cycle.
    client_ready_epoch: u64,
    upstream_ready_epoch: u64,
    /// True after any Extended Query message (`P`/`B`/`E`/`D`/`C`/`H`) until
    /// `Sync` (`'S'`) closes the batch; blocks interleaved Simple Query (`'Q'`)
    /// that PostgreSQL would silently skip under `ignore_till_sync`.
    has_unsynced_ext_ops: bool,
    /// Number of upstream `'Z'` frames that must arrive before the most recent
    /// forwarded state-changing query/Sync has completed (including any prior
    /// in-flight queries ahead of it in the pipeline).
    param_barrier_syncs: usize,
    /// Set when an extended-query `Execute` (`'E'`) runs a portal bound to a
    /// potentially state-changing prepared statement until its trailing `Sync`
    /// (`'S'`) transfers the barrier into `param_barrier_syncs`.
    awaiting_sync_for_param: bool,
    /// Generation counter for monotonic state-changing object tracking.
    next_obj_gen: u64,
    /// Prepared statement names (wire bytes) whose `Parse` SQL may mutate
    /// session parameters -> generation at which they were marked.
    state_changing_stmts: std::collections::HashMap<Vec<u8>, u64>,
    /// Portal names (wire bytes) currently bound to a statement in
    /// `state_changing_stmts` -> generation at which they were marked.
    state_changing_portals: std::collections::HashMap<Vec<u8>, u64>,
    /// Server-confirmed unnamed-statement overwrite queue (`Parse` -> `'1'`).
    pending_parse_clears: VecDeque<(u64, Option<u64>)>,
    /// Server-confirmed unnamed-portal overwrite queue (`Bind` -> `'2'`).
    pending_bind_clears: VecDeque<(u64, Option<u64>)>,
    /// Server-confirmed `Close` queue (`Close` -> `'3'`).
    pending_closes: VecDeque<(u64, u8, Vec<u8>, u64)>,
}

const MAX_PENDING_PG_EXT_OPS: usize = 4096;

impl PostgresInspector {
    fn new(
        peer: SocketAddr,
        user: String,
        database: String,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        Self {
            peer,
            user,
            database,
            policy,
            metrics,
            client_buf: BytesMut::new(),
            client_skip: 0,
            upstream_buf: BytesMut::new(),
            upstream_skip: 0,
            pending_queries: VecDeque::new(),
            seen_startup_ready: false,
            in_flight_ready: 0,
            client_ready_epoch: 0,
            upstream_ready_epoch: 0,
            has_unsynced_ext_ops: false,
            param_barrier_syncs: 0,
            awaiting_sync_for_param: false,
            next_obj_gen: 0,
            state_changing_stmts: std::collections::HashMap::new(),
            state_changing_portals: std::collections::HashMap::new(),
            pending_parse_clears: VecDeque::new(),
            pending_bind_clears: VecDeque::new(),
            pending_closes: VecDeque::new(),
        }
    }

    #[cfg(test)]
    fn new_ready(
        peer: SocketAddr,
        user: String,
        database: String,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        let mut insp = Self::new(peer, user, database, policy, metrics);
        insp.seen_startup_ready = true;
        insp
    }

    fn discard_pending_epoch(&mut self, epoch: u64) {
        while self
            .pending_parse_clears
            .front()
            .is_some_and(|(e, _)| *e == epoch)
        {
            self.pending_parse_clears.pop_front();
        }
        while self
            .pending_bind_clears
            .front()
            .is_some_and(|(e, _)| *e == epoch)
        {
            self.pending_bind_clears.pop_front();
        }
        while self
            .pending_closes
            .front()
            .is_some_and(|(e, _, _, _)| *e == epoch)
        {
            self.pending_closes.pop_front();
        }
    }

    fn discard_pending_before(&mut self, epoch: u64) {
        while self
            .pending_parse_clears
            .front()
            .is_some_and(|(e, _)| *e < epoch)
        {
            self.pending_parse_clears.pop_front();
        }
        while self
            .pending_bind_clears
            .front()
            .is_some_and(|(e, _)| *e < epoch)
        {
            self.pending_bind_clears.pop_front();
        }
        while self
            .pending_closes
            .front()
            .is_some_and(|(e, _, _, _)| *e < epoch)
        {
            self.pending_closes.pop_front();
        }
    }

    #[inline]
    fn param_barrier_active(&self) -> bool {
        self.param_barrier_syncs > 0 || self.awaiting_sync_for_param
    }

    fn inspect_sql(&mut self, sql: &str, track_ready: bool) -> Result<bool, String> {
        let enforce = self.policy.has_sql_policy();
        if enforce && self.param_barrier_active() {
            return Err("PIPELINED_DURING_STATE_CHANGE".to_string());
        }
        let verbs = inspect_sql_verbs(sql, SqlDialect::Postgres, enforce)
            .map_err(|reason| reason.to_string())?;
        for verb in &verbs {
            if self.policy.sql_verb_blocked(verb) {
                return Err(verb.clone());
            }
        }
        if enforce && postgres_changes_encoding_unsafely(sql) {
            return Err("UNSAFE_ENCODING_CHANGE".to_string());
        }
        let may_change_params = enforce && pg_query_may_change_session_params(&verbs, sql);
        let bucket = verbs.first().map(|v| sql_verb_bucket(v)).unwrap_or("other");
        self.metrics
            .commands
            .with_label_values(&[self.policy.listener.as_str(), "postgres", bucket])
            .inc();
        if track_ready && self.pending_queries.len() < MAX_PENDING_TIMESTAMPS {
            self.pending_queries.push_back(Instant::now());
        }
        Ok(may_change_params)
    }

    fn close_blocked(&self, category: &str, msg: &str) -> InspectAction {
        self.metrics
            .blocked
            .with_label_values(&[self.policy.listener.as_str(), "postgres", category])
            .inc();
        InspectAction {
            forward: Bytes::new(),
            reply_to_client: pg_error_response("FATAL", "42501", msg),
            close: true,
            close_outcome: Some("protocol_blocked"),
        }
    }
}

impl ProtocolInspector for PostgresInspector {
    fn on_client(&mut self, mut data: &[u8]) -> InspectAction {
        let mut forward = BytesMut::with_capacity(data.len());
        let mut reply = BytesMut::new();

        if self.client_skip > 0 {
            let take = self.client_skip.min(data.len());
            forward.put_slice(&data[..take]);
            self.client_skip -= take;
            data = &data[take..];
        }
        self.client_buf.put_slice(data);

        while self.client_buf.len() >= 5 {
            let msg_type = self.client_buf[0];
            let msg_len = u32::from_be_bytes([
                self.client_buf[1],
                self.client_buf[2],
                self.client_buf[3],
                self.client_buf[4],
            ]) as usize;
            if msg_len < 4 {
                self.metrics
                    .blocked
                    .with_label_values(&[self.policy.listener.as_str(), "postgres", "bad_frame"])
                    .inc();
                reply.put_slice(&pg_error_response(
                    "FATAL",
                    "08P01",
                    "malformed PostgreSQL wire frame",
                ));
                return InspectAction {
                    forward: Bytes::new(),
                    reply_to_client: reply.freeze(),
                    close: true,
                    close_outcome: Some("protocol_blocked"),
                };
            }
            let total = 1 + msg_len;
            if total > MAX_INSPECT_FRAME {
                if self.policy.has_sql_policy() {
                    // Before the server emits startup ReadyForQuery, reject all
                    // oversized frames (valid auth frames 'p'/'X' fit well under 1 MiB).
                    if !self.seen_startup_ready {
                        return self.close_blocked(
                            "premature_query",
                            "Oversized PostgreSQL frame sent before server ReadyForQuery",
                        );
                    }
                    // Allowlist-only skip-mode: ONLY COPY data ('d', when COPY is
                    // permitted by policy) and benign Bind ('B' when no parameter
                    // barrier or state-changing objects are tracked) may stream
                    // oversized payloads. Every other tag 0x00..=0xFF fails closed.
                    let allow_oversized = (msg_type == b'd'
                        && !self.policy.sql_verb_blocked("COPY"))
                        || (msg_type == b'B'
                            && !self.param_barrier_active()
                            && self.state_changing_stmts.is_empty()
                            && self.state_changing_portals.is_empty());
                    if !allow_oversized {
                        return self.close_blocked(
                            "oversized_query",
                            "PostgreSQL frame exceeds gateway inspection size limit",
                        );
                    }
                    // Keep pending_bind_clears and unsynced-batch tracking aligned
                    // with PostgreSQL's BindComplete reply when an oversized Bind
                    // streams through in skip-mode.
                    if msg_type == b'B' {
                        if self.pending_bind_clears.len() >= MAX_PENDING_PG_EXT_OPS {
                            return self.close_blocked(
                                "command",
                                "too many pipelined PostgreSQL Bind frames",
                            );
                        }
                        self.has_unsynced_ext_ops = true;
                        self.pending_bind_clears
                            .push_back((self.client_ready_epoch, None));
                    }
                }
                // Permitted oversized frames (or passthrough when no SQL policy is
                // active) stream through in skip-mode.
                let avail = self.client_buf.len();
                forward.put_slice(&self.client_buf.split());
                self.client_skip = total.saturating_sub(avail);
                break;
            }
            if self.client_buf.len() < total {
                break;
            }
            let frame = self.client_buf.split_to(total);
            let payload = &frame[5..];

            if self.policy.has_sql_policy()
                && !self.seen_startup_ready
                && !matches!(msg_type, b'p' | b'X')
            {
                return self.close_blocked(
                    "premature_query",
                    "PostgreSQL frame sent before server ReadyForQuery",
                );
            }

            match msg_type {
                b'Q' => {
                    if self.policy.has_sql_policy() && self.has_unsynced_ext_ops {
                        return self.close_blocked(
                            "command",
                            "Simple Query interleaved in unsynced Extended Query batch",
                        );
                    }
                    // Simple Query: NUL-terminated SQL string.
                    let sql_bytes = payload.split(|&b| b == 0).next().unwrap_or(payload);
                    let inspected = if self.policy.has_sql_policy() {
                        match std::str::from_utf8(sql_bytes) {
                            Ok(sql) => self.inspect_sql(sql, true),
                            Err(_) => Err("NON_UTF8_QUERY".to_string()),
                        }
                    } else {
                        Ok(false)
                    };
                    match inspected {
                        Ok(may_change_params) => {
                            self.in_flight_ready = self.in_flight_ready.saturating_add(1);
                            self.client_ready_epoch = self.client_ready_epoch.wrapping_add(1);
                            if may_change_params {
                                self.param_barrier_syncs = self.in_flight_ready;
                            }
                            forward.put_slice(&frame);
                        }
                        Err(verb) => {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "postgres",
                                    "command",
                                ])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "postgres",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                %verb,
                                "blocked PostgreSQL query by gateway policy"
                            );
                            let msg = format!("SQL command '{verb}' blocked by gateway policy");
                            // If upstream queries are already in flight, never
                            // interleave a synthetic ReadyForQuery ahead of
                            // upstream's response — fail closed without
                            // forwarding earlier frames from this batch.
                            if self.in_flight_ready > 0
                                || !self.pending_queries.is_empty()
                                || !forward.is_empty()
                            {
                                reply.put_slice(&pg_error_response("FATAL", "42501", &msg));
                                return InspectAction {
                                    forward: Bytes::new(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            reply.put_slice(&pg_query_rejected_reply(&msg));
                        }
                    }
                }
                b'P' => {
                    // Extended Parse: stmt_name\0 query\0 ...
                    // Do not push to `pending_queries` here — PostgreSQL sends
                    // `ReadyForQuery` ('Z') on `Sync` ('S'), not per `Parse`.
                    let mut parts = payload.split(|&b| b == 0);
                    let stmt_name = parts.next().unwrap_or(&[]);
                    let sql_bytes = parts.next().unwrap_or(&[]);
                    // PostgreSQL silently truncates statement/portal names at
                    // NAMEDATALEN - 1 (63 bytes); rejecting longer names under
                    // active SQL policy prevents truncation-aliasing desync and
                    // bounds tracked-object memory.
                    if self.policy.has_sql_policy() && stmt_name.len() > 63 {
                        return self.close_blocked(
                            "command",
                            "PostgreSQL prepared statement name exceeds 63-byte NAMEDATALEN limit",
                        );
                    }
                    let inspected = if self.policy.has_sql_policy() {
                        match std::str::from_utf8(sql_bytes) {
                            Ok(sql) => self.inspect_sql(sql, false),
                            Err(_) => Err("NON_UTF8_QUERY".to_string()),
                        }
                    } else {
                        Ok(false)
                    };
                    match inspected {
                        Ok(may_change_params) => {
                            if self.policy.has_sql_policy() {
                                self.has_unsynced_ext_ops = true;
                                if self.pending_parse_clears.len() >= MAX_PENDING_PG_EXT_OPS {
                                    return self.close_blocked(
                                        "command",
                                        "too many pipelined PostgreSQL Parse frames",
                                    );
                                }
                                if may_change_params {
                                    if !self.state_changing_stmts.contains_key(stmt_name)
                                        && self.state_changing_stmts.len() >= MAX_TRACKED_PG_OBJECTS
                                    {
                                        return self.close_blocked(
                                            "command",
                                            "too many tracked PostgreSQL prepared statements",
                                        );
                                    }
                                    self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                                    self.state_changing_stmts
                                        .insert(stmt_name.to_vec(), self.next_obj_gen);
                                    self.pending_parse_clears
                                        .push_back((self.client_ready_epoch, None));
                                } else if stmt_name.is_empty() {
                                    // Only the unnamed statement can be overwritten by Parse;
                                    // duplicate named Parses fail (42P05) leaving the old
                                    // statement alive, and even unnamed overwrites must wait
                                    // for server ParseComplete ('1') in case an earlier frame
                                    // put the pipeline into error-ignore mode.
                                    self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                                    self.pending_parse_clears.push_back((
                                        self.client_ready_epoch,
                                        Some(self.next_obj_gen),
                                    ));
                                } else {
                                    self.pending_parse_clears
                                        .push_back((self.client_ready_epoch, None));
                                }
                            }
                            forward.put_slice(&frame);
                        }
                        Err(verb) => {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "postgres",
                                    "command",
                                ])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "postgres",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                %verb,
                                "blocked PostgreSQL extended Parse by gateway policy"
                            );
                            let msg = format!("SQL command '{verb}' blocked by gateway policy");
                            reply.put_slice(&pg_error_response("FATAL", "42501", &msg));
                            return InspectAction {
                                forward: Bytes::new(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    }
                }
                b'B' => {
                    // Extended Bind: portal_name\0 stmt_name\0 ...
                    if self.policy.has_sql_policy() {
                        self.has_unsynced_ext_ops = true;
                        if self.param_barrier_active() {
                            return self.close_blocked(
                                "command",
                                "SQL command 'PIPELINED_DURING_STATE_CHANGE' blocked by gateway policy",
                            );
                        }
                        if self.pending_bind_clears.len() >= MAX_PENDING_PG_EXT_OPS {
                            return self.close_blocked(
                                "command",
                                "too many pipelined PostgreSQL Bind frames",
                            );
                        }
                        let mut parts = payload.split(|&b| b == 0);
                        let portal_name = parts.next().unwrap_or(&[]);
                        let stmt_name = parts.next().unwrap_or(&[]);
                        if portal_name.len() > 63 || stmt_name.len() > 63 {
                            return self.close_blocked(
                                "command",
                                "PostgreSQL Bind identifier exceeds 63-byte NAMEDATALEN limit",
                            );
                        }
                        if self.state_changing_stmts.contains_key(stmt_name) {
                            if !self.state_changing_portals.contains_key(portal_name)
                                && self.state_changing_portals.len() >= MAX_TRACKED_PG_OBJECTS
                            {
                                return self.close_blocked(
                                    "command",
                                    "too many tracked PostgreSQL portals",
                                );
                            }
                            self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                            self.state_changing_portals
                                .insert(portal_name.to_vec(), self.next_obj_gen);
                            self.pending_bind_clears
                                .push_back((self.client_ready_epoch, None));
                        } else if portal_name.is_empty() {
                            self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                            self.pending_bind_clears
                                .push_back((self.client_ready_epoch, Some(self.next_obj_gen)));
                        } else {
                            self.pending_bind_clears
                                .push_back((self.client_ready_epoch, None));
                        }
                    }
                    forward.put_slice(&frame);
                }
                b'E' => {
                    // Extended Execute: portal_name\0 max_rows:u32
                    if self.policy.has_sql_policy() {
                        self.has_unsynced_ext_ops = true;
                        if self.param_barrier_active() {
                            return self.close_blocked(
                                "command",
                                "SQL command 'PIPELINED_DURING_STATE_CHANGE' blocked by gateway policy",
                            );
                        }
                        let portal_name = payload.split(|&b| b == 0).next().unwrap_or(&[]);
                        if portal_name.len() > 63 {
                            return self.close_blocked(
                                "command",
                                "PostgreSQL portal name exceeds 63-byte NAMEDATALEN limit",
                            );
                        }
                        if self.state_changing_portals.contains_key(portal_name) {
                            self.awaiting_sync_for_param = true;
                        }
                    }
                    forward.put_slice(&frame);
                }
                b'C' => {
                    // Extended Close: target_type ('S' | 'P') name\0
                    // Defer untracking until server CloseComplete ('3') so
                    // error-ignored Close frames never evict state-changing objects.
                    if self.policy.has_sql_policy() {
                        if payload.len() < 2 {
                            return self
                                .close_blocked("command", "malformed PostgreSQL Close frame");
                        }
                        self.has_unsynced_ext_ops = true;
                        if self.pending_closes.len() >= MAX_PENDING_PG_EXT_OPS {
                            return self.close_blocked(
                                "command",
                                "too many pipelined PostgreSQL Close frames",
                            );
                        }
                        let target = payload[0];
                        let name = payload[1..].split(|&b| b == 0).next().unwrap_or(&[]);
                        if name.len() > 63 {
                            return self.close_blocked(
                                "command",
                                "PostgreSQL Close identifier exceeds 63-byte NAMEDATALEN limit",
                            );
                        }
                        self.next_obj_gen = self.next_obj_gen.wrapping_add(1);
                        self.pending_closes.push_back((
                            self.client_ready_epoch,
                            target,
                            name.to_vec(),
                            self.next_obj_gen,
                        ));
                    }
                    forward.put_slice(&frame);
                }
                b'F' => {
                    // Fast-Path FunctionCall invokes arbitrary server functions
                    // directly by OID (e.g., set_config, lo_write, lo_export)
                    // without SQL text; block whenever a SQL policy is active.
                    if self.policy.has_sql_policy() {
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "postgres",
                            peer = %self.peer,
                            user = %self.user,
                            database = %self.database,
                            "blocked PostgreSQL fast-path FunctionCall by gateway policy"
                        );
                        return self.close_blocked(
                            "function_call",
                            "PostgreSQL fast-path FunctionCall is blocked by gateway policy",
                        );
                    }
                    forward.put_slice(&frame);
                }
                b'D' | b'H' => {
                    if self.policy.has_sql_policy() {
                        self.has_unsynced_ext_ops = true;
                    }
                    forward.put_slice(&frame);
                }
                b'S' => {
                    // Extended query Sync: triggers one ReadyForQuery ('Z') from server.
                    self.has_unsynced_ext_ops = false;
                    self.in_flight_ready = self.in_flight_ready.saturating_add(1);
                    self.client_ready_epoch = self.client_ready_epoch.wrapping_add(1);
                    if self.awaiting_sync_for_param {
                        self.awaiting_sync_for_param = false;
                        self.param_barrier_syncs = self.in_flight_ready;
                    }
                    if self.pending_queries.len() < MAX_PENDING_TIMESTAMPS {
                        self.pending_queries.push_back(Instant::now());
                    }
                    forward.put_slice(&frame);
                }
                b'X' => {
                    // Terminate
                    forward.put_slice(&frame);
                }
                b'p' => {
                    // PasswordMessage / SASLInitialResponse / SASLResponse / GSSResponse
                    // is only valid during startup authentication (before ReadyForQuery).
                    if self.policy.has_sql_policy() && self.seen_startup_ready {
                        return self.close_blocked(
                            "command",
                            "PostgreSQL auth message 'p' rejected after startup",
                        );
                    }
                    forward.put_slice(&frame);
                }
                b'd' | b'c' | b'f' => {
                    // CopyData ('d'), CopyDone ('c'), CopyFail ('f'): only allowed when
                    // COPY is permitted by SQL policy.
                    if self.policy.has_sql_policy() && self.policy.sql_verb_blocked("COPY") {
                        return self.close_blocked(
                            "command",
                            "PostgreSQL COPY stream frame blocked by gateway policy",
                        );
                    }
                    forward.put_slice(&frame);
                }
                other => {
                    if self.policy.has_sql_policy() {
                        let msg = format!(
                            "PostgreSQL frontend tag 0x{other:02x} blocked by gateway policy"
                        );
                        return self.close_blocked("command", &msg);
                    }
                    forward.put_slice(&frame);
                }
            }
        }

        InspectAction {
            forward: forward.freeze(),
            reply_to_client: reply.freeze(),
            close: false,
            close_outcome: None,
        }
    }

    fn on_upstream(&mut self, mut data: &[u8]) -> InspectAction {
        // Upstream bytes are always forwarded immediately for minimum latency;
        // we inspect framing on the side for errors and slow-query latency.
        let forward = Bytes::copy_from_slice(data);

        if self.upstream_skip > 0 {
            let take = self.upstream_skip.min(data.len());
            self.upstream_skip -= take;
            data = &data[take..];
        }
        self.upstream_buf.put_slice(data);

        while self.upstream_buf.len() >= 5 {
            let msg_type = self.upstream_buf[0];
            let msg_len = u32::from_be_bytes([
                self.upstream_buf[1],
                self.upstream_buf[2],
                self.upstream_buf[3],
                self.upstream_buf[4],
            ]) as usize;
            if msg_len < 4 {
                self.upstream_buf.clear();
                break;
            }
            let total = 1 + msg_len;
            if total > MAX_INSPECT_FRAME {
                let avail = self.upstream_buf.len();
                self.upstream_buf.clear();
                self.upstream_skip = total.saturating_sub(avail);
                break;
            }
            if self.upstream_buf.len() < total {
                break;
            }
            let frame = self.upstream_buf.split_to(total);
            match msg_type {
                b'S' if self.policy.has_sql_policy() => {
                    // ParameterStatus: name\0value\0 — if the server reports an
                    // unsafe `client_encoding` or disables
                    // `standard_conforming_strings` / enables `backslash_quote`
                    // (whether at startup, via ALTER ROLE, or via runtime
                    // SET/set_config), terminate immediately so SQL lexing
                    // cannot desync.
                    let payload = &frame[5..];
                    let mut parts = payload.split(|&b| b == 0);
                    let name = parts
                        .next()
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .unwrap_or("");
                    let value = parts
                        .next()
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .unwrap_or("");
                    let unsafe_param = (name.eq_ignore_ascii_case("client_encoding")
                        && !is_safe_pg_client_encoding(value))
                        || (name.eq_ignore_ascii_case("standard_conforming_strings")
                            && !value.eq_ignore_ascii_case("on"))
                        || (name.eq_ignore_ascii_case("backslash_quote")
                            && value.eq_ignore_ascii_case("on"));
                    if unsafe_param {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "postgres",
                                "unsafe_encoding",
                            ])
                            .inc();
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "postgres",
                            peer = %self.peer,
                            user = %self.user,
                            database = %self.database,
                            param = %name,
                            value = %value,
                            "terminated PostgreSQL session due to unsafe server ParameterStatus"
                        );
                        return InspectAction {
                            forward: Bytes::new(),
                            reply_to_client: pg_error_response(
                                "FATAL",
                                "0A000",
                                "unsafe PostgreSQL session parameter blocked by gateway policy",
                            ),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                }
                b'1' => {
                    // ParseComplete: safe to clear unnamed statement only if
                    // not subsequently marked state-changing.
                    if self
                        .pending_parse_clears
                        .front()
                        .is_some_and(|(e, _)| *e == self.upstream_ready_epoch)
                        && let Some((_, Some(clear_gen))) = self.pending_parse_clears.pop_front()
                        && self
                            .state_changing_stmts
                            .get(b"".as_slice())
                            .is_some_and(|&g| g < clear_gen)
                    {
                        self.state_changing_stmts.remove(b"".as_slice());
                    }
                }
                b'2' => {
                    // BindComplete: safe to clear unnamed portal only if not
                    // subsequently marked state-changing.
                    if self
                        .pending_bind_clears
                        .front()
                        .is_some_and(|(e, _)| *e == self.upstream_ready_epoch)
                        && let Some((_, Some(clear_gen))) = self.pending_bind_clears.pop_front()
                        && self
                            .state_changing_portals
                            .get(b"".as_slice())
                            .is_some_and(|&g| g < clear_gen)
                    {
                        self.state_changing_portals.remove(b"".as_slice());
                    }
                }
                b'3' => {
                    // CloseComplete: remove tracked statement/portal only if
                    // not recreated as state-changing after the Close.
                    if self
                        .pending_closes
                        .front()
                        .is_some_and(|(e, _, _, _)| *e == self.upstream_ready_epoch)
                        && let Some((_, target, name, clear_gen)) = self.pending_closes.pop_front()
                    {
                        match target {
                            b'S' if self
                                .state_changing_stmts
                                .get(&name)
                                .is_some_and(|&g| g < clear_gen) =>
                            {
                                self.state_changing_stmts.remove(&name);
                            }
                            b'P' if self
                                .state_changing_portals
                                .get(&name)
                                .is_some_and(|&g| g < clear_gen) =>
                            {
                                self.state_changing_portals.remove(&name);
                            }
                            _ => {}
                        }
                    }
                }
                b'E' => {
                    // ErrorResponse puts PostgreSQL into error-ignore mode until
                    // Sync ('S'); discard any unacknowledged clears/closes in
                    // the current ready epoch so ignored frames cannot evict
                    // state-changing objects.
                    self.discard_pending_epoch(self.upstream_ready_epoch);
                    self.metrics
                        .errors
                        .with_label_values(&[self.policy.listener.as_str(), "postgres"])
                        .inc();
                }
                b'Z' => {
                    if !self.seen_startup_ready {
                        self.seen_startup_ready = true;
                        continue;
                    }
                    self.in_flight_ready = self.in_flight_ready.saturating_sub(1);
                    self.param_barrier_syncs = self.param_barrier_syncs.saturating_sub(1);
                    self.upstream_ready_epoch = self.upstream_ready_epoch.wrapping_add(1);
                    self.discard_pending_before(self.upstream_ready_epoch);
                    if let Some(started) = self.pending_queries.pop_front() {
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        if self.policy.slow_command_ms > 0
                            && elapsed_ms >= self.policy.slow_command_ms
                        {
                            self.metrics
                                .slow_commands
                                .with_label_values(&[self.policy.listener.as_str(), "postgres"])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "postgres",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                elapsed_ms,
                                "slow PostgreSQL query detected"
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        InspectAction {
            forward,
            ..Default::default()
        }
    }
}

// ============================================================================
// MySQL Wire Protocol v10
// ============================================================================

const MYSQL_CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const MYSQL_CLIENT_COMPRESS: u32 = 0x0000_0020;
const MYSQL_CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const MYSQL_CLIENT_SSL: u32 = 0x0000_0800;
const MYSQL_CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const MYSQL_CLIENT_PLUGIN_AUTH_LENENC: u32 = 0x0020_0000;
const MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM: u32 = 0x0400_0000;
const MYSQL_CLIENT_QUERY_ATTRIBUTES: u32 = 0x0800_0000;

/// Client capability flags that would alter wire framing or encrypt traffic
/// beneath the gateway inspector; stripped from server greetings and rejected
/// in `HandshakeResponse41` whenever any MySQL policy is active.
const MYSQL_FORBIDDEN_WITH_POLICY: u32 = MYSQL_CLIENT_SSL
    | MYSQL_CLIENT_COMPRESS
    | MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM
    | MYSQL_CLIENT_QUERY_ATTRIBUTES;

/// Clear `CLIENT_SSL`, `CLIENT_COMPRESS`, `CLIENT_ZSTD_COMPRESSION_ALGORITHM`,
/// and `CLIENT_QUERY_ATTRIBUTES` from a MySQL v10 server Initial Handshake
/// packet (`seq_id == 0`, `protocol_version == 0x0a`) in place so standard
/// clients negotiate inspectable cleartext framing (clients needing TLS use
/// gateway `tls = "terminate"`).
fn strip_mysql_server_greeting_caps(frame: &mut [u8]) {
    if frame.len() < 6 || frame[3] != 0 || frame[4] != 0x0a {
        return;
    }
    let Some(nul_rel) = frame[5..].iter().position(|&b| b == 0) else {
        return;
    };
    let pos = 5 + nul_rel + 1;
    // 4B connection_id + 8B auth_part_1 + 1B filler = 13 bytes -> capability_flags_1 at pos+13..pos+15
    if frame.len() >= pos + 15 {
        let lo = u16::from_le_bytes([frame[pos + 13], frame[pos + 14]]);
        let masked_lo = lo & !((MYSQL_FORBIDDEN_WITH_POLICY & 0xffff) as u16);
        let bytes = masked_lo.to_le_bytes();
        frame[pos + 13] = bytes[0];
        frame[pos + 14] = bytes[1];
    }
    // +1B charset + 2B status_flags -> capability_flags_2 at pos+18..pos+20
    if frame.len() >= pos + 20 {
        let hi = u16::from_le_bytes([frame[pos + 18], frame[pos + 19]]);
        let masked_hi = hi & !(((MYSQL_FORBIDDEN_WITH_POLICY >> 16) & 0xffff) as u16);
        let bytes = masked_hi.to_le_bytes();
        frame[pos + 18] = bytes[0];
        frame[pos + 19] = bytes[1];
    }
}

/// Allowlist of MySQL/MariaDB client character-set collation IDs whose wire
/// encoding cannot swallow ASCII delimiters (`'`, `"`, `\`, `` ` ``) as the
/// trailing byte of a multibyte character. Excludes `big5`, `sjis`, `cp932`,
/// `gb2312`, `gbk`, `gb18030` (248..=254), `euckr`, `ucs2`, `utf16`, `utf32`.
fn is_safe_mysql_charset(collation_id: u16) -> bool {
    matches!(
        collation_id,
        0 // unspecified / server default
        | 5 | 8 | 15 | 31 | 47 | 48 | 49 | 94 // latin1_*
        | 11 | 65 // ascii_*
        | 63 // binary
        | 33 | 83 | 192..=215 | 223 // utf8mb3_*
        | 45 | 46 | 224..=247 | 255..=309 // utf8mb4_* (excludes 248..=254 gb18030)
    )
}

fn pg_query_may_change_session_params(verbs: &[String], sql: &str) -> bool {
    if verbs.iter().any(|v| {
        matches!(
            v.as_str(),
            "SET" | "RESET" | "DISCARD" | "CALL" | "DO" | "EXECUTE"
        )
    }) {
        return true;
    }
    let upper = sql.to_ascii_uppercase();
    upper.contains("CLIENT_ENCODING")
        || upper.contains("SET_CONFIG")
        || upper.contains("STANDARD_CONFORMING_STRINGS")
        || upper.contains("BACKSLASH_QUOTE")
}

/// Returns `true` if a PostgreSQL SQL statement attempts to mutate
/// `client_encoding`, `standard_conforming_strings`, or `backslash_quote` at
/// runtime (via `SET`, `RESET`, `ALTER`, `DO`, or `set_config(...)` — the
/// latter being usable inside `SELECT` even under `read_only = true`). Allows
/// only single-clause `SET [SESSION|LOCAL] client_encoding (=|TO) <safe>` and
/// `SET NAMES <safe>` where `<safe>` passes [`is_safe_pg_client_encoding`].
fn postgres_changes_encoding_unsafely(sql: &str) -> bool {
    let sql = sql.trim();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim();
    let upper = sql.to_ascii_uppercase();
    // Fail closed on PostgreSQL Unicode-escaped identifiers (`U&"..."`), which
    // can spell `set_config` / `client_encoding` without ASCII substrings.
    if upper.contains("U&\"") {
        return true;
    }
    let mentions = upper.contains("CLIENT_ENCODING")
        || upper.contains("SET_CONFIG")
        || upper.contains("STANDARD_CONFORMING_STRINGS")
        || upper.contains("BACKSLASH_QUOTE")
        || (upper.contains("RESET") && upper.contains("ALL"))
        || (upper.contains("SET") && upper.contains("NAMES"));
    if !mentions {
        return false;
    }
    // Check strict single-clause safe allowlist (no comments, commas, `$`, or `;`):
    //   SET [SESSION|LOCAL] client_encoding (=|TO) '<safe>'
    //   SET NAMES '<safe>'
    if !sql.contains(';')
        && !sql.contains("/*")
        && !sql.contains("--")
        && !sql.contains(',')
        && !sql.contains('$')
    {
        let norm = sql.replace('=', " = ");
        let tokens: Vec<String> = norm
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c| matches!(c, '\'' | '"'))
                    .to_ascii_lowercase()
            })
            .collect();
        let safe_set = match tokens.as_slice() {
            [s, n, enc] if s == "set" && n == "names" && is_safe_pg_client_encoding(enc) => true,
            [s, ce, op, enc]
                if s == "set"
                    && ce == "client_encoding"
                    && (op == "to" || op == "=")
                    && is_safe_pg_client_encoding(enc) =>
            {
                true
            }
            [s, scope, ce, op, enc]
                if s == "set"
                    && (scope == "session" || scope == "local")
                    && ce == "client_encoding"
                    && (op == "to" || op == "=")
                    && is_safe_pg_client_encoding(enc) =>
            {
                true
            }
            _ => false,
        };
        if safe_set {
            return false;
        }
    }
    // Scan bare and double-quoted identifiers with the same dialect-accurate
    // lexer rules as `sql_lex_verbs` (comments, dollar-quotes, and dual
    // `standard_conforming_strings` on/off passes). Fail closed on unterminated
    // literals/comments, any `set_config`/`DO` mentioning sensitive GUCs, or
    // any `SET`/`RESET`/`ALTER` touching sensitive encoding/quoting GUCs.
    let Ok(idents) = extract_sql_identifiers(sql, SqlDialect::Postgres) else {
        return true;
    };
    if idents.iter().any(|id| id == "set_config" || id == "do") {
        return true;
    }
    let has_mutator = idents
        .iter()
        .any(|id| id == "set" || id == "reset" || id == "alter");
    if !has_mutator {
        return false;
    }
    if sql.contains(';') || sql.contains("/*") || sql.contains("--") {
        return true;
    }
    idents.iter().any(|id| {
        matches!(
            id.as_str(),
            "client_encoding" | "names" | "standard_conforming_strings" | "backslash_quote" | "all"
        )
    })
}

/// Extract lowercase bare and delimited SQL identifiers outside string literals
/// and comments across all dialect backslash-escape and MySQL conditional
/// comment modes (matching [`sql_lex_verbs_multi`]). Returns `Err(())` if the
/// primary lexical pass encounters unterminated quotes, dollar-quotes, or
/// comments so callers fail closed.
fn extract_sql_identifiers(sql: &str, dialect: SqlDialect) -> Result<Vec<String>, ()> {
    let primary_mode = if dialect == SqlDialect::Mysql {
        QuoteEscapeMode {
            single_bs: true,
            double_bs: true,
        }
    } else {
        QuoteEscapeMode {
            single_bs: false,
            double_bs: false,
        }
    };
    let has_bs = sql.as_bytes().contains(&b'\\');
    let has_dq = sql.as_bytes().contains(&b'"');
    let cond_configs = if dialect == SqlDialect::Mysql {
        collect_mysql_cond_configs(sql).map_err(|_| ())?
    } else {
        vec![MysqlCondConfig {
            mysql_max: None,
            mariadb_max: None,
        }]
    };
    let mut out = Vec::new();
    for &cfg in &cond_configs {
        let primary = extract_sql_identifiers_pass(sql, dialect, primary_mode, cfg)?;
        for id in primary {
            if !out.contains(&id) {
                out.push(id);
            }
        }
        if has_bs {
            // Also scan the alternate backslash-escape interpretation (Postgres
            // `standard_conforming_strings=off` or MySQL `NO_BACKSLASH_ESCAPES`)
            // without failing closed on valid literals whose escapes only balance
            // in the primary mode.
            let alt_mode = if dialect == SqlDialect::Mysql {
                QuoteEscapeMode {
                    single_bs: false,
                    double_bs: false,
                }
            } else {
                QuoteEscapeMode {
                    single_bs: true,
                    double_bs: false,
                }
            };
            if let Ok(alt) = extract_sql_identifiers_pass(sql, dialect, alt_mode, cfg) {
                for id in alt {
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
        }
        if dialect == SqlDialect::Mysql && has_dq {
            // MySQL `ANSI_QUOTES`: `"` is an identifier delimiter without
            // backslash escapes, so capture double-quoted system variable names
            // (e.g. `SET "character_set_client" = 'gbk'`).
            let ansi_mode = QuoteEscapeMode {
                single_bs: true,
                double_bs: false,
            };
            if let Ok(ansi) = extract_sql_identifiers_pass(sql, dialect, ansi_mode, cfg) {
                for id in ansi {
                    if !out.contains(&id) {
                        out.push(id);
                    }
                }
            }
        }
    }
    Ok(out)
}

fn extract_sql_identifiers_pass(
    sql: &str,
    dialect: SqlDialect,
    quote_mode: QuoteEscapeMode,
    cond_cfg: MysqlCondConfig,
) -> Result<Vec<String>, ()> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = Vec::new();
    let mut in_mysql_cond_comment = false;
    while i < len {
        let b = bytes[i];
        if in_mysql_cond_comment && i + 1 < len && b == b'*' && bytes[i + 1] == b'/' {
            in_mysql_cond_comment = false;
            i += 2;
            continue;
        }
        if dialect == SqlDialect::Postgres && i + 1 < len && b == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && is_mysql_dash_comment(bytes, i) {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if dialect == SqlDialect::Mysql && b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            if dialect == SqlDialect::Mysql
                && let Some(next_i) = mysql_conditional_comment_skip(bytes, i, cond_cfg)
            {
                i = next_i;
                in_mysql_cond_comment = true;
                continue;
            }
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if dialect == SqlDialect::Postgres && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Err(());
            }
            continue;
        }
        if dialect == SqlDialect::Postgres
            && matches!(b, b'U' | b'u')
            && i + 2 < len
            && bytes[i + 1] == b'&'
            && matches!(bytes[i + 2], b'"' | b'\'')
        {
            i += 2;
            continue;
        }
        if b == b'\'' || (dialect == SqlDialect::Mysql && b == b'"' && quote_mode.double_bs) {
            let quote = b;
            let backslash_escapes = match dialect {
                SqlDialect::Mysql => {
                    if quote == b'\'' {
                        quote_mode.single_bs
                    } else {
                        quote_mode.double_bs
                    }
                }
                SqlDialect::Postgres => {
                    quote_mode.single_bs
                        || (i > 0
                            && matches!(bytes[i - 1], b'E' | b'e')
                            && (i == 1
                                || !(bytes[i - 2].is_ascii_alphanumeric()
                                    || bytes[i - 2] == b'_'
                                    || bytes[i - 2] == b'$'
                                    || bytes[i - 2] >= 0x80)))
                }
            };
            loop {
                i += 1;
                let mut closed = false;
                while i < len {
                    if backslash_escapes && bytes[i] == b'\\' && i + 1 < len {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        if i < len && bytes[i] == quote {
                            i += 1;
                            continue;
                        }
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(());
                }
                if dialect == SqlDialect::Postgres
                    && quote == b'\''
                    && backslash_escapes
                    && let Some(next_q) = pg_quote_continuation_at(bytes, i)
                {
                    i = next_q;
                    continue;
                }
                break;
            }
            continue;
        }
        if dialect == SqlDialect::Postgres
            && b == b'$'
            && let Some(tag_end) = find_dollar_tag(bytes, i)
        {
            let tag = &bytes[i..=tag_end];
            i = tag_end + 1;
            let mut closed = false;
            while i + tag.len() <= len {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            continue;
        }
        if (dialect == SqlDialect::Mysql && (b == b'`' || (b == b'"' && !quote_mode.double_bs)))
            || (dialect == SqlDialect::Postgres && b == b'"')
        {
            let delim = b;
            i += 1;
            let mut raw = Vec::new();
            let mut closed = false;
            while i < len {
                if bytes[i] == delim {
                    i += 1;
                    if i < len && bytes[i] == delim {
                        raw.push(delim);
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                raw.push(bytes[i]);
                i += 1;
            }
            if !closed {
                return Err(());
            }
            let ident = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            if !ident.is_empty() {
                out.push(ident);
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'$'
                    || bytes[i] >= 0x80)
            {
                i += 1;
            }
            out.push(sql[start..i].to_ascii_lowercase());
            continue;
        }
        i += 1;
    }
    Ok(out)
}

/// Returns `true` if a MySQL `SET` query attempts to change the client
/// character set, collation, or lexer-affecting `sql_mode` to an unsafe value
/// (even when `read_only = false` and only `blocked_commands` /
/// `allowed_databases` is active). Allows ONLY single-clause
/// `SET NAMES <safe> [COLLATE <col>]` / `SET CHARACTER SET <safe>` /
/// `SET CHARSET <safe>` (no commas, comments, `=`, `:=`, or `@`) where `<safe>`
/// is utf8/utf8mb3/utf8mb4/ascii/latin1/binary/default.
fn mysql_set_changes_charset_unsafely(sql: &str) -> bool {
    let sql = sql.trim();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim();
    let upper = sql.to_ascii_uppercase();
    let mentions_sensitive = upper.contains("NAMES")
        || upper.contains("CHARSET")
        || upper.contains("CHARACTER")
        || upper.contains("COLLATION")
        || upper.contains("SQL_MODE");
    if !mentions_sensitive {
        return false;
    }
    // Reject comments or multi-statements outright.
    if sql.contains(';') || sql.contains("/*") || sql.contains("--") || sql.contains('#') {
        return true;
    }
    // Strict allowlist for simple single-clause `SET NAMES` / `SET CHARSET` /
    // `SET CHARACTER SET` (no comma-chained assignments, `=`, `:=`, or `@`).
    if !sql.contains(',') && !sql.contains('=') && !sql.contains(':') && !sql.contains('@') {
        let tokens: Vec<String> = sql
            .split_whitespace()
            .map(|t| {
                t.trim_matches(|c: char| matches!(c, '\'' | '"' | '`'))
                    .to_ascii_lowercase()
            })
            .collect();
        let is_safe_name = |name: &str| {
            matches!(
                name,
                "utf8" | "utf8mb3" | "utf8mb4" | "ascii" | "latin1" | "binary" | "default"
            )
        };
        let allowed = match tokens.as_slice() {
            [s, n, cs] if s == "set" && (n == "names" || n == "charset") && is_safe_name(cs) => {
                true
            }
            [s, n, cs, col, _]
                if s == "set" && n == "names" && is_safe_name(cs) && col == "collate" =>
            {
                true
            }
            [s, ch, s2, cs]
                if s == "set" && ch == "character" && s2 == "set" && is_safe_name(cs) =>
            {
                true
            }
            _ => false,
        };
        if allowed {
            return false;
        }
    }
    // Tokenize all bare and backtick-quoted identifiers across `,`, `=`, `:=`,
    // `@@`, `PERSIST`, `PERSIST_ONLY`, `SESSION`, `GLOBAL`, `LOCAL`, and `.`.
    // Fail closed on unterminated literals or any sensitive system variable.
    let Ok(idents) = extract_sql_identifiers(sql, SqlDialect::Mysql) else {
        return true;
    };
    idents.iter().any(|id| {
        matches!(
            id.as_str(),
            "names"
                | "charset"
                | "character"
                | "character_set_client"
                | "character_set_connection"
                | "character_set_results"
                | "character_set_database"
                | "character_set_server"
                | "character_set_system"
                | "collation_connection"
                | "collation_database"
                | "collation_server"
                | "sql_mode"
        )
    })
}

/// Parse `COM_CHANGE_USER` (`0x11`) payload (`&payload[1..]`) to extract the
/// requested `(user, database, charset)` so re-authentication cannot bypass ACLs
/// or switch to an unsafe multibyte client character set.
/// Always reads the 1-byte length-prefixed `auth_response` matching MySQL 8+/9+
/// (`parse_com_change_user_packet`) and verifies bounds strictly.
fn parse_mysql_change_user(rest: &[u8]) -> Option<(String, String, u16)> {
    let nul = rest.iter().position(|&b| b == 0)?;
    let user = String::from_utf8_lossy(&rest[..nul]).into_owned();
    let mut pos = nul + 1;
    let auth_len = *rest.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(auth_len)?;
    if pos > rest.len() {
        return None;
    }
    let (database, charset) = if pos < rest.len() {
        let db_slice = &rest[pos..];
        let db_end = db_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(db_slice.len());
        let db = String::from_utf8_lossy(&db_slice[..db_end]).into_owned();
        let cs = if db_end < db_slice.len() && db_end + 1 + 2 <= db_slice.len() {
            u16::from_le_bytes([db_slice[db_end + 1], db_slice[db_end + 2]])
        } else {
            0
        };
        (db, cs)
    } else {
        (String::new(), 0)
    };
    Some((user, database, charset))
}

/// Build a valid MySQL v4.1+ `ERR_Packet`.
pub fn mysql_err_packet(seq_id: u8, code: u16, sqlstate: &[u8; 5], message: &str) -> Bytes {
    let payload_len = 1 + 2 + 1 + 5 + message.len();
    let mut buf = BytesMut::with_capacity(4 + payload_len);
    buf.put_u8((payload_len & 0xff) as u8);
    buf.put_u8(((payload_len >> 8) & 0xff) as u8);
    buf.put_u8(((payload_len >> 16) & 0xff) as u8);
    buf.put_u8(seq_id);
    buf.put_u8(0xff);
    buf.put_u16_le(code);
    buf.put_u8(b'#');
    buf.put_slice(sqlstate);
    buf.put_slice(message.as_bytes());
    buf.freeze()
}

fn read_mysql_lenenc_int(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    match first {
        0..=0xfa => Some((first as usize, 1)),
        0xfc if data.len() >= 3 => Some((u16::from_le_bytes([data[1], data[2]]) as usize, 3)),
        0xfd if data.len() >= 4 => {
            let v = (data[1] as usize) | ((data[2] as usize) << 8) | ((data[3] as usize) << 16);
            Some((v, 4))
        }
        0xfe if data.len() >= 9 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[1..9]);
            Some((u64::from_le_bytes(b) as usize, 9))
        }
        _ => None,
    }
}

fn parse_mysql_handshake_response(payload: &[u8]) -> Option<(String, String, u8)> {
    // 4B client_flags + 4B max_packet + 1B charset + 23B reserved = 32 bytes
    if payload.len() < 32 {
        return None;
    }
    let flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let charset = payload[8];
    let rest = &payload[32..];
    let nul = rest.iter().position(|&b| b == 0)?;
    let user = String::from_utf8_lossy(&rest[..nul]).into_owned();
    let mut pos = nul + 1;

    // Skip auth response bytes matching MySQL 8+/9+ (`parse_client_handshake_packet`):
    // lenenc when `CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA` is set, otherwise
    // unconditionally 1-byte length-prefixed (never NUL-scanning, which desyncs
    // against servers that ignore cleared `CLIENT_SECURE_CONNECTION`).
    if flags & MYSQL_CLIENT_PLUGIN_AUTH_LENENC != 0 {
        let (auth_len, hdr_len) = read_mysql_lenenc_int(rest.get(pos..)?)?;
        pos = pos.checked_add(hdr_len)?.checked_add(auth_len)?;
    } else {
        let auth_len = *rest.get(pos)? as usize;
        pos = pos.checked_add(1)?.checked_add(auth_len)?;
    }
    if pos > rest.len() {
        return None;
    }

    let database = if flags & MYSQL_CLIENT_CONNECT_WITH_DB != 0 && pos < rest.len() {
        let db_slice = &rest[pos..];
        let db_end = db_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(db_slice.len());
        String::from_utf8_lossy(&db_slice[..db_end]).into_owned()
    } else {
        String::new()
    };
    Some((user, database, charset))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MysqlPhase {
    Handshake,
    /// Client sent HandshakeResponse41 / COM_CHANGE_USER / auth continuation;
    /// awaiting server reply (OK_Packet, ERR_Packet, AuthSwitchRequest, or
    /// AuthMoreData). No client frames are permitted until the server requests
    /// another round, preventing pipelined COM_QUERY smuggling during auth.
    AuthWaitServer,
    /// Server requested one more auth round (AuthSwitchRequest `0xfe` or
    /// non-fast-auth AuthMoreData `0x01`); exactly one client continuation
    /// packet (with `seq_id != 0`) is forwarded before returning to
    /// `AuthWaitServer`.
    AuthWaitClient,
    Authenticated,
    TlsBypass,
}

struct MysqlInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    phase: MysqlPhase,
    seen_server_greeting: bool,
    user: String,
    database: String,
    client_buf: BytesMut,
    client_skip: usize,
    upstream_buf: BytesMut,
    upstream_skip: usize,
    pending_cmd_started: Option<Instant>,
}

impl MysqlInspector {
    fn new(
        peer: SocketAddr,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        Self {
            peer,
            policy,
            metrics,
            phase: MysqlPhase::Handshake,
            seen_server_greeting: false,
            user: String::new(),
            database: String::new(),
            client_buf: BytesMut::new(),
            client_skip: 0,
            upstream_buf: BytesMut::new(),
            upstream_skip: 0,
            pending_cmd_started: None,
        }
    }
}

impl ProtocolInspector for MysqlInspector {
    fn is_passthrough(&self) -> bool {
        !self.policy.has_mysql_policy()
            && self.phase == MysqlPhase::TlsBypass
            && self.client_buf.is_empty()
            && self.upstream_buf.is_empty()
    }

    fn on_client(&mut self, mut data: &[u8]) -> InspectAction {
        if self.phase == MysqlPhase::TlsBypass {
            return InspectAction {
                forward: Bytes::copy_from_slice(data),
                ..Default::default()
            };
        }
        let mut forward = BytesMut::with_capacity(data.len());
        let mut reply = BytesMut::new();

        if self.client_skip > 0 {
            let take = self.client_skip.min(data.len());
            forward.put_slice(&data[..take]);
            self.client_skip -= take;
            data = &data[take..];
        }
        self.client_buf.put_slice(data);

        while self.client_buf.len() >= 4 {
            let payload_len = (self.client_buf[0] as usize)
                | ((self.client_buf[1] as usize) << 8)
                | ((self.client_buf[2] as usize) << 16);
            let seq_id = self.client_buf[3];
            let total = 4 + payload_len;
            if total > MAX_INSPECT_FRAME {
                // Never fail open on oversized handshakes, auth frames, or
                // SQL/DB/admin command frames when any MySQL policy is active.
                if matches!(
                    self.phase,
                    MysqlPhase::Handshake | MysqlPhase::AuthWaitServer | MysqlPhase::AuthWaitClient
                ) && self.policy.has_mysql_policy()
                {
                    self.metrics
                        .blocked
                        .with_label_values(&[
                            self.policy.listener.as_str(),
                            "mysql",
                            "oversized_handshake",
                        ])
                        .inc();
                    reply.put_slice(&mysql_err_packet(
                        seq_id.wrapping_add(1),
                        1045,
                        b"28000",
                        "MySQL handshake exceeds gateway inspection size limit",
                    ));
                    return InspectAction {
                        forward: forward.freeze(),
                        reply_to_client: reply.freeze(),
                        close: true,
                        close_outcome: Some("protocol_blocked"),
                    };
                }
                if self.phase == MysqlPhase::Authenticated && self.policy.has_mysql_policy() {
                    if let Some(&cmd) = self.client_buf.get(4) {
                        // Mirror the post-auth binary opcode allowlist: under
                        // active SQL or database policy, ONLY binary prepared-
                        // statement parameter frames (COM_STMT_EXECUTE 0x17 and
                        // COM_STMT_SEND_LONG_DATA 0x18) may legitimately exceed
                        // MAX_INSPECT_FRAME and stream in skip-mode. All other
                        // opcodes (including COM_BINLOG_DUMP, COM_TABLE_DUMP,
                        // COM_CLONE, etc.) fail closed to prevent padding
                        // bypasses.
                        let allow_oversized = if self.policy.has_sql_policy()
                            || !self.policy.allowed_databases.is_empty()
                        {
                            matches!(cmd, 0x17 | 0x18)
                        } else {
                            !matches!(
                                cmd,
                                0x02 | 0x03 | 0x05 | 0x06 | 0x07 | 0x08 | 0x0c | 0x0d | 0x11 | 0x16
                            )
                        };
                        if !allow_oversized {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "mysql",
                                    "oversized_query",
                                ])
                                .inc();
                            reply.put_slice(&mysql_err_packet(
                                seq_id.wrapping_add(1),
                                1142,
                                b"42000",
                                "Query exceeds gateway inspection size limit",
                            ));
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    } else {
                        // Wait for byte 4 (command opcode) before deciding.
                        break;
                    }
                }
                let avail = self.client_buf.len();
                forward.put_slice(&self.client_buf.split());
                self.client_skip = total.saturating_sub(avail);
                break;
            }
            if self.client_buf.len() < total {
                break;
            }
            let frame = self.client_buf.split_to(total);
            let payload = &frame[4..];

            match self.phase {
                MysqlPhase::Handshake => {
                    if payload.len() == 32 {
                        let flags =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if flags & MYSQL_CLIENT_SSL != 0 {
                            if self.policy.has_mysql_policy() {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "ssl_upgrade",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    "blocked native MySQL SSLRequest upgrade under active policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1045,
                                    b"28000",
                                    "Native MySQL SSL upgrade is disabled by gateway policy; use gateway TLS termination",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            // No policy active: forward native MySQL SSLRequest untouched.
                            self.phase = MysqlPhase::TlsBypass;
                            forward.put_slice(&frame);
                            forward.put_slice(&self.client_buf.split());
                            break;
                        }
                    }
                    if payload.len() >= 32 {
                        let flags =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if self.policy.has_mysql_policy()
                            && ((flags & MYSQL_FORBIDDEN_WITH_POLICY != 0)
                                || (flags & MYSQL_CLIENT_SECURE_CONNECTION == 0)
                                || (flags & MYSQL_CLIENT_PROTOCOL_41 == 0))
                        {
                            self.metrics
                                .blocked
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "mysql",
                                    "unsupported_capability",
                                ])
                                .inc();
                            tracing::warn!(
                                listener = %self.policy.listener,
                                protocol = "mysql",
                                peer = %self.peer,
                                flags,
                                "blocked MySQL client with incompatible capability flags under policy"
                            );
                            reply.put_slice(&mysql_err_packet(
                                seq_id.wrapping_add(1),
                                1045,
                                b"28000",
                                "Unsupported MySQL capability flags under gateway policy",
                            ));
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    }
                    match parse_mysql_handshake_response(payload) {
                        Some((user, db, charset)) => {
                            if (self.policy.has_sql_policy()
                                || !self.policy.allowed_databases.is_empty())
                                && !is_safe_mysql_charset(u16::from(charset))
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "charset",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    %user,
                                    charset,
                                    "blocked unsafe MySQL client character set by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1115,
                                    b"42000",
                                    "Unsupported MySQL client character set blocked by gateway policy",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            if !self.policy.user_allowed(&user) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "user",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    %user,
                                    database = %db,
                                    "blocked MySQL user by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1045,
                                    b"28000",
                                    "Access denied for user by gateway policy",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            if !db.is_empty() && !self.policy.database_allowed(&db) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "database",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    %user,
                                    database = %db,
                                    "blocked MySQL database by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1044,
                                    b"42000",
                                    "Access denied for database by gateway policy",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            self.user = user;
                            self.database = db;
                            tracing::info!(
                                listener = %self.policy.listener,
                                protocol = "mysql",
                                peer = %self.peer,
                                user = %self.user,
                                database = %self.database,
                                "MySQL handshake inspected"
                            );
                        }
                        None => {
                            if self.policy.has_mysql_policy() {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "bad_handshake",
                                    ])
                                    .inc();
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1045,
                                    b"28000",
                                    "Unsupported or malformed MySQL handshake",
                                ));
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                        }
                    }
                    // Wait for server reply (OK_Packet / AuthSwitchRequest /
                    // AuthMoreData) before permitting another client packet so
                    // pipelined COM_QUERY frames cannot bypass inspection.
                    self.phase = MysqlPhase::AuthWaitServer;
                    forward.put_slice(&frame);
                }
                MysqlPhase::AuthWaitServer => {
                    if self.policy.has_mysql_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "mysql",
                                "pipelined_auth",
                            ])
                            .inc();
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "mysql",
                            peer = %self.peer,
                            user = %self.user,
                            database = %self.database,
                            seq_id,
                            "blocked pipelined MySQL client packet while awaiting server auth response"
                        );
                        reply.put_slice(&mysql_err_packet(
                            seq_id.wrapping_add(1),
                            1045,
                            b"28000",
                            "Pipelined client packet not allowed during MySQL authentication",
                        ));
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: reply.freeze(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    forward.put_slice(&frame);
                }
                MysqlPhase::AuthWaitClient => {
                    if self.policy.has_mysql_policy() && seq_id == 0 {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "mysql",
                                "pipelined_auth",
                            ])
                            .inc();
                        reply.put_slice(&mysql_err_packet(
                            1,
                            1045,
                            b"28000",
                            "Unexpected command packet during MySQL authentication",
                        ));
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: reply.freeze(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    // Forward exactly one auth continuation packet, then wait
                    // for the server's next auth reply before allowing more.
                    self.phase = MysqlPhase::AuthWaitServer;
                    forward.put_slice(&frame);
                }
                MysqlPhase::Authenticated => {
                    let cmd = payload.first().copied().unwrap_or(0);
                    match cmd {
                        // COM_INIT_DB
                        0x02 => {
                            let db = match std::str::from_utf8(&payload[1..]) {
                                Ok(s) => s.to_string(),
                                Err(_) if !self.policy.allowed_databases.is_empty() => {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "database",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1044,
                                        b"42000",
                                        "Database access denied by gateway policy",
                                    ));
                                    continue;
                                }
                                Err(_) => String::from_utf8_lossy(&payload[1..]).into_owned(),
                            };
                            if !self.policy.database_allowed(&db) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "database",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %db,
                                    "blocked MySQL COM_INIT_DB by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1044,
                                    b"42000",
                                    "Database access denied by gateway policy",
                                ));
                                continue;
                            }
                            self.database = db;
                            self.pending_cmd_started = Some(Instant::now());
                            forward.put_slice(&frame);
                        }
                        // COM_CHANGE_USER (re-authentication / database switch)
                        0x11 => match parse_mysql_change_user(&payload[1..]) {
                            Some((user, db, charset)) => {
                                if (self.policy.has_sql_policy()
                                    || !self.policy.allowed_databases.is_empty())
                                    && !is_safe_mysql_charset(charset)
                                {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "charset",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1115,
                                        b"42000",
                                        "Unsupported MySQL client character set blocked by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                if !self.policy.user_allowed(&user) {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "user",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1045,
                                        b"28000",
                                        "Access denied for user by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                if !db.is_empty() && !self.policy.database_allowed(&db) {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "database",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1044,
                                        b"42000",
                                        "Access denied for database by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                self.user = user;
                                if !db.is_empty() {
                                    self.database = db;
                                }
                                self.phase = MysqlPhase::AuthWaitServer;
                                forward.put_slice(&frame);
                            }
                            None => {
                                if self.policy.has_mysql_policy() {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "bad_change_user",
                                        ])
                                        .inc();
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1045,
                                        b"28000",
                                        "Malformed COM_CHANGE_USER rejected by gateway policy",
                                    ));
                                    return InspectAction {
                                        forward: forward.freeze(),
                                        reply_to_client: reply.freeze(),
                                        close: true,
                                        close_outcome: Some("protocol_blocked"),
                                    };
                                }
                                forward.put_slice(&frame);
                            }
                        },
                        // DDL & administrative binary opcodes:
                        // COM_CREATE_DB (0x05), COM_DROP_DB (0x06), COM_REFRESH (0x07),
                        // COM_SHUTDOWN (0x08), COM_PROCESS_KILL (0x0c), COM_DEBUG (0x0d)
                        0x05 | 0x06 | 0x07 | 0x08 | 0x0c | 0x0d => {
                            let verb = match cmd {
                                0x05 => "CREATE",
                                0x06 => "DROP",
                                0x07 => "FLUSH",
                                0x08 => "SHUTDOWN",
                                0x0c => "KILL",
                                _ => "DEBUG",
                            };
                            if self.policy.sql_verb_blocked(verb) {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "command",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %self.database,
                                    opcode = cmd,
                                    verb,
                                    "blocked MySQL administrative opcode by gateway policy"
                                );
                                let msg =
                                    format!("MySQL command '{verb}' blocked by gateway policy");
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1142,
                                    b"42000",
                                    &msg,
                                ));
                                continue;
                            }
                            self.pending_cmd_started = Some(Instant::now());
                            forward.put_slice(&frame);
                        }
                        // COM_QUERY (0x03) or COM_STMT_PREPARE (0x16)
                        0x03 | 0x16 => {
                            let strict_utf8 = self.policy.has_sql_policy()
                                || !self.policy.allowed_databases.is_empty();
                            let sql_owned: std::borrow::Cow<'_, str> =
                                match std::str::from_utf8(&payload[1..]) {
                                    Ok(s) => std::borrow::Cow::Borrowed(s),
                                    Err(_) if strict_utf8 => {
                                        self.metrics
                                            .blocked
                                            .with_label_values(&[
                                                self.policy.listener.as_str(),
                                                "mysql",
                                                "command",
                                            ])
                                            .inc();
                                        reply.put_slice(&mysql_err_packet(
                                            seq_id.wrapping_add(1),
                                            1142,
                                            b"42000",
                                            "SQL query 'NON_UTF8_QUERY' blocked by gateway policy",
                                        ));
                                        continue;
                                    }
                                    Err(_) => String::from_utf8_lossy(&payload[1..]),
                                };
                            let sql: &str = &sql_owned;
                            if !self.policy.allowed_databases.is_empty() {
                                match extract_mysql_use_databases_checked(sql) {
                                    Ok(dbs) => {
                                        if let Some(denied_db) = dbs
                                            .into_iter()
                                            .find(|db| !self.policy.database_allowed(db))
                                        {
                                            self.metrics
                                                .blocked
                                                .with_label_values(&[
                                                    self.policy.listener.as_str(),
                                                    "mysql",
                                                    "database",
                                                ])
                                                .inc();
                                            tracing::warn!(
                                                listener = %self.policy.listener,
                                                protocol = "mysql",
                                                peer = %self.peer,
                                                user = %self.user,
                                                database = %denied_db,
                                                "blocked MySQL USE database by gateway policy"
                                            );
                                            reply.put_slice(&mysql_err_packet(
                                                seq_id.wrapping_add(1),
                                                1044,
                                                b"42000",
                                                "Database access denied by gateway policy",
                                            ));
                                            continue;
                                        }
                                    }
                                    Err(reason) => {
                                        self.metrics
                                            .blocked
                                            .with_label_values(&[
                                                self.policy.listener.as_str(),
                                                "mysql",
                                                "database",
                                            ])
                                            .inc();
                                        let msg = format!(
                                            "SQL query '{reason}' blocked by gateway policy"
                                        );
                                        reply.put_slice(&mysql_err_packet(
                                            seq_id.wrapping_add(1),
                                            1044,
                                            b"42000",
                                            &msg,
                                        ));
                                        continue;
                                    }
                                }
                            }
                            let verbs = match inspect_sql_verbs(
                                sql,
                                SqlDialect::Mysql,
                                self.policy.has_sql_policy(),
                            ) {
                                Ok(v) => v,
                                Err(reason) => {
                                    self.metrics
                                        .blocked
                                        .with_label_values(&[
                                            self.policy.listener.as_str(),
                                            "mysql",
                                            "command",
                                        ])
                                        .inc();
                                    let msg =
                                        format!("SQL query '{reason}' blocked by gateway policy");
                                    reply.put_slice(&mysql_err_packet(
                                        seq_id.wrapping_add(1),
                                        1142,
                                        b"42000",
                                        &msg,
                                    ));
                                    continue;
                                }
                            };
                            if strict_utf8
                                && verbs.iter().any(|v| v == "SET")
                                && mysql_set_changes_charset_unsafely(sql)
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "charset",
                                    ])
                                    .inc();
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1115,
                                    b"42000",
                                    "Unsafe MySQL character set or sql_mode change blocked by gateway policy",
                                ));
                                continue;
                            }
                            if let Some(blocked) =
                                verbs.iter().find(|v| self.policy.sql_verb_blocked(v))
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "command",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %self.database,
                                    verb = %blocked,
                                    "blocked MySQL query by gateway policy"
                                );
                                let msg =
                                    format!("SQL command '{blocked}' blocked by gateway policy");
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1142,
                                    b"42000",
                                    &msg,
                                ));
                                continue;
                            }
                            let bucket =
                                verbs.first().map(|v| sql_verb_bucket(v)).unwrap_or("other");
                            self.metrics
                                .commands
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "mysql",
                                    bucket,
                                ])
                                .inc();
                            self.pending_cmd_started = Some(Instant::now());
                            forward.put_slice(&frame);
                        }
                        // Explicitly allowlisted safe post-auth MySQL binary opcodes:
                        // COM_QUIT (0x01), COM_STATISTICS (0x09), COM_PING (0x0e),
                        // COM_STMT_EXECUTE (0x17), COM_STMT_SEND_LONG_DATA (0x18),
                        // COM_STMT_CLOSE (0x19), COM_STMT_RESET (0x1a),
                        // COM_SET_OPTION (0x1b), COM_STMT_FETCH (0x1c),
                        // COM_RESET_CONNECTION (0x1f).
                        0x01 | 0x09 | 0x0e | 0x17 | 0x18 | 0x19 | 0x1a | 0x1b | 0x1c | 0x1f => {
                            forward.put_slice(&frame);
                        }
                        // Block all remaining/unknown binary opcodes (e.g.,
                        // COM_BINLOG_DUMP 0x12, COM_TABLE_DUMP 0x13,
                        // COM_REGISTER_SLAVE 0x15, COM_BINLOG_DUMP_GTID 0x1e,
                        // COM_CLONE 0x21, COM_DELAYED_INSERT 0x10,
                        // COM_SUBSCRIBE_GROUP_REPLICATION_STREAM 0x22) whenever
                        // SQL policies or allowed_databases are active.
                        other => {
                            if self.policy.has_sql_policy()
                                || !self.policy.allowed_databases.is_empty()
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "mysql",
                                        "command",
                                    ])
                                    .inc();
                                tracing::warn!(
                                    listener = %self.policy.listener,
                                    protocol = "mysql",
                                    peer = %self.peer,
                                    user = %self.user,
                                    database = %self.database,
                                    opcode = other,
                                    "blocked non-allowlisted MySQL binary opcode by gateway policy"
                                );
                                let msg = format!(
                                    "MySQL binary opcode 0x{other:02x} blocked by gateway policy"
                                );
                                reply.put_slice(&mysql_err_packet(
                                    seq_id.wrapping_add(1),
                                    1142,
                                    b"42000",
                                    &msg,
                                ));
                                continue;
                            }
                            forward.put_slice(&frame);
                        }
                    }
                }
                MysqlPhase::TlsBypass => forward.put_slice(&frame),
            }
        }

        InspectAction {
            forward: forward.freeze(),
            reply_to_client: reply.freeze(),
            close: false,
            close_outcome: None,
        }
    }

    fn on_upstream(&mut self, mut data: &[u8]) -> InspectAction {
        if self.phase == MysqlPhase::TlsBypass {
            return InspectAction {
                forward: Bytes::copy_from_slice(data),
                ..Default::default()
            };
        }

        // Before the server's Initial Handshake Packet (v10) is forwarded to
        // the client, strip capability flags (SSL, compression, query
        // attributes) that would undermine active gateway policies.
        let mut greeting_forward = BytesMut::new();
        let buffering_greeting = !self.seen_server_greeting && self.policy.has_mysql_policy();
        let passthrough_forward = if buffering_greeting {
            None
        } else {
            Some(Bytes::copy_from_slice(data))
        };

        if self.upstream_skip > 0 {
            let take = self.upstream_skip.min(data.len());
            self.upstream_skip -= take;
            data = &data[take..];
        }
        self.upstream_buf.put_slice(data);

        while self.upstream_buf.len() >= 4 {
            let payload_len = (self.upstream_buf[0] as usize)
                | ((self.upstream_buf[1] as usize) << 8)
                | ((self.upstream_buf[2] as usize) << 16);
            let total = 4 + payload_len;
            if total > MAX_INSPECT_FRAME {
                let avail = self.upstream_buf.len();
                if !self.seen_server_greeting {
                    self.seen_server_greeting = true;
                    if buffering_greeting {
                        greeting_forward.put_slice(&self.upstream_buf.split());
                    } else {
                        self.upstream_buf.clear();
                    }
                } else {
                    self.upstream_buf.clear();
                }
                self.upstream_skip = total.saturating_sub(avail);
                break;
            }
            if self.upstream_buf.len() < total {
                break;
            }
            let mut frame = self.upstream_buf.split_to(total);
            if !self.seen_server_greeting {
                self.seen_server_greeting = true;
                if self.policy.has_mysql_policy() {
                    strip_mysql_server_greeting_caps(&mut frame);
                }
            }
            if buffering_greeting {
                greeting_forward.put_slice(&frame);
            }
            let first = frame.get(4).copied().unwrap_or(0);
            if self.phase == MysqlPhase::AuthWaitServer {
                if first == 0x00 {
                    self.phase = MysqlPhase::Authenticated;
                } else if first == 0xfe
                    || (first == 0x01 && !(payload_len == 2 && frame.get(5) == Some(&0x03)))
                {
                    // Server issued AuthSwitchRequest (0xfe) or AuthMoreData
                    // (0x01, excluding caching_sha2_password FAST_AUTH_SUCCESS
                    // `0x01 0x03` which is followed directly by OK_Packet).
                    self.phase = MysqlPhase::AuthWaitClient;
                }
            }
            if first == 0xff {
                self.metrics
                    .errors
                    .with_label_values(&[self.policy.listener.as_str(), "mysql"])
                    .inc();
            }
            if let Some(started) = self.pending_cmd_started.take() {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                if self.policy.slow_command_ms > 0 && elapsed_ms >= self.policy.slow_command_ms {
                    self.metrics
                        .slow_commands
                        .with_label_values(&[self.policy.listener.as_str(), "mysql"])
                        .inc();
                    tracing::warn!(
                        listener = %self.policy.listener,
                        protocol = "mysql",
                        peer = %self.peer,
                        user = %self.user,
                        database = %self.database,
                        elapsed_ms,
                        "slow MySQL query detected"
                    );
                }
            }
        }

        // If the greeting finished inside this chunk and trailing incomplete
        // bytes arrived after it, forward them so nothing stalls in `upstream_buf`.
        let forward = match passthrough_forward {
            Some(b) => b,
            None => {
                if self.seen_server_greeting && !self.upstream_buf.is_empty() {
                    greeting_forward.put_slice(&self.upstream_buf);
                }
                greeting_forward.freeze()
            }
        };

        InspectAction {
            forward,
            ..Default::default()
        }
    }
}

// ============================================================================
// Redis RESP2 / RESP3 Wire Protocol (Pipeline-Safe)
// ============================================================================

/// Explicit read-only Redis command allowlist used when `read_only = true` so
/// newly added, module, administrative, or write-capable commands (such as
/// `BITFIELD`, `GEORADIUS` with `STORE`, `ZREMRANGEBY*`, `ZRANGESTORE`,
/// `LINSERT`, `CLUSTER`, `CLIENT`, `PUBLISH`, `MONITOR`, `SYNC`, `RESTORE-ASKING`)
/// fail closed automatically.
fn is_redis_read_only(cmd: &str) -> bool {
    matches!(
        cmd,
        // Connection / auth / session / server introspection
        "PING"
            | "ECHO"
            | "QUIT"
            | "SELECT"
            | "AUTH"
            | "HELLO"
            | "RESET"
            | "READONLY"
            | "ROLE"
            | "TIME"
            | "INFO"
            | "DBSIZE"
            | "LASTSAVE"
            | "LOLWUT"
            | "COMMAND"
            // Pub/Sub receive & introspection (PUBLISH / SPUBLISH excluded)
            | "SUBSCRIBE"
            | "UNSUBSCRIBE"
            | "PSUBSCRIBE"
            | "PUNSUBSCRIBE"
            | "SSUBSCRIBE"
            | "SUNSUBSCRIBE"
            | "PUBSUB"
            // Transactions (each queued command is individually enforced)
            | "MULTI"
            | "EXEC"
            | "DISCARD"
            | "WATCH"
            | "UNWATCH"
            // Strings
            | "GET"
            | "MGET"
            | "STRLEN"
            | "GETRANGE"
            | "SUBSTR"
            | "GETBIT"
            | "BITCOUNT"
            | "BITPOS"
            | "BITFIELD_RO"
            | "LCS"
            // Generic key inspection
            | "EXISTS"
            | "TYPE"
            | "TTL"
            | "PTTL"
            | "EXPIRETIME"
            | "PEXPIRETIME"
            | "OBJECT"
            | "SCAN"
            | "RANDOMKEY"
            | "DUMP"
            | "KEYS"
            // Hashes
            | "HGET"
            | "HMGET"
            | "HGETALL"
            | "HEXISTS"
            | "HKEYS"
            | "HVALS"
            | "HLEN"
            | "HSTRLEN"
            | "HSCAN"
            | "HRANDFIELD"
            // Lists
            | "LRANGE"
            | "LINDEX"
            | "LLEN"
            | "LPOS"
            // Sets
            | "SMEMBERS"
            | "SISMEMBER"
            | "SMISMEMBER"
            | "SCARD"
            | "SRANDMEMBER"
            | "SINTER"
            | "SINTERCARD"
            | "SUNION"
            | "SDIFF"
            | "SSCAN"
            // Sorted sets
            | "ZRANGE"
            | "ZREVRANGE"
            | "ZRANGEBYSCORE"
            | "ZREVRANGEBYSCORE"
            | "ZRANGEBYLEX"
            | "ZREVRANGEBYLEX"
            | "ZCARD"
            | "ZCOUNT"
            | "ZLEXCOUNT"
            | "ZSCORE"
            | "ZMSCORE"
            | "ZRANK"
            | "ZREVRANK"
            | "ZSCAN"
            | "ZRANDMEMBER"
            | "ZINTER"
            | "ZINTERCARD"
            | "ZUNION"
            | "ZDIFF"
            // HyperLogLog
            | "PFCOUNT"
            // Streams
            | "XLEN"
            | "XRANGE"
            | "XREVRANGE"
            | "XREAD"
            | "XINFO"
            | "XPENDING"
            // Geo (strictly read-only variants; GEORADIUS/GEORADIUSBYMEMBER excluded)
            | "GEOPOS"
            | "GEODIST"
            | "GEOHASH"
            | "GEOSEARCH"
            | "GEORADIUS_RO"
            | "GEORADIUSBYMEMBER_RO"
            // Read-only scripting & sorting
            | "EVAL_RO"
            | "EVALSHA_RO"
            | "FCALL_RO"
            | "SORT_RO"
    )
}

fn redis_cmd_bucket(cmd: &str) -> &'static str {
    match cmd {
        "GET" | "MGET" | "HGET" | "HGETALL" | "HMGET" | "LRANGE" | "SMEMBERS" | "ZRANGE"
        | "EXISTS" | "TTL" | "PTTL" | "TYPE" | "SCAN" | "HSCAN" | "SSCAN" | "ZSCAN" => "read",
        "SET" | "MSET" | "SETEX" | "PSETEX" | "SETNX" | "HSET" | "HMSET" | "LPUSH" | "RPUSH"
        | "SADD" | "ZADD" | "INCR" | "DECR" | "EXPIRE" | "PEXPIRE" | "XADD" => "write",
        "DEL" | "UNLINK" | "HDEL" | "SREM" | "ZREM" | "LPOP" | "RPOP" => "del",
        "AUTH" | "HELLO" | "ACL" => "auth",
        "PING" | "ECHO" | "QUIT" | "SELECT" | "CLIENT" => "session",
        "EVAL" | "EVALSHA" | "FCALL" | "SCRIPT" => "script",
        "FLUSHALL" | "FLUSHDB" | "CONFIG" | "SHUTDOWN" | "DEBUG" | "INFO" | "KEYS" | "MONITOR" => {
            "admin"
        }
        _ => "other",
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

#[inline]
fn is_redis_inline_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse the first token of a Redis inline command using Redis's exact
/// byte-level `sdssplitargs()` quoting and escape rules (`\xHH`, `\n\r\t\b\a`,
/// `\<char>`, `"..."`, `'...'`). Operates directly on raw bytes so non-UTF-8
/// binary arguments later on the line never collapse the command token.
///
/// Parse one Redis inline token starting at `*pos`, matching Redis's
/// `sdssplitargs` double-quoted (`\"`, `\xHH`, `\n`..) and single-quoted rules.
fn parse_redis_inline_token(trimmed: &[u8], pos: &mut usize) -> Result<Option<String>, ()> {
    let mut i = *pos;
    while i < trimmed.len() && is_redis_inline_space(trimmed[i]) {
        i += 1;
    }
    if i >= trimmed.len() {
        *pos = i;
        return Ok(None);
    }

    let mut token = Vec::new();
    let mut inq = false;
    let mut insq = false;

    while i < trimmed.len() {
        let b = trimmed[i];
        if inq {
            if b == b'\\' {
                if i + 3 < trimmed.len()
                    && trimmed[i + 1] == b'x'
                    && let (Some(hi), Some(lo)) =
                        (hex_nibble(trimmed[i + 2]), hex_nibble(trimmed[i + 3]))
                {
                    token.push((hi << 4) | lo);
                    i += 4;
                    continue;
                }
                if i + 1 >= trimmed.len() {
                    return Err(());
                }
                let esc = match trimmed[i + 1] {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 0x08,
                    b'a' => 0x07,
                    other => other,
                };
                token.push(esc);
                i += 2;
            } else if b == b'"' {
                // Redis `sdssplitargs` rejects non-whitespace immediately after closing `"`.
                if i + 1 < trimmed.len() && !is_redis_inline_space(trimmed[i + 1]) {
                    return Err(());
                }
                inq = false;
                i += 1;
                break;
            } else {
                token.push(b);
                i += 1;
            }
        } else if insq {
            if b == b'\\' && i + 1 < trimmed.len() && trimmed[i + 1] == b'\'' {
                token.push(b'\'');
                i += 2;
            } else if b == b'\'' {
                if i + 1 < trimmed.len() && !is_redis_inline_space(trimmed[i + 1]) {
                    return Err(());
                }
                insq = false;
                i += 1;
                break;
            } else {
                token.push(b);
                i += 1;
            }
        } else if is_redis_inline_space(b) {
            break;
        } else if b == b'"' {
            inq = true;
            i += 1;
        } else if b == b'\'' {
            insq = true;
            i += 1;
        } else {
            token.push(b);
            i += 1;
        }
    }

    if inq || insq {
        return Err(());
    }
    *pos = i;
    Ok(Some(String::from_utf8_lossy(&token).to_ascii_uppercase()))
}

/// Returns `Ok(None)` only for whitespace-only lines (ignored by Redis),
/// `Ok(Some((UPPERCASE_CMD, optional_uppercase_subcmd)))` for a valid command,
/// or `Err(())` for malformed inline quoting or embedded NUL bytes.
fn parse_redis_inline_cmd(trimmed: &[u8]) -> Result<Option<(String, Option<String>)>, ()> {
    // Redis passes inline lines to C `sdssplitargs(const char *)`, which stops
    // at the first raw NUL byte (`0x00`). Reject any inline command carrying a
    // raw NUL byte so `FLUSHALL\x00\r\n` or `\x00CMD\r\n` cannot smuggle
    // commands or desync pipelined reply counts.
    if trimmed.contains(&0) {
        return Err(());
    }
    let mut pos = 0;
    let Some(cmd) = parse_redis_inline_token(trimmed, &mut pos)? else {
        return Ok(None);
    };
    let subcmd = parse_redis_inline_token(trimmed, &mut pos)?;
    Ok(Some((cmd, subcmd)))
}

/// Incremental cursor so `RedisInspector::on_client` parses both inline and
/// multibulk RESP2 client commands in strict O(N) total time even under
/// 1-byte-at-a-time trickle framing (no O(N²) re-scanning or repeated `String`
/// allocations).
#[derive(Debug)]
enum RedisClientScan {
    Inline {
        scanned: usize,
    },
    Multibulk {
        pos: usize,
        parsed_args: usize,
        total_args: usize,
        /// If a bulk header `$N\r\n` has already been validated, stores
        /// `(data_start, frame_end)` so subsequent chunks check `buf.len()` in O(1).
        pending_bulk: Option<(usize, usize)>,
        cmd_span: Option<(usize, usize)>,
        subcmd_span: Option<(usize, usize)>,
    },
}

/// Incrementally parse one complete RESP2 client command (multibulk `*N\r\n...`
/// or inline `CMD arg\r\n`) from `buf`, advancing `scan` monotonically.
/// Returns `Ok(Some((total_bytes, Some((uppercase_cmd, optional_subcmd)))))`,
/// `Ok(Some((total_bytes, None)))` for a blank inline line or empty multibulk,
/// `Ok(None)` if incomplete, or `Err(())` if malformed / oversized.
#[allow(clippy::type_complexity)]
fn parse_redis_command_incremental(
    buf: &[u8],
    scan: &mut Option<RedisClientScan>,
) -> Result<Option<(usize, Option<(String, Option<String>)>)>, ()> {
    if buf.is_empty() {
        return Ok(None);
    }

    if scan.is_none() {
        if buf[0] != b'*' {
            *scan = Some(RedisClientScan::Inline { scanned: 0 });
        } else {
            let Some(first_crlf) = find_crlf(buf) else {
                return if buf.len() > 64 { Err(()) } else { Ok(None) };
            };
            let count_str = std::str::from_utf8(&buf[1..first_crlf]).map_err(|_| ())?;
            let count: i64 = count_str.parse().map_err(|_| ())?;
            if count <= 0 {
                return Ok(Some((first_crlf + 2, None)));
            }
            let count = count as usize;
            if count > 100_000 {
                return Err(());
            }
            *scan = Some(RedisClientScan::Multibulk {
                pos: first_crlf + 2,
                parsed_args: 0,
                total_args: count,
                pending_bulk: None,
                cmd_span: None,
                subcmd_span: None,
            });
        }
    }

    let res = match scan.as_mut() {
        Some(RedisClientScan::Inline { scanned }) => {
            if let Some(rel_nl) = buf[*scanned..].iter().position(|&b| b == b'\n') {
                let nl = *scanned + rel_nl;
                if nl + 1 > MAX_INSPECT_FRAME {
                    Err(())
                } else {
                    let line = &buf[..nl];
                    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
                    parse_redis_inline_cmd(trimmed).map(|cmd| Some((nl + 1, cmd)))
                }
            } else {
                *scanned = buf.len();
                if buf.len() > MAX_INSPECT_FRAME {
                    Err(())
                } else {
                    Ok(None)
                }
            }
        }
        Some(RedisClientScan::Multibulk {
            pos,
            parsed_args,
            total_args,
            pending_bulk,
            cmd_span,
            subcmd_span,
        }) => (|| {
            while *parsed_args < *total_args {
                if let Some((data_start, end)) = *pending_bulk {
                    if buf.len() < end {
                        return Ok(None);
                    }
                    if &buf[end - 2..end] != b"\r\n" {
                        return Err(());
                    }
                    let data_end = end - 2;
                    if *parsed_args == 0 {
                        *cmd_span = Some((data_start, data_end));
                    } else if *parsed_args == 1 {
                        *subcmd_span = Some((data_start, data_end));
                    }
                    *pos = end;
                    *parsed_args += 1;
                    *pending_bulk = None;
                    continue;
                }

                if *pos >= buf.len() {
                    return Ok(None);
                }
                if buf[*pos] != b'$' {
                    return Err(());
                }
                let Some(rel_crlf) = find_crlf(&buf[*pos..]) else {
                    return if buf.len() - *pos > 64 {
                        Err(())
                    } else {
                        Ok(None)
                    };
                };
                let len_str =
                    std::str::from_utf8(&buf[*pos + 1..*pos + rel_crlf]).map_err(|_| ())?;
                let bulk_len: i64 = len_str.parse().map_err(|_| ())?;
                let data_start = *pos + rel_crlf + 2;
                if bulk_len < 0 {
                    *pos = data_start;
                    *parsed_args += 1;
                    continue;
                }
                let bulk_len = bulk_len as usize;
                let end = data_start.saturating_add(bulk_len).saturating_add(2);
                if end > MAX_INSPECT_FRAME {
                    return Err(());
                }
                if buf.len() < end {
                    *pending_bulk = Some((data_start, end));
                    return Ok(None);
                }
                if &buf[end - 2..end] != b"\r\n" {
                    return Err(());
                }
                let data_end = end - 2;
                if *parsed_args == 0 {
                    *cmd_span = Some((data_start, data_end));
                } else if *parsed_args == 1 {
                    *subcmd_span = Some((data_start, data_end));
                }
                *pos = end;
                *parsed_args += 1;
            }
            let frame_len = *pos;
            let cmd = cmd_span
                .map(|(s, e)| String::from_utf8_lossy(&buf[s..e]).to_ascii_uppercase())
                .unwrap_or_default();
            let subcmd =
                subcmd_span.map(|(s, e)| String::from_utf8_lossy(&buf[s..e]).to_ascii_uppercase());
            Ok(Some((frame_len, Some((cmd, subcmd)))))
        })(),
        None => unreachable!(),
    };
    if res.is_err() || matches!(res, Ok(Some(_))) {
        *scan = None;
    }
    res
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RespContainer {
    /// RESP2/RESP3 aggregate (`*`, `~`, `>`, `%`) expecting `remaining` items.
    Aggregate { remaining: usize },
    /// RESP3 attribute prefix (`|N\r\n`): `attr_remaining` key/val items
    /// precede the single wrapped reply.
    Attribute { attr_remaining: usize },
}

#[derive(Debug, PartialEq, Eq)]
enum RedisReplyStep {
    /// Top-level reply finished.
    Complete { is_err: bool, is_push: bool },
    /// Consumed a header/element; more elements remain for the current reply.
    Progress,
    /// More upstream bytes are needed.
    NeedMore,
}

/// Streaming O(N)-time, O(1)-memory RESP2/RESP3 server-reply framer.
///
/// Forwards every header line and bulk payload immediately without buffering
/// full arrays/maps or re-scanning already-seen prefixes on partial TCP reads.
#[derive(Debug, Default)]
struct RedisReplyFramer {
    stack: Vec<RespContainer>,
    /// Remaining bytes (payload + trailing `\r\n`) of an active bulk string
    /// (`$`, `!`, `=`) streamed directly through without buffering.
    skip: usize,
    /// True while a bulk string payload is in flight.
    in_bulk: bool,
    /// True after consuming at least one header of the current top-level reply.
    in_reply: bool,
    /// Top-level reply error (`-` / `!`) and push (`>`) classification.
    top_is_err: bool,
    top_is_push: bool,
}

impl RedisReplyFramer {
    const MAX_DEPTH: usize = 16;

    fn is_idle(&self) -> bool {
        !self.in_reply && !self.in_bulk && self.stack.is_empty()
    }

    fn complete_one(&mut self) -> Option<(bool, bool)> {
        loop {
            match self.stack.last_mut() {
                None => {
                    self.in_reply = false;
                    let res = (self.top_is_err, self.top_is_push);
                    self.top_is_err = false;
                    self.top_is_push = false;
                    return Some(res);
                }
                Some(RespContainer::Aggregate { remaining }) => {
                    *remaining -= 1;
                    if *remaining == 0 {
                        self.stack.pop();
                        continue;
                    }
                    return None;
                }
                Some(RespContainer::Attribute { attr_remaining }) => {
                    *attr_remaining -= 1;
                    if *attr_remaining == 0 {
                        // Attribute key/value pairs are done; the wrapped
                        // reply follows immediately at the enclosing level.
                        self.stack.pop();
                    }
                    return None;
                }
            }
        }
    }

    /// Consume up to `self.skip` bytes of an in-flight bulk payload straight
    /// from `data` into `forward`, validating the trailing `\r\n`.
    /// Returns `(consumed_bytes, optional_completed_top_level_reply)`.
    #[allow(clippy::type_complexity)]
    fn consume_bulk_bytes(
        &mut self,
        data: &[u8],
        forward: &mut BytesMut,
    ) -> Result<(usize, Option<(bool, bool)>), ()> {
        if !self.in_bulk {
            return Ok((0, None));
        }
        let take = self.skip.min(data.len());
        if take > 0 {
            let new_skip = self.skip - take;
            if new_skip <= 1 {
                if self.skip >= 2 && new_skip <= 1 {
                    let cr_idx = take - (2 - new_skip);
                    if data[cr_idx] != b'\r' {
                        return Err(());
                    }
                }
                if new_skip == 0 && data[take - 1] != b'\n' {
                    return Err(());
                }
            }
            forward.put_slice(&data[..take]);
            self.skip = new_skip;
        }
        if self.skip == 0 {
            self.in_bulk = false;
            return Ok((take, self.complete_one()));
        }
        Ok((take, None))
    }

    /// Advance the framer by one RESP header/element from `buf`, immediately
    /// moving consumed bytes to `forward`.
    fn step(&mut self, buf: &mut BytesMut, forward: &mut BytesMut) -> Result<RedisReplyStep, ()> {
        if self.in_bulk {
            let (consumed, done) = self.consume_bulk_bytes(buf, forward)?;
            if consumed > 0 {
                let _ = buf.split_to(consumed);
            }
            return Ok(match done {
                Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                None if self.in_bulk => RedisReplyStep::NeedMore,
                None => RedisReplyStep::Progress,
            });
        }

        if buf.is_empty() {
            return Ok(RedisReplyStep::NeedMore);
        }

        let prefix = buf[0];
        let at_top = self.stack.is_empty();
        match prefix {
            // Simple line replies: +OK, -ERR, :123, _ (null), #t/#f, ,1.23, (bignum
            b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => {
                let Some(crlf) = find_crlf(buf) else {
                    return if buf.len() > MAX_INSPECT_FRAME {
                        Err(())
                    } else {
                        Ok(RedisReplyStep::NeedMore)
                    };
                };
                if at_top {
                    self.top_is_err = prefix == b'-';
                    self.top_is_push = false;
                }
                self.in_reply = true;
                let line = buf.split_to(crlf + 2);
                forward.put_slice(&line);
                Ok(match self.complete_one() {
                    Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                    None => RedisReplyStep::Progress,
                })
            }
            // Bulk strings ($), blob errors (!), verbatim strings (=)
            b'$' | b'!' | b'=' => {
                let Some(crlf) = find_crlf(buf) else {
                    return if buf.len() > 64 {
                        Err(())
                    } else {
                        Ok(RedisReplyStep::NeedMore)
                    };
                };
                let len_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
                let n: i64 = len_str.parse().map_err(|_| ())?;
                if at_top {
                    self.top_is_err = prefix == b'!';
                    self.top_is_push = false;
                }
                self.in_reply = true;
                let header = buf.split_to(crlf + 2);
                forward.put_slice(&header);
                if n < 0 {
                    return Ok(match self.complete_one() {
                        Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                        None => RedisReplyStep::Progress,
                    });
                }
                let payload_and_crlf = usize::try_from(n)
                    .ok()
                    .and_then(|v| v.checked_add(2))
                    .ok_or(())?;
                self.skip = payload_and_crlf;
                self.in_bulk = true;
                let (consumed, done) = self.consume_bulk_bytes(buf, forward)?;
                if consumed > 0 {
                    let _ = buf.split_to(consumed);
                }
                Ok(match done {
                    Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                    None if self.in_bulk => RedisReplyStep::NeedMore,
                    None => RedisReplyStep::Progress,
                })
            }
            // RESP3 attribute prefix (`|N\r\n` + 2*N key/val elements + wrapped reply).
            b'|' => {
                let Some(crlf) = find_crlf(buf) else {
                    return if buf.len() > 64 {
                        Err(())
                    } else {
                        Ok(RedisReplyStep::NeedMore)
                    };
                };
                let count_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
                let count: i64 = count_str.parse().map_err(|_| ())?;
                if count < 0 {
                    return Err(());
                }
                let items = usize::try_from(count)
                    .ok()
                    .and_then(|v| v.checked_mul(2))
                    .ok_or(())?;
                if items > 0 && self.stack.len() >= Self::MAX_DEPTH {
                    return Err(());
                }
                self.in_reply = true;
                let header = buf.split_to(crlf + 2);
                forward.put_slice(&header);
                if items > 0 {
                    self.stack.push(RespContainer::Attribute {
                        attr_remaining: items,
                    });
                }
                Ok(RedisReplyStep::Progress)
            }
            // Aggregate replies: arrays (*), sets (~), pushes (>), maps (% = 2*N)
            b'*' | b'~' | b'>' | b'%' => {
                let Some(crlf) = find_crlf(buf) else {
                    return if buf.len() > 64 {
                        Err(())
                    } else {
                        Ok(RedisReplyStep::NeedMore)
                    };
                };
                let count_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
                let count: i64 = count_str.parse().map_err(|_| ())?;
                if at_top {
                    self.top_is_err = false;
                    self.top_is_push = prefix == b'>';
                }
                self.in_reply = true;
                if count <= 0 {
                    let header = buf.split_to(crlf + 2);
                    forward.put_slice(&header);
                    return Ok(match self.complete_one() {
                        Some((is_err, is_push)) => RedisReplyStep::Complete { is_err, is_push },
                        None => RedisReplyStep::Progress,
                    });
                }
                let count_u = usize::try_from(count).map_err(|_| ())?;
                let items = if prefix == b'%' {
                    count_u.checked_mul(2).ok_or(())?
                } else {
                    count_u
                };
                if self.stack.len() >= Self::MAX_DEPTH {
                    return Err(());
                }
                let header = buf.split_to(crlf + 2);
                forward.put_slice(&header);
                self.stack
                    .push(RespContainer::Aggregate { remaining: items });
                Ok(RedisReplyStep::Progress)
            }
            _ => Err(()),
        }
    }
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum RedisReplyParse {
    Complete {
        len: usize,
        is_err: bool,
        is_push: bool,
    },
    Incomplete,
}

#[cfg(test)]
fn parse_redis_reply(buf: &[u8], _depth: usize) -> Result<RedisReplyParse, ()> {
    let mut framer = RedisReplyFramer::default();
    let mut input = BytesMut::from(buf);
    let mut out = BytesMut::new();
    loop {
        match framer.step(&mut input, &mut out)? {
            RedisReplyStep::Complete { is_err, is_push } => {
                return Ok(RedisReplyParse::Complete {
                    len: out.len(),
                    is_err,
                    is_push,
                });
            }
            RedisReplyStep::Progress => continue,
            RedisReplyStep::NeedMore => return Ok(RedisReplyParse::Incomplete),
        }
    }
}

enum RedisReplySlot {
    Upstream {
        started: Instant,
        is_auth: bool,
    },
    Synthetic(Bytes),
    /// Marker queued when a client transitions to unframed streaming/variable-reply
    /// mode (Pub/Sub, MONITOR, SYNC/PSYNC, CLIENT REPLY) while earlier upstream
    /// replies (such as pipelined AUTH attempts) are still pending. `on_upstream`
    /// keeps framing until every prior slot is accounted for, then enters unframed mode.
    EnterUnframed,
}

struct RedisInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    client_buf: BytesMut,
    client_scan: Option<RedisClientScan>,
    upstream_buf: BytesMut,
    reply_framer: RedisReplyFramer,
    reply_queue: VecDeque<RedisReplySlot>,
    auth_failures: u32,
    pending_auth_cmds: u32,
    /// True while inside a client-side `MULTI` transaction (cleared on `EXEC`,
    /// `DISCARD`, or `RESET`). Prevents queueing `AUTH`/`HELLO` inside `MULTI`
    /// where Redis replies `+QUEUED` and wraps `-WRONGPASS` inside `EXEC`'s array.
    in_multi: bool,
    /// Only used when NO Redis security policy is configured.
    passthrough: bool,
    /// True on the client side as soon as any streaming/variable-reply command
    /// (Pub/Sub, MONITOR, SYNC/PSYNC, CLIENT REPLY) has been forwarded under
    /// active policy, preventing any subsequent `AUTH`/`HELLO` brute-forcing.
    client_entered_unframed: bool,
    /// True on the upstream side once all pending replies prior to entering
    /// unframed mode have been parsed and accounted for.
    upstream_unframed: bool,
}

impl RedisInspector {
    fn new(
        peer: SocketAddr,
        policy: Arc<CompiledProtocolPolicy>,
        metrics: ProtocolMetrics,
    ) -> Self {
        Self {
            peer,
            policy,
            metrics,
            client_buf: BytesMut::new(),
            client_scan: None,
            upstream_buf: BytesMut::new(),
            reply_framer: RedisReplyFramer::default(),
            reply_queue: VecDeque::new(),
            auth_failures: 0,
            pending_auth_cmds: 0,
            in_multi: false,
            passthrough: false,
            client_entered_unframed: false,
            upstream_unframed: false,
        }
    }

    fn flush_ready_slots(&mut self, forward: &mut BytesMut) {
        while let Some(front) = self.reply_queue.front() {
            match front {
                RedisReplySlot::Synthetic(_) => {
                    if let Some(RedisReplySlot::Synthetic(err)) = self.reply_queue.pop_front() {
                        forward.put_slice(&err);
                    }
                }
                RedisReplySlot::EnterUnframed => {
                    self.reply_queue.pop_front();
                    self.upstream_unframed = true;
                    if !self.upstream_buf.is_empty() {
                        forward.put_slice(&self.upstream_buf.split());
                    }
                    while let Some(slot) = self.reply_queue.pop_front() {
                        if let RedisReplySlot::Synthetic(err) = slot {
                            forward.put_slice(&err);
                        }
                    }
                    break;
                }
                RedisReplySlot::Upstream { .. } => break,
            }
        }
    }

    fn record_upstream_reply(&mut self, is_err: bool) -> bool {
        if is_err {
            self.metrics
                .errors
                .with_label_values(&[self.policy.listener.as_str(), "redis"])
                .inc();
        }
        if let Some(RedisReplySlot::Upstream { started, is_auth }) = self.reply_queue.pop_front() {
            if is_auth {
                self.pending_auth_cmds = self.pending_auth_cmds.saturating_sub(1);
            }
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if self.policy.slow_command_ms > 0 && elapsed_ms >= self.policy.slow_command_ms {
                self.metrics
                    .slow_commands
                    .with_label_values(&[self.policy.listener.as_str(), "redis"])
                    .inc();
                tracing::warn!(
                    listener = %self.policy.listener,
                    protocol = "redis",
                    peer = %self.peer,
                    elapsed_ms,
                    "slow Redis command detected"
                );
            }
            if is_auth && is_err && self.policy.max_auth_failures > 0 {
                self.auth_failures = self.auth_failures.saturating_add(1);
                if self.auth_failures >= self.policy.max_auth_failures {
                    self.metrics
                        .blocked
                        .with_label_values(&[
                            self.policy.listener.as_str(),
                            "redis",
                            "auth_failures",
                        ])
                        .inc();
                    tracing::warn!(
                        listener = %self.policy.listener,
                        protocol = "redis",
                        peer = %self.peer,
                        failures = self.auth_failures,
                        "closing Redis session after excessive AUTH failures"
                    );
                    return true;
                }
            }
        }
        false
    }
}

impl ProtocolInspector for RedisInspector {
    fn is_passthrough(&self) -> bool {
        !self.policy.has_redis_policy()
            && self.passthrough
            && self.reply_queue.is_empty()
            && self.client_buf.is_empty()
            && self.upstream_buf.is_empty()
    }

    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        if self.passthrough && !self.policy.has_redis_policy() {
            return InspectAction {
                forward: Bytes::copy_from_slice(data),
                ..Default::default()
            };
        }
        self.client_buf.put_slice(data);
        let mut forward = BytesMut::with_capacity(data.len());
        let mut reply = BytesMut::new();

        loop {
            match parse_redis_command_incremental(&self.client_buf, &mut self.client_scan) {
                Ok(Some((frame_len, maybe_cmd))) => {
                    let frame = self.client_buf.split_to(frame_len);
                    let Some((cmd, subcmd)) = maybe_cmd else {
                        forward.put_slice(&frame);
                        continue;
                    };
                    if self.policy.redis_cmd_blocked(&cmd) {
                        self.metrics
                            .blocked
                            .with_label_values(&[self.policy.listener.as_str(), "redis", "command"])
                            .inc();
                        tracing::warn!(
                            listener = %self.policy.listener,
                            protocol = "redis",
                            peer = %self.peer,
                            command = %cmd,
                            "blocked Redis command by gateway policy"
                        );
                        let err = Bytes::from(format!(
                            "-ERR command '{cmd}' blocked by gateway policy\r\n"
                        ));
                        // Preserve exact pipeline reply ordering: emit immediately
                        // when in unframed pubsub mode or when no upstream replies
                        // are still pending ahead of it.
                        if self.upstream_unframed || self.reply_queue.is_empty() {
                            reply.put_slice(&err);
                        } else if self.reply_queue.len() < MAX_PENDING_TIMESTAMPS {
                            self.reply_queue.push_back(RedisReplySlot::Synthetic(err));
                        } else {
                            // Never silently drop a synthetic reply (which would desync
                            // the client pipeline); close cleanly instead.
                            reply.put_slice(b"-ERR pipeline depth limit exceeded\r\n");
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    } else {
                        let is_auth = matches!(cmd.as_str(), "AUTH" | "HELLO");
                        if is_auth && self.policy.max_auth_failures > 0 {
                            // Never allow AUTH/HELLO after entering streaming/variable-reply
                            // mode, inside a MULTI transaction (where +QUEUED/EXEC masks
                            // -WRONGPASS), or pipelined beyond the remaining lockout budget.
                            if self.client_entered_unframed {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "redis",
                                        "auth_after_pubsub",
                                    ])
                                    .inc();
                                reply.put_slice(
                                    b"-ERR AUTH/HELLO not allowed after entering streaming mode\r\n",
                                );
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            if self.in_multi {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "redis",
                                        "auth_in_multi",
                                    ])
                                    .inc();
                                reply.put_slice(
                                    b"-ERR AUTH/HELLO not allowed inside MULTI transaction\r\n",
                                );
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                            if self.auth_failures.saturating_add(self.pending_auth_cmds)
                                >= self.policy.max_auth_failures
                            {
                                self.metrics
                                    .blocked
                                    .with_label_values(&[
                                        self.policy.listener.as_str(),
                                        "redis",
                                        "auth_failures",
                                    ])
                                    .inc();
                                reply
                                    .put_slice(b"-ERR too many concurrent AUTH/HELLO attempts\r\n");
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                        }
                        match cmd.as_str() {
                            "MULTI" => self.in_multi = true,
                            "EXEC" | "DISCARD" | "RESET" => self.in_multi = false,
                            _ => {}
                        }
                        let bucket = redis_cmd_bucket(&cmd);
                        self.metrics
                            .commands
                            .with_label_values(&[self.policy.listener.as_str(), "redis", bucket])
                            .inc();
                        // Pub/Sub (including multi-reply *UNSUBSCRIBE), MONITOR,
                        // SYNC/PSYNC, and CLIENT REPLY OFF/SKIP break strict 1:1
                        // command-to-reply framing. When any Redis policy is active,
                        // NEVER disable client-side command enforcement and NEVER
                        // discard pending upstream replies (such as pipelined AUTH):
                        // queue an EnterUnframed barrier until earlier slots drain.
                        let enters_unframed = matches!(
                            cmd.as_str(),
                            "SUBSCRIBE"
                                | "PSUBSCRIBE"
                                | "SSUBSCRIBE"
                                | "UNSUBSCRIBE"
                                | "PUNSUBSCRIBE"
                                | "SUNSUBSCRIBE"
                                | "MONITOR"
                                | "SYNC"
                                | "PSYNC"
                        ) || (cmd == "CLIENT"
                            && subcmd.as_deref() == Some("REPLY"));
                        if enters_unframed {
                            if self.policy.has_redis_policy() {
                                self.client_entered_unframed = true;
                                if !self.upstream_unframed {
                                    if self.reply_queue.is_empty() && self.reply_framer.is_idle() {
                                        self.upstream_unframed = true;
                                    } else if self.reply_queue.len() < MAX_PENDING_TIMESTAMPS {
                                        if !matches!(
                                            self.reply_queue.back(),
                                            Some(RedisReplySlot::EnterUnframed)
                                        ) {
                                            self.reply_queue
                                                .push_back(RedisReplySlot::EnterUnframed);
                                        }
                                    } else {
                                        reply.put_slice(b"-ERR pipeline depth limit exceeded\r\n");
                                        return InspectAction {
                                            forward: forward.freeze(),
                                            reply_to_client: reply.freeze(),
                                            close: true,
                                            close_outcome: Some("protocol_blocked"),
                                        };
                                    }
                                }
                            } else {
                                self.passthrough = true;
                            }
                        } else if !self.client_entered_unframed {
                            if self.reply_queue.len() < MAX_PENDING_TIMESTAMPS {
                                if is_auth {
                                    self.pending_auth_cmds =
                                        self.pending_auth_cmds.saturating_add(1);
                                }
                                self.reply_queue.push_back(RedisReplySlot::Upstream {
                                    started: Instant::now(),
                                    is_auth,
                                });
                            } else {
                                reply.put_slice(b"-ERR pipeline depth limit exceeded\r\n");
                                return InspectAction {
                                    forward: forward.freeze(),
                                    reply_to_client: reply.freeze(),
                                    close: true,
                                    close_outcome: Some("protocol_blocked"),
                                };
                            }
                        }
                        forward.put_slice(&frame);
                    }
                }
                Ok(None) => break,
                Err(()) => {
                    // When any Redis policy is active, NEVER fail open into
                    // passthrough on malformed/oversized client frames (a client
                    // could otherwise send `*bad\r\n` to disable inspection).
                    if self.policy.has_redis_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "redis",
                                "bad_frame",
                            ])
                            .inc();
                        reply.put_slice(
                            b"-ERR malformed or oversized Redis frame rejected by gateway policy\r\n",
                        );
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: reply.freeze(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    self.passthrough = true;
                    forward.put_slice(&self.client_buf.split());
                    break;
                }
            }
        }

        InspectAction {
            forward: forward.freeze(),
            reply_to_client: reply.freeze(),
            close: false,
            close_outcome: None,
        }
    }

    fn on_upstream(&mut self, mut data: &[u8]) -> InspectAction {
        if self.passthrough || self.upstream_unframed {
            let mut forward = BytesMut::with_capacity(data.len() + self.upstream_buf.len());
            if !self.upstream_buf.is_empty() {
                forward.put_slice(&self.upstream_buf.split());
            }
            while let Some(slot) = self.reply_queue.pop_front() {
                if let RedisReplySlot::Synthetic(err) = slot {
                    forward.put_slice(&err);
                }
            }
            forward.put_slice(data);
            return InspectAction {
                forward: forward.freeze(),
                ..Default::default()
            };
        }
        let mut forward = BytesMut::with_capacity(data.len());
        let mut close = false;
        let mut close_outcome = None;

        // Fast path: stream an in-flight bulk payload straight from `data`
        // without copying through `self.upstream_buf`.
        if self.reply_framer.in_bulk {
            match self.reply_framer.consume_bulk_bytes(data, &mut forward) {
                Ok((consumed, done)) => {
                    data = &data[consumed..];
                    if let Some((is_err, is_push)) = done {
                        if !is_push && self.record_upstream_reply(is_err) {
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: Bytes::new(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                        self.flush_ready_slots(&mut forward);
                        if self.upstream_unframed {
                            forward.put_slice(data);
                            return InspectAction {
                                forward: forward.freeze(),
                                reply_to_client: Bytes::new(),
                                close: false,
                                close_outcome: None,
                            };
                        }
                    }
                    if self.reply_framer.in_bulk {
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: Bytes::new(),
                            close: false,
                            close_outcome: None,
                        };
                    }
                }
                Err(()) => {
                    if self.policy.has_redis_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "redis",
                                "bad_upstream_frame",
                            ])
                            .inc();
                        return InspectAction {
                            forward: forward.freeze(),
                            reply_to_client: Bytes::new(),
                            close: true,
                            close_outcome: Some("protocol_blocked"),
                        };
                    }
                    self.passthrough = true;
                    forward.put_slice(data);
                    return InspectAction {
                        forward: forward.freeze(),
                        reply_to_client: Bytes::new(),
                        close: false,
                        close_outcome: None,
                    };
                }
            }
        }

        self.upstream_buf.put_slice(data);

        // Drain any synthetic replies or EnterUnframed marker sitting at the head
        // ONLY at a clean top-level reply boundary.
        if self.reply_framer.is_idle() {
            self.flush_ready_slots(&mut forward);
            if self.upstream_unframed {
                return InspectAction {
                    forward: forward.freeze(),
                    reply_to_client: Bytes::new(),
                    close: false,
                    close_outcome: None,
                };
            }
        }

        while !self.upstream_unframed {
            match self.reply_framer.step(&mut self.upstream_buf, &mut forward) {
                Ok(RedisReplyStep::Complete { is_err, is_push }) => {
                    if !is_push && self.record_upstream_reply(is_err) {
                        close = true;
                        close_outcome = Some("protocol_blocked");
                        break;
                    }
                    self.flush_ready_slots(&mut forward);
                }
                Ok(RedisReplyStep::Progress) => continue,
                Ok(RedisReplyStep::NeedMore) => break,
                Err(()) => {
                    // When any Redis policy is active, NEVER drop out of client
                    // inspection on malformed or unframed upstream replies (e.g.
                    // RESP3 streamed aggregates or excessive nesting); fail closed!
                    if self.policy.has_redis_policy() {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "redis",
                                "bad_upstream_frame",
                            ])
                            .inc();
                        close = true;
                        close_outcome = Some("protocol_blocked");
                        break;
                    }
                    self.passthrough = true;
                    forward.put_slice(&self.upstream_buf.split());
                    while let Some(slot) = self.reply_queue.pop_front() {
                        if let RedisReplySlot::Synthetic(err) = slot {
                            forward.put_slice(&err);
                        }
                    }
                    break;
                }
            }
        }

        InspectAction {
            forward: forward.freeze(),
            reply_to_client: Bytes::new(),
            close,
            close_outcome,
        }
    }
}

// ============================================================================
// SSH Wire Protocol (RFC 4253 §4.2 Banner Inspection & Tarpit)
// ============================================================================

const SSH_MAX_BANNER_BYTES: usize = 255;

async fn pre_connect_ssh<S>(
    client: &mut S,
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
) -> anyhow::Result<PreConnectOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw = Vec::with_capacity(64);
    let read_res = tokio::time::timeout(policy.ssh_banner_timeout, async {
        let mut byte = [0u8; 1];
        while raw.len() < SSH_MAX_BANNER_BYTES {
            let n = client.read(&mut byte).await?;
            if n == 0 {
                return Ok::<bool, std::io::Error>(false);
            }
            raw.push(byte[0]);
            if byte[0] == b'\n' {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await;

    let reject_reason: Option<&'static str> = match read_res {
        Err(_) => Some("banner_timeout"),
        Ok(Err(_)) | Ok(Ok(false)) => Some("bad_banner"),
        Ok(Ok(true)) => {
            let line = std::str::from_utf8(&raw)
                .ok()
                .map(|s| s.trim_end_matches(['\r', '\n']));
            match line {
                None => Some("bad_banner"),
                Some(banner) if !banner.starts_with("SSH-") => Some("bad_banner"),
                Some(banner) if policy.ssh_require_v2 && !banner.starts_with("SSH-2.0-") => {
                    Some("unsupported_version")
                }
                Some(banner) => {
                    let lower = banner.to_ascii_lowercase();
                    if policy.ssh_blocked_clients.iter().any(|b| lower.contains(b)) {
                        Some("blocked_client")
                    } else if !policy.ssh_allowed_clients.is_empty()
                        && !policy.ssh_allowed_clients.iter().any(|a| lower.contains(a))
                    {
                        Some("client_not_allowed")
                    } else {
                        None
                    }
                }
            }
        }
    };

    if let Some(reason) = reject_reason {
        let preview = String::from_utf8_lossy(&raw)
            .trim_end_matches(['\r', '\n'])
            .chars()
            .take(80)
            .collect::<String>();
        metrics
            .blocked
            .with_label_values(&[policy.listener.as_str(), "ssh", reason])
            .inc();
        tracing::warn!(
            listener = %policy.listener,
            protocol = "ssh",
            %peer,
            reason,
            banner = %preview,
            "blocked SSH connection during banner inspection"
        );
        if !policy.ssh_tarpit.is_zero() {
            tokio::time::sleep(policy.ssh_tarpit).await;
        }
        return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
    }

    let client_banner = String::from_utf8_lossy(&raw)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    metrics
        .commands
        .with_label_values(&[policy.listener.as_str(), "ssh", "handshake"])
        .inc();
    tracing::info!(
        listener = %policy.listener,
        protocol = "ssh",
        %peer,
        %client_banner,
        "SSH-2.0 client banner accepted"
    );

    Ok(PreConnectOutcome::Continue {
        route_key: None,
        prefetched: Bytes::from(raw),
        inspector: Box::new(SshInspector {
            peer,
            listener: policy.listener.clone(),
            client_banner,
            server_banner_buf: Vec::with_capacity(64),
            seen_server_banner: false,
        }),
    })
}

struct SshInspector {
    peer: SocketAddr,
    listener: String,
    client_banner: String,
    server_banner_buf: Vec<u8>,
    seen_server_banner: bool,
}

impl ProtocolInspector for SshInspector {
    fn is_passthrough(&self) -> bool {
        self.seen_server_banner
    }

    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }

    fn on_upstream(&mut self, data: &[u8]) -> InspectAction {
        if !self.seen_server_banner {
            for &b in data {
                if self.server_banner_buf.len() < SSH_MAX_BANNER_BYTES {
                    self.server_banner_buf.push(b);
                }
                if b == b'\n' || self.server_banner_buf.len() >= SSH_MAX_BANNER_BYTES {
                    self.seen_server_banner = true;
                    let server_banner = String::from_utf8_lossy(&self.server_banner_buf)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    tracing::info!(
                        listener = %self.listener,
                        protocol = "ssh",
                        peer = %self.peer,
                        client_banner = %self.client_banner,
                        %server_banner,
                        "SSH server banner observed; switching to raw encrypted relay"
                    );
                    self.server_banner_buf.clear();
                    self.server_banner_buf.shrink_to_fit();
                    break;
                }
            }
        }
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_statement_verbs_handles_comments_quotes_and_multi_statements() {
        assert_eq!(sql_statement_verbs("  SELECT 1"), vec!["SELECT"]);
        assert_eq!(
            sql_statement_verbs("/* nested /* comment */ */ -- line\n  drop TABLE users"),
            vec!["DROP"]
        );
        assert_eq!(
            sql_statement_verbs("SELECT 'a; DROP TABLE x'; UPDATE t SET v = $$ ; DELETE $$"),
            vec!["SELECT", "UPDATE"]
        );
        assert_eq!(
            sql_statement_verbs("SELECT 1; TRUNCATE audit"),
            vec!["SELECT", "TRUNCATE"]
        );
        assert_eq!(sql_statement_verbs("(SELECT 42)"), vec!["SELECT"]);
    }

    #[test]
    fn redis_pipeline_preserves_exact_reply_ordering_with_blocked_commands() {
        let raw = ProtocolPolicy {
            blocked_commands: vec!["FLUSHALL".into()],
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-test", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let mut insp = RedisInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));

        // Pipeline: PING, FLUSHALL (blocked!), GET k
        let pipeline =
            b"*1\r\n$4\r\nPING\r\n*1\r\n$8\r\nFLUSHALL\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n";
        let act = insp.on_client(pipeline);
        // Only PING and GET should be forwarded to Redis; FLUSHALL must NOT be forwarded!
        assert_eq!(
            act.forward.as_ref(),
            b"*1\r\n$4\r\nPING\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"
        );
        // Because PING is still in flight, the synthetic -ERR must wait behind +PONG!
        assert!(act.reply_to_client.is_empty());

        // Upstream responds +PONG then $3\r\nval\r\n -> client must receive +PONG, -ERR, $3\r\nval\r\n!
        let up = insp.on_upstream(b"+PONG\r\n$3\r\nval\r\n");
        let s = std::str::from_utf8(&up.forward).unwrap();
        assert!(
            s.starts_with(
                "+PONG\r\n-ERR command 'FLUSHALL' blocked by gateway policy\r\n$3\r\nval\r\n"
            ),
            "unexpected pipelined reply order: {s:?}"
        );
        assert_eq!(
            metrics
                .protocol_blocked
                .with_label_values(&["redis-test", "redis", "command"])
                .get(),
            1
        );
    }

    #[test]
    fn mysql_handshake_parser_extracts_user_and_db() {
        let mut pkt = Vec::new();
        let flags = MYSQL_CLIENT_CONNECT_WITH_DB | MYSQL_CLIENT_SECURE_CONNECTION;
        pkt.extend_from_slice(&flags.to_le_bytes());
        pkt.extend_from_slice(&16_777_216u32.to_le_bytes());
        pkt.push(45); // utf8mb4
        pkt.extend_from_slice(&[0u8; 23]);
        pkt.extend_from_slice(b"app_ro\0");
        pkt.push(4); // auth len = 4
        pkt.extend_from_slice(&[1, 2, 3, 4]);
        pkt.extend_from_slice(b"analytics\0");

        let (user, db, charset) = parse_mysql_handshake_response(&pkt).unwrap();
        assert_eq!(user, "app_ro");
        assert_eq!(db, "analytics");
        assert_eq!(charset, 45);
    }

    #[test]
    fn pg_error_response_wire_format_is_valid() {
        let err = pg_error_response("ERROR", "42501", "blocked");
        assert_eq!(err[0], b'E');
        let declared_len = u32::from_be_bytes([err[1], err[2], err[3], err[4]]) as usize;
        assert_eq!(declared_len + 1, err.len());
        assert_eq!(*err.last().unwrap(), 0);
    }

    #[test]
    fn sql_dialect_closes_pg_backslash_mysql_conditional_comment_and_cte_bypasses() {
        // Postgres standard_conforming_strings=on: `\'` ends the literal, so DROP is a statement!
        let pg_verbs =
            sql_statement_verbs_for("SELECT '\\'; DROP TABLE users;--'", SqlDialect::Postgres);
        assert!(pg_verbs.contains(&"DROP".to_string()), "got {pg_verbs:?}");
        // Postgres E'...' DOES treat `\'` as escaped, so DROP stays inside the string.
        let pg_e_verbs =
            sql_statement_verbs_for("SELECT E'\\'; DROP TABLE users'", SqlDialect::Postgres);
        assert_eq!(pg_e_verbs, vec!["SELECT"]);

        // MySQL executable conditional comments must be inspected, not skipped.
        let mysql_verbs =
            sql_statement_verbs_for("/*!50000 DROP TABLE users */", SqlDialect::Mysql);
        assert!(
            mysql_verbs.contains(&"DROP".to_string()),
            "got {mysql_verbs:?}"
        );

        // Embedded mutating verbs in CTE / EXPLAIN ANALYZE / PREPARE.
        assert!(
            sql_statement_verbs_for(
                "WITH dead AS (DELETE FROM users RETURNING *) SELECT * FROM dead",
                SqlDialect::Postgres
            )
            .contains(&"DELETE".to_string())
        );
        assert!(
            sql_statement_verbs_for("EXPLAIN ANALYZE DELETE FROM sessions", SqlDialect::Postgres)
                .contains(&"DELETE".to_string())
        );
        assert!(
            sql_statement_verbs_for("PREPARE p AS DROP TABLE secrets", SqlDialect::Postgres)
                .contains(&"DROP".to_string())
        );

        // MySQL USE database extraction.
        assert_eq!(
            extract_mysql_use_databases("SELECT 1; USE `secret_db`; SELECT 2"),
            vec!["secret_db"]
        );
    }

    #[test]
    fn redis_fails_closed_on_malformed_frames_and_unquotes_inline_and_handles_resp3_attrs() {
        let raw = ProtocolPolicy {
            read_only: true,
            blocked_commands: vec!["FLUSHALL".into()],
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-sec", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:22222".parse().unwrap();
        let mut insp = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // Inline quoted command cannot bypass blocked list.
        let quoted = insp.on_client(b"\"FLUSHALL\"\r\n");
        assert!(quoted.forward.is_empty());
        assert!(String::from_utf8_lossy(&quoted.reply_to_client).contains("blocked"));

        // Newly added mutating commands blocked under read_only.
        for cmd in ["SETBIT", "PFADD", "BLPOP", "ZINTERSTORE", "BITOP"] {
            assert!(
                policy.redis_cmd_blocked(cmd),
                "{cmd} must be blocked in read_only"
            );
        }

        // Malformed frame under active policy must FAIL CLOSED (not passthrough!).
        let bad = insp.on_client(b"*notanumber\r\n");
        assert!(bad.close);
        assert!(!insp.is_passthrough());
        assert!(bad.forward.is_empty());

        // RESP3 attribute reply parses cleanly.
        let resp3 = b"|1\r\n+ttl\r\n:3600\r\n+OK\r\n";
        assert_eq!(
            parse_redis_reply(resp3, 0),
            Ok(RedisReplyParse::Complete {
                len: resp3.len(),
                is_err: false,
                is_push: false,
            })
        );
    }

    #[test]
    fn alert1_ssl_upgrade_rejected_for_mysql_and_postgres_under_policy_or_routes() {
        // Postgres: must_reject_postgres_ssl automatically engages when any policy or route exists,
        // even if postgres_reject_ssl was left at its default (false).
        let bare = ProtocolPolicy::default();
        let no_policy_no_routes = CompiledProtocolPolicy::compile_with_routes(
            "pg-bare",
            TcpProtocol::Postgres,
            &bare,
            false,
        );
        assert!(!no_policy_no_routes.must_reject_postgres_ssl());

        let with_routes = CompiledProtocolPolicy::compile_with_routes(
            "pg-routed",
            TcpProtocol::Postgres,
            &bare,
            true,
        );
        assert!(with_routes.must_reject_postgres_ssl());

        let with_ro = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                postgres_reject_ssl: false,
                ..Default::default()
            },
        );
        assert!(with_ro.must_reject_postgres_ssl());

        // MySQL: server greeting caps have SSL/COMPRESS/ZSTD/QUERY_ATTRIBUTES stripped,
        // and a client SSLRequest packet is rejected rather than entering TlsBypass.
        let mysql_policy = CompiledProtocolPolicy::compile(
            "mysql-ssl",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33061".parse().unwrap();
        let mut insp =
            MysqlInspector::new(peer, mysql_policy, ProtocolMetrics::from_metrics(&metrics));

        // Build a synthetic MySQL v10 Initial Handshake packet advertising all forbidden caps.
        let caps: u32 = MYSQL_CLIENT_SSL
            | MYSQL_CLIENT_COMPRESS
            | MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM
            | MYSQL_CLIENT_QUERY_ATTRIBUTES
            | MYSQL_CLIENT_SECURE_CONNECTION;
        let mut payload = Vec::new();
        payload.push(0x0a); // protocol v10
        payload.extend_from_slice(b"8.0.36\0");
        payload.extend_from_slice(&1u32.to_le_bytes()); // conn id
        payload.extend_from_slice(&[1u8; 8]); // auth-plugin-data-part-1
        payload.push(0); // filler
        payload.extend_from_slice(&(caps as u16).to_le_bytes()); // cap_low
        payload.push(45); // charset
        payload.extend_from_slice(&2u16.to_le_bytes()); // status
        payload.extend_from_slice(&((caps >> 16) as u16).to_le_bytes()); // cap_high
        payload.push(21); // auth_plugin_data_len
        payload.extend_from_slice(&[0u8; 10]); // reserved
        let mut greeting = vec![payload.len() as u8, 0, 0, 0];
        greeting.extend_from_slice(&payload);

        let up = insp.on_upstream(&greeting);
        assert_eq!(up.forward.len(), greeting.len());
        let nul_pos = 4 + 1 + b"8.0.36".len();
        let cap_low_off = nul_pos + 1 + 4 + 8 + 1;
        let cap_high_off = cap_low_off + 2 + 1 + 2;
        let out_low = u16::from_le_bytes([up.forward[cap_low_off], up.forward[cap_low_off + 1]]);
        let out_high = u16::from_le_bytes([up.forward[cap_high_off], up.forward[cap_high_off + 1]]);
        let out_caps = (out_low as u32) | ((out_high as u32) << 16);
        assert_eq!(out_caps & MYSQL_FORBIDDEN_WITH_POLICY, 0);
        assert_ne!(out_caps & MYSQL_CLIENT_SECURE_CONNECTION, 0);

        // Client still attempts 32-byte SSLRequest -> must be rejected and closed.
        let mut ssl_req = vec![32, 0, 0, 1];
        ssl_req.extend_from_slice(&MYSQL_CLIENT_SSL.to_le_bytes());
        ssl_req.extend_from_slice(&[0u8; 28]);
        let act = insp.on_client(&ssl_req);
        assert!(act.close);
        assert!(act.forward.is_empty());
        assert_eq!(act.reply_to_client[4], 0xff);
        assert!(!insp.is_passthrough());
    }

    #[test]
    fn alert2_mysql_rejects_forbidden_caps_oversized_handshake_change_user_and_admin_opcodes() {
        let make_hs = |flags: u32, user: &[u8], db: Option<&[u8]>| {
            let mut hs = Vec::new();
            hs.extend_from_slice(&flags.to_le_bytes());
            hs.extend_from_slice(&16_777_216u32.to_le_bytes());
            hs.push(45);
            hs.extend_from_slice(&[0u8; 23]);
            hs.extend_from_slice(user);
            hs.push(0);
            hs.push(0); // auth len = 0
            if let Some(d) = db {
                hs.extend_from_slice(d);
                hs.push(0);
            }
            let len = hs.len();
            let mut pkt = vec![
                (len & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                ((len >> 16) & 0xff) as u8,
                1,
            ];
            pkt.extend_from_slice(&hs);
            pkt
        };

        let policy = CompiledProtocolPolicy::compile(
            "mysql-harden",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                allowed_users: vec!["ro_user".into()],
                allowed_databases: vec!["appdb".into()],
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33062".parse().unwrap();

        // 1. Forbidden client capabilities (QUERY_ATTRIBUTES, COMPRESS, ZSTD) fail closed.
        for bad_flag in [
            MYSQL_CLIENT_QUERY_ATTRIBUTES,
            MYSQL_CLIENT_COMPRESS,
            MYSQL_CLIENT_ZSTD_COMPRESSION_ALGORITHM,
        ] {
            let mut insp = MysqlInspector::new(
                peer,
                policy.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let pkt = make_hs(
                MYSQL_CLIENT_SECURE_CONNECTION | MYSQL_CLIENT_CONNECT_WITH_DB | bad_flag,
                b"ro_user",
                Some(b"appdb"),
            );
            let act = insp.on_client(&pkt);
            assert!(act.close, "flag {bad_flag:#x} must close");
            assert!(act.forward.is_empty());
            assert_eq!(act.reply_to_client[4], 0xff);
        }

        // 2. Oversized HandshakeResponse41 during AwaitingHandshake must fail closed (not skip!).
        let mut insp_big = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let big_len: usize = MAX_INSPECT_FRAME + 100;
        let hdr = [
            (big_len & 0xff) as u8,
            ((big_len >> 8) & 0xff) as u8,
            ((big_len >> 16) & 0xff) as u8,
            1,
        ];
        let act_big = insp_big.on_client(&hdr);
        assert!(act_big.close);
        assert!(act_big.forward.is_empty());
        assert_eq!(act_big.reply_to_client[4], 0xff);

        // 3. Authenticated session: admin binary opcodes (0x05..0x0d) blocked, and COM_CHANGE_USER enforced.
        let mut insp = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let ok_hs = make_hs(
            MYSQL_CLIENT_PROTOCOL_41
                | MYSQL_CLIENT_SECURE_CONNECTION
                | MYSQL_CLIENT_CONNECT_WITH_DB,
            b"ro_user",
            Some(b"appdb"),
        );
        assert!(!insp.on_client(&ok_hs).close);
        // Server greeting + OK_Packet transitions to Authenticated.
        let _ = insp.on_upstream(&[7, 0, 0, 0, 0x0a, b'8', 0, 0, 0, 0, 0]);
        let _ = insp.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);

        for opcode in [0x05u8, 0x06, 0x07, 0x08, 0x0c, 0x0d] {
            let pkt = [5u8, 0, 0, 0, opcode, b'd', b'b', 0, 0];
            let act = insp.on_client(&pkt);
            assert!(act.forward.is_empty(), "opcode {opcode:#x} must be blocked");
            assert_eq!(act.reply_to_client[4], 0xff);
        }

        // COM_CHANGE_USER (0x11) to disallowed user -> blocked and closed!
        let mut cu = vec![0x11u8];
        cu.extend_from_slice(b"admin\0");
        cu.push(0); // auth len
        cu.extend_from_slice(b"appdb\0");
        let mut cu_pkt = vec![cu.len() as u8, 0, 0, 0];
        cu_pkt.extend_from_slice(&cu);
        let cu_act = insp.on_client(&cu_pkt);
        assert!(cu_act.close);
        assert!(cu_act.forward.is_empty());
        assert_eq!(cu_act.reply_to_client[4], 0xff);

        // COM_CHANGE_USER (0x11) to disallowed database -> blocked and closed!
        let mut insp_cu2 =
            MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        assert!(!insp_cu2.on_client(&ok_hs).close);
        let _ = insp_cu2.on_upstream(&[7, 0, 0, 0, 0x0a, b'8', 0, 0, 0, 0, 0]);
        let _ = insp_cu2.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        let mut cu2 = vec![0x11u8];
        cu2.extend_from_slice(b"ro_user\0");
        cu2.push(0);
        cu2.extend_from_slice(b"secret_db\0");
        let mut cu2_pkt = vec![cu2.len() as u8, 0, 0, 0];
        cu2_pkt.extend_from_slice(&cu2);
        let cu2_act = insp_cu2.on_client(&cu2_pkt);
        assert!(cu2_act.close);
        assert!(cu2_act.forward.is_empty());
        assert_eq!(cu2_act.reply_to_client[4], 0xff);
    }

    #[test]
    fn alert3_redis_subscribe_and_upstream_errors_never_disable_client_enforcement() {
        let raw = ProtocolPolicy {
            read_only: true,
            blocked_commands: vec!["FLUSHALL".into()],
            max_auth_failures: 2,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-pubsub", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:63791".parse().unwrap();
        let mut insp = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // 1. SUBSCRIBE enters upstream_unframed, NEVER passthrough!
        let sub = insp.on_client(b"SUBSCRIBE ch\r\n");
        assert!(!sub.close);
        assert!(!insp.is_passthrough());
        assert_eq!(sub.forward.as_ref(), b"SUBSCRIBE ch\r\n");

        // Subsequent UNSUBSCRIBE + FLUSHALL MUST STILL BE BLOCKED!
        let unsub_flush = insp.on_client(b"UNSUBSCRIBE\r\nFLUSHALL\r\n");
        assert_eq!(unsub_flush.forward.as_ref(), b"UNSUBSCRIBE\r\n");
        assert!(String::from_utf8_lossy(&unsub_flush.reply_to_client).contains("FLUSHALL"));

        // AUTH after entering streaming mode cannot bypass max_auth_failures.
        let auth_after = insp.on_client(b"AUTH guess1\r\n");
        assert!(auth_after.close);
        assert!(auth_after.forward.is_empty());

        // 2. Malformed/unframed upstream reply under active policy must FAIL CLOSED (not passthrough!).
        let mut insp2 = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let _ = insp2.on_client(b"PING\r\n");
        let bad_up = insp2.on_upstream(b"$?\r\n");
        assert!(bad_up.close);
        assert!(!insp2.is_passthrough());

        // 3. Large top-level bulk reply (> MAX_INSPECT_FRAME) streams cleanly while preserving framing.
        let mut insp3 = RedisInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        let pipe = b"*2\r\n$3\r\nGET\r\n$3\r\nbig\r\n*1\r\n$8\r\nFLUSHALL\r\n";
        let c = insp3.on_client(pipe);
        assert_eq!(c.forward.as_ref(), b"*2\r\n$3\r\nGET\r\n$3\r\nbig\r\n");
        assert!(c.reply_to_client.is_empty());

        let big_len = MAX_INSPECT_FRAME + 16;
        let header = format!("${big_len}\r\n");
        let u1 = insp3.on_upstream(header.as_bytes());
        assert!(!u1.close);
        assert_eq!(u1.forward.as_ref(), header.as_bytes());
        // Deliver remaining body + \r\n -> synthetic -ERR for FLUSHALL flushes right after!
        let mut body = vec![b'a'; big_len];
        body.extend_from_slice(b"\r\n");
        let u2 = insp3.on_upstream(&body);
        assert!(!u2.close);
        assert!(u2.forward.starts_with(&body));
        assert!(
            String::from_utf8_lossy(&u2.forward[body.len()..]).contains("FLUSHALL"),
            "synthetic blocked reply must flush after streamed large bulk"
        );
        assert!(!insp3.is_passthrough());
    }

    #[test]
    fn alert4_redis_inline_sdssplitargs_and_read_only_allowlist() {
        let raw = ProtocolPolicy {
            read_only: true,
            blocked_commands: vec!["FLUSHALL".into()],
            max_auth_failures: 1,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("redis-inline", TcpProtocol::Redis, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:63792".parse().unwrap();
        let mut insp = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // Non-UTF-8 binary payload in argument must NOT bypass inline command extraction!
        let non_utf8 = insp.on_client(b"SET pwned \xff\xfe\r\n");
        assert!(non_utf8.forward.is_empty());
        assert!(String::from_utf8_lossy(&non_utf8.reply_to_client).contains("SET"));

        // Hex escape and backslash escape inside double-quoted inline command token.
        let hex_esc = insp.on_client(b"\"\\x46LUSHALL\"\r\n");
        assert!(hex_esc.forward.is_empty());
        assert!(String::from_utf8_lossy(&hex_esc.reply_to_client).contains("FLUSHALL"));

        let bs_esc = insp.on_client(b"\"\\F\\L\\U\\S\\H\\A\\L\\L\"\r\n");
        assert!(bs_esc.forward.is_empty());
        assert!(String::from_utf8_lossy(&bs_esc.reply_to_client).contains("FLUSHALL"));

        // Escaped AUTH is tracked for max_auth_failures!
        let auth_esc = insp.on_client(b"\"\\x41UTH\" wrong\r\n");
        assert!(!auth_esc.forward.is_empty());
        let auth_err = insp.on_upstream(b"-WRONGPASS invalid\r\n");
        assert!(auth_err.close);

        // Unterminated quote and malformed multibulk CRLF fail closed under policy.
        let mut insp_q = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(insp_q.on_client(b"\"FLUSHALL\r\n").close);

        let mut insp_mb = RedisInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(insp_mb.on_client(b"*1\r\n$3\r\nGETXX").close);

        // Read-only allowlist blocks omitted mutating/admin commands and permits safe reads.
        for blocked in [
            "ZREMRANGEBYRANK",
            "ZREMRANGEBYSCORE",
            "LINSERT",
            "BITFIELD",
            "GEOADD",
            "GEORADIUS",
            "CLIENT",
            "PUBLISH",
            "SPUBLISH",
            "CLUSTER",
            "MONITOR",
            "SYNC",
            "RESTORE-ASKING",
            "ZRANGESTORE",
            "EVAL",
        ] {
            assert!(
                policy.redis_cmd_blocked(blocked),
                "{blocked} must be blocked under read_only"
            );
        }
        for allowed in [
            "GET",
            "MGET",
            "HGETALL",
            "ZRANGE",
            "BITFIELD_RO",
            "GEORADIUS_RO",
            "EVAL_RO",
            "PING",
            "SCAN",
            "SUBSCRIBE",
        ] {
            assert!(
                !policy.redis_cmd_blocked(allowed),
                "{allowed} should be allowed under read_only"
            );
        }
    }

    #[test]
    fn alert5_postgres_dollar_in_identifier_and_unterminated_dollar_quote() {
        // `$` inside an unquoted identifier must NOT open a dollar-quoted literal.
        let cte = sql_statement_verbs_for(
            "WITH a$$ AS (DELETE FROM users RETURNING *) SELECT * FROM a$$",
            SqlDialect::Postgres,
        );
        assert!(cte.contains(&"DELETE".to_string()), "got {cte:?}");

        let semi =
            sql_statement_verbs_for("SELECT 1 AS a$$; DROP TABLE users;", SqlDialect::Postgres);
        assert!(semi.contains(&"DROP".to_string()), "got {semi:?}");

        // Parameter placeholder `$1` must NOT start a dollar-quote tag.
        let param = sql_statement_verbs_for("SELECT $1; DROP TABLE users;", SqlDialect::Postgres);
        assert!(param.contains(&"DROP".to_string()), "got {param:?}");

        // Valid dollar-quoted string still masks keywords inside the literal.
        let valid_dq = sql_statement_verbs_for(
            "SELECT $tag$ ; DROP TABLE users $tag$",
            SqlDialect::Postgres,
        );
        assert_eq!(valid_dq, vec!["SELECT"]);

        // Unterminated dollar-quote fails closed when SQL policy is active.
        assert!(
            inspect_sql_verbs("SELECT $$ ; DROP TABLE users", SqlDialect::Postgres, true).is_err()
        );

        let policy = CompiledProtocolPolicy::compile(
            "pg-dq",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let sql = b"SELECT 1 AS a$$; DROP TABLE users;\0";
        let mut q = vec![b'Q'];
        q.extend_from_slice(&((4 + sql.len()) as u32).to_be_bytes());
        q.extend_from_slice(sql);
        let act = insp.on_client(&q);
        assert!(act.forward.is_empty());
        assert_eq!(act.reply_to_client[0], b'E');
    }

    #[test]
    fn alert6_mysql_sql_parser_closes_prepare_dash_backslash_mariadb_and_admin_bypasses() {
        // 1. MySQL `--` requires whitespace/control/EOF after `--`; `--0` is unary negation!
        let dash = sql_statement_verbs_for("SELECT 1--0; DROP TABLE users", SqlDialect::Mysql);
        assert!(dash.contains(&"DROP".to_string()), "got {dash:?}");
        assert_eq!(
            extract_mysql_use_databases("SELECT 1--0; USE secret_db"),
            vec!["secret_db"]
        );

        // 2. Dual-pass backslash scanning catches NO_BACKSLASH_ESCAPES breakout while keeping safe strings clean.
        let bs = sql_statement_verbs_for("SELECT '\\'; DROP TABLE users; -- '", SqlDialect::Mysql);
        assert!(bs.contains(&"DROP".to_string()), "got {bs:?}");
        let safe_bs = sql_statement_verbs_for("SELECT 'hello\\\\world'", SqlDialect::Mysql);
        assert_eq!(safe_bs, vec!["SELECT"]);

        // 3. MariaDB /*M!...*/ executable comments are inspected just like MySQL /*! ... */.
        let mariadb = sql_statement_verbs_for("/*M!100301 DROP TABLE users */", SqlDialect::Mysql);
        assert!(mariadb.contains(&"DROP".to_string()), "got {mariadb:?}");

        // 4. Dynamic PREPARE/EXECUTE blocked under both read_only AND explicit blocked_commands.
        let ro_policy = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let drop_only_policy = CompiledProtocolPolicy::compile(
            "mysql-drop",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        for verb in ["PREPARE", "EXECUTE", "DO"] {
            assert!(
                ro_policy.sql_verb_blocked(verb),
                "{verb} blocked in read_only"
            );
            assert!(
                drop_only_policy.sql_verb_blocked(verb),
                "{verb} blocked when blocked_commands is non-empty"
            );
        }

        // 5. Administrative / session-mutating MySQL verbs blocked in read_only, safe read verbs allowed.
        for blocked in [
            "SET",
            "SHUTDOWN",
            "KILL",
            "FLUSH",
            "PURGE",
            "RESET",
            "INSTALL",
            "UNINSTALL",
            "HANDLER",
            "BINLOG",
            "REPLICA",
            "SLAVE",
        ] {
            assert!(
                ro_policy.sql_verb_blocked(blocked),
                "{blocked} must be blocked in read_only"
            );
        }
        assert!(
            sql_statement_verbs_for("START REPLICA", SqlDialect::Mysql)
                .iter()
                .any(|v| ro_policy.sql_verb_blocked(v))
        );
        assert!(
            !sql_statement_verbs_for("START TRANSACTION", SqlDialect::Mysql)
                .iter()
                .any(|v| ro_policy.sql_verb_blocked(v))
        );
        for allowed in [
            "SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "BEGIN", "COMMIT", "ROLLBACK",
        ] {
            assert!(
                !ro_policy.sql_verb_blocked(allowed),
                "{allowed} must be allowed in read_only"
            );
        }
    }

    #[test]
    fn mysql_waits_for_ok_packet_before_authenticated_phase() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("mysql-auth", TcpProtocol::Mysql, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33333".parse().unwrap();
        let mut insp = MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));

        // Valid minimal HandshakeResponse41.
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        let mut pkt = vec![hs.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&hs);
        let a1 = insp.on_client(&pkt);
        assert!(!a1.close);

        // Server sends AuthSwitchRequest (0xfe) -> enters AuthWaitClient;
        // multi-round AuthSwitchResponse starting with byte 0x03 must NOT be misparsed as COM_QUERY!
        let _ = insp.on_upstream(&[6, 0, 0, 2, 0xfe, b'p', b'l', b'g', 0, 0]);
        let auth_more = [5u8, 0, 0, 3, 0x03, b'D', b'R', b'O', b'P'];
        let a2 = insp.on_client(&auth_more);
        assert_eq!(a2.forward.as_ref(), &auth_more);
        assert!(a2.reply_to_client.is_empty());

        // Server sends OK_Packet (0x00) -> enters Authenticated; now COM_QUERY DROP is blocked!
        let _ = insp.on_upstream(&[7, 0, 0, 4, 0x00, 0, 0, 2, 0, 0, 0]);
        let mut drop_q = vec![11, 0, 0, 0, 0x03];
        drop_q.extend_from_slice(b"DROP TABLE");
        let a3 = insp.on_client(&drop_q);
        assert!(a3.forward.is_empty());
        assert_eq!(a3.reply_to_client[4], 0xff);
    }

    #[test]
    fn postgres_fails_closed_on_corrupt_length_and_pipelined_blocked_query() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("pg-sec", TcpProtocol::Postgres, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );

        // Pipelined SELECT followed immediately by blocked DELETE must close cleanly
        // rather than interleaving synthetic ErrorResponse before SELECT's DataRow.
        let mut batch = Vec::new();
        for sql in [b"SELECT 1\0".as_slice(), b"DELETE FROM t\0".as_slice()] {
            batch.push(b'Q');
            batch.extend_from_slice(&((4 + sql.len()) as u32).to_be_bytes());
            batch.extend_from_slice(sql);
        }
        let act = insp.on_client(&batch);
        assert!(act.close);

        // Corrupt length < 4 fails closed.
        let mut insp2 = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let corrupt = [b'Q', 0, 0, 0, 2];
        let act2 = insp2.on_client(&corrupt);
        assert!(act2.close);
    }

    #[test]
    fn pass2_alert1_mysql_conditional_comment_quote_desync_caught() {
        // High-version MySQL / MariaDB conditional comments containing an
        // unmatched quote are skipped by the server; dual-mode lexing must
        // still extract the following DROP/DELETE verb and USE database.
        let v1 = sql_statement_verbs_for("/*!99999 ' */ DROP TABLE users -- '", SqlDialect::Mysql);
        assert!(v1.contains(&"DROP".to_string()), "got {v1:?}");

        let v2 =
            sql_statement_verbs_for("/*M!999999 ' */ DELETE FROM users -- '", SqlDialect::Mysql);
        assert!(v2.contains(&"DELETE".to_string()), "got {v2:?}");

        let dbs = extract_mysql_use_databases("/*!99999 ' */ USE secret_db -- '");
        assert!(dbs.contains(&"secret_db".to_string()), "got {dbs:?}");

        // Executed low-version conditional comments are STILL inspected.
        let v3 = sql_statement_verbs_for("/*!50000 DROP TABLE users */", SqlDialect::Mysql);
        assert!(v3.contains(&"DROP".to_string()), "got {v3:?}");

        // Legitimate safe conditional comment query stays allowed.
        let v4 = inspect_sql_verbs("/*!50000 SELECT 1 */", SqlDialect::Mysql, true).unwrap();
        assert_eq!(v4, vec!["SELECT"]);
    }

    #[test]
    fn pass2_alert2_mysql_rejects_pipelined_commands_during_auth() {
        let raw = ProtocolPolicy {
            read_only: true,
            ..Default::default()
        };
        let policy = CompiledProtocolPolicy::compile("mysql-pipe", TcpProtocol::Mysql, &raw);
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33334".parse().unwrap();

        let make_hs = || {
            let mut hs = Vec::new();
            let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
            hs.extend_from_slice(&flags.to_le_bytes());
            hs.extend_from_slice(&16_777_216u32.to_le_bytes());
            hs.push(45);
            hs.extend_from_slice(&[0u8; 23]);
            hs.extend_from_slice(b"app\0");
            hs.push(0);
            let mut pkt = vec![hs.len() as u8, 0, 0, 1];
            pkt.extend_from_slice(&hs);
            pkt
        };
        let make_drop = || {
            let mut q = vec![17, 0, 0, 0, 0x03];
            q.extend_from_slice(b"DROP TABLE users");
            q
        };

        // 1. HandshakeResponse41 + pipelined COM_QUERY in one TCP write -> blocked & closed.
        let mut insp = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut combined = make_hs();
        combined.extend_from_slice(&make_drop());
        let act = insp.on_client(&combined);
        assert!(
            act.close,
            "pipelined COM_QUERY after HandshakeResponse41 must close"
        );
        assert_eq!(act.reply_to_client[4], 0xff);
        // Only the HandshakeResponse41 frame may have been buffered before rejection; DROP must NEVER be forwarded.
        assert!(!act.forward.windows(4).any(|w| w == b"DROP"));

        // 2. After AuthSwitchRequest (0xfe), client sends [auth_resp(seq=3), DROP(seq=0)] -> blocked!
        let mut insp2 = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!insp2.on_client(&make_hs()).close);
        let _ = insp2.on_upstream(&[6, 0, 0, 2, 0xfe, b'p', b'l', b'g', 0, 0]);
        let mut auth_plus_drop = vec![3, 0, 0, 3, b'p', b'w', 0];
        auth_plus_drop.extend_from_slice(&make_drop());
        let act2 = insp2.on_client(&auth_plus_drop);
        assert!(
            act2.close,
            "pipelined command after auth continuation must close"
        );
        assert!(!act2.forward.windows(4).any(|w| w == b"DROP"));

        // 3. In AuthWaitClient, a packet with seq_id == 0 (new command) is rejected.
        let mut insp3 = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!insp3.on_client(&make_hs()).close);
        let _ = insp3.on_upstream(&[6, 0, 0, 2, 0xfe, b'p', b'l', b'g', 0, 0]);
        let act3 = insp3.on_client(&make_drop());
        assert!(act3.close && act3.forward.is_empty());

        // 4. caching_sha2_password FAST_AUTH_SUCCESS (0x01 0x03) stays in AuthWaitServer (expects OK next).
        let mut insp4 = MysqlInspector::new(
            peer,
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!insp4.on_client(&make_hs()).close);
        let _ = insp4.on_upstream(&[2, 0, 0, 2, 0x01, 0x03]);
        let act4 = insp4.on_client(&make_drop());
        assert!(act4.close && act4.forward.is_empty());

        // 5. Authenticated -> COM_CHANGE_USER + pipelined COM_QUERY in one write -> blocked!
        let mut insp5 = MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        assert!(!insp5.on_client(&make_hs()).close);
        let _ = insp5.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        let mut cu = vec![10, 0, 0, 0, 0x11];
        cu.extend_from_slice(b"app\0\x00db\0\x2d");
        cu.extend_from_slice(&make_drop());
        let act5 = insp5.on_client(&cu);
        assert!(act5.close && !act5.forward.windows(4).any(|w| w == b"DROP"));
    }

    #[test]
    fn pass2_alert3_mysql_secure_connection_parser_desync_prevented() {
        // Craft HandshakeResponse41 with CLIENT_SECURE_CONNECTION cleared and a
        // NUL-smuggled decoy database inside the 1-byte length-prefixed auth data.
        let mut hs = Vec::new();
        hs.extend_from_slice(&MYSQL_CLIENT_CONNECT_WITH_DB.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        let auth_payload = b"\x00allowed_db\x00";
        hs.push(auth_payload.len() as u8);
        hs.extend_from_slice(auth_payload);
        hs.extend_from_slice(b"secret_db\0");

        // Parser must match MySQL 8+/9+ 1-byte length prefix and see `secret_db`.
        let (user, db, _) = parse_mysql_handshake_response(&hs).unwrap();
        assert_eq!(user, "app");
        assert_eq!(db, "secret_db");

        // Same for COM_CHANGE_USER.
        let mut cu = Vec::new();
        cu.extend_from_slice(b"app\0");
        cu.push(auth_payload.len() as u8);
        cu.extend_from_slice(auth_payload);
        cu.extend_from_slice(b"secret_db\0");
        let (cu_user, cu_db, _) = parse_mysql_change_user(&cu).unwrap();
        assert_eq!(cu_user, "app");
        assert_eq!(cu_db, "secret_db");

        // Under active policy, HandshakeResponse41 omitting CLIENT_SECURE_CONNECTION is rejected.
        let policy = CompiledProtocolPolicy::compile(
            "mysql-acl",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                allowed_databases: vec!["allowed_db".into()],
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:33335".parse().unwrap();
        let mut insp = MysqlInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));
        let mut pkt = vec![hs.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&hs);
        let act = insp.on_client(&pkt);
        assert!(act.close && act.forward.is_empty());
        assert_eq!(act.reply_to_client[4], 0xff);
    }

    #[tokio::test]
    async fn pass2_alert4_postgres_standard_conforming_strings_off_blocked() {
        // 1. Dual-pass Postgres lexer catches standard_conforming_strings=off breakout
        //    while still permitting legitimate strings containing trailing backslashes.
        let breakout =
            sql_statement_verbs_for("SELECT '\\''; DROP TABLE users; --'", SqlDialect::Postgres);
        assert!(breakout.contains(&"DROP".to_string()), "got {breakout:?}");

        let legitimate = inspect_sql_verbs("SELECT 'C:\\'", SqlDialect::Postgres, true).unwrap();
        assert_eq!(legitimate, vec!["SELECT"]);

        // 2. pre_connect_postgres rejects StartupMessage overriding
        //    standard_conforming_strings directly or via `options`.
        let policy = CompiledProtocolPolicy::compile(
            "pg-scs",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:54322".parse().unwrap();

        for (k, v) in [
            ("standard_conforming_strings", "off"),
            ("options", "-c standard_conforming_strings=off"),
            ("backslash_quote", "on"),
            ("default_transaction_read_only", "off"),
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&196_608u32.to_be_bytes());
            for (pk, pv) in [("user", "ro"), ("database", "app"), (k, v)] {
                body.extend_from_slice(pk.as_bytes());
                body.push(0);
                body.extend_from_slice(pv.as_bytes());
                body.push(0);
            }
            body.push(0);
            let mut startup = ((4 + body.len()) as u32).to_be_bytes().to_vec();
            startup.extend_from_slice(&body);

            let (mut client_end, mut server_end) = tokio::io::duplex(4096);
            client_end.write_all(&startup).await.unwrap();
            let outcome = pre_connect_postgres(
                &mut server_end,
                peer,
                policy.clone(),
                pmetrics.clone(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked("protocol_blocked")),
                "startup param {k}={v} must be blocked"
            );
            let mut resp = [0u8; 256];
            let n = client_end.read(&mut resp).await.unwrap();
            assert!(n > 0 && resp[0] == b'E');
        }
    }

    #[test]
    fn pass2_alert5_postgres_fastpath_cte_search_cycle_and_select_into_blocked() {
        // 1. PostgreSQL Fast-Path FunctionCall ('F') blocked under any SQL policy.
        let policy = CompiledProtocolPolicy::compile(
            "pg-fp",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:54323".parse().unwrap();
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        // 'F' message: len=16, oid=2078 (set_config), 0 arg formats, 0 args, result fmt 0.
        let mut fp = vec![b'F'];
        fp.extend_from_slice(&14u32.to_be_bytes());
        fp.extend_from_slice(&2078u32.to_be_bytes());
        fp.extend_from_slice(&0u16.to_be_bytes());
        fp.extend_from_slice(&0u16.to_be_bytes());
        fp.extend_from_slice(&0u16.to_be_bytes());
        let act = insp.on_client(&fp);
        assert!(act.close && act.forward.is_empty());
        assert_eq!(act.reply_to_client[0], b'E');

        // 2. PostgreSQL 14+ CTE SEARCH / CYCLE clauses must not mask outer mutating verbs.
        let cte_search = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<2) SEARCH DEPTH FIRST BY n SET ord DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(
            cte_search.contains(&"DELETE".to_string()),
            "got {cte_search:?}"
        );

        let cte_cycle = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1) CYCLE n SET is_cycle TO varchar(1) 'Y' DEFAULT varchar(1) 'N' USING \"path\" UPDATE users SET admin=true",
            SqlDialect::Postgres,
        );
        assert!(
            cte_cycle.contains(&"UPDATE".to_string()),
            "got {cte_cycle:?}"
        );

        // 3. SELECT ... INTO blocked under read_only in both Postgres and MySQL.
        let pg_into =
            sql_statement_verbs_for("SELECT * INTO pwn_tbl FROM users", SqlDialect::Postgres);
        assert!(
            pg_into.iter().any(|v| policy.sql_verb_blocked(v)),
            "got {pg_into:?}"
        );

        let mysql_outfile = sql_statement_verbs_for(
            "SELECT 'shell' INTO OUTFILE '/tmp/pwn.php'",
            SqlDialect::Mysql,
        );
        assert!(
            mysql_outfile.iter().any(|v| policy.sql_verb_blocked(v)),
            "got {mysql_outfile:?}"
        );
    }

    #[test]
    fn pass3_alert1_mysql_mixed_version_conditional_comments_swept_and_malformed_blocked() {
        let policy = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                allowed_databases: vec!["app".into()],
                ..Default::default()
            },
        );

        // Mixed-version string-quote smuggling: high version (`99999`) is NOT
        // executed by MySQL 8.x while `50000` IS executed.
        let quote_smuggle = "SELECT /*!99999 ' */ /*!50000 ; DROP TABLE users -- */ /*!99999 ' */";
        let verbs = inspect_sql_verbs(quote_smuggle, SqlDialect::Mysql, true)
            .expect("valid version thresholds");
        assert!(
            verbs.iter().any(|v| v == "DROP"),
            "mixed-version quote smuggling must expose DROP; got {verbs:?}"
        );

        // Mixed-version statement-prefix smuggling: `/*!99999 SELECT */` is skipped
        // on real MySQL 8.x while `/*!50000 DROP TABLE users */` executes as statement 1.
        let prefix_smuggle = "/*!99999 SELECT */ /*!50000 DROP TABLE users */";
        let verbs2 = inspect_sql_verbs(prefix_smuggle, SqlDialect::Mysql, true)
            .expect("valid version thresholds");
        assert!(
            verbs2.iter().any(|v| v == "DROP"),
            "mixed-version prefix smuggling must expose DROP; got {verbs2:?}"
        );

        // MariaDB `/*M!` mixed-version and cross-engine `/*!` + `/*M!` interaction.
        let maria_smuggle = "/*M!999999 ' */ /*M!100000 ; DELETE FROM users -- */ /*M!999999 ' */";
        let verbs3 = inspect_sql_verbs(maria_smuggle, SqlDialect::Mysql, true)
            .expect("valid mariadb thresholds");
        assert!(
            verbs3.iter().any(|v| v == "DELETE"),
            "mixed-version MariaDB smuggling must expose DELETE; got {verbs3:?}"
        );
        let cross_smuggle = "/*!99999 ' */ /*M!100000 ; DELETE FROM users -- */ /*!99999 ' */";
        let verbs4 = inspect_sql_verbs(cross_smuggle, SqlDialect::Mysql, true)
            .expect("valid cross-engine thresholds");
        assert!(
            verbs4.iter().any(|v| v == "DELETE"),
            "cross-engine MySQL/MariaDB smuggling must expose DELETE; got {verbs4:?}"
        );

        // Mixed-version `USE` smuggling across allowed_databases.
        let use_smuggle = "/*!99999 SELECT ' */ /*!50000 USE secret; */ /*!99999 ' */";
        let dbs =
            extract_mysql_use_databases_checked(use_smuggle).expect("valid version thresholds");
        assert!(
            dbs.iter().any(|d| d.eq_ignore_ascii_case("secret")),
            "mixed-version USE smuggling must expose `secret`; got {dbs:?}"
        );

        // Malformed 4-digit or 7-digit version tags fail closed (`Err`).
        assert!(inspect_sql_verbs("/*!5000 DROP TABLE users */", SqlDialect::Mysql, true).is_err());
        assert!(
            inspect_sql_verbs("/*!1234567 DROP TABLE users */", SqlDialect::Mysql, true).is_err()
        );
        assert!(extract_mysql_use_databases_checked("/*!5000 USE secret */").is_err());

        // Benign versioned hints still pass cleanly under read_only!
        let benign = inspect_sql_verbs(
            "SELECT /*!40001 SQL_NO_CACHE */ /*!50000 id */ FROM users",
            SqlDialect::Mysql,
            true,
        )
        .unwrap();
        assert!(
            benign.iter().all(|v| !policy.sql_verb_blocked(v)),
            "benign MySQL hints must remain allowed; got {benign:?}"
        );
    }

    #[test]
    fn pass3_alert2_postgres_cte_search_cycle_set_column_and_unicode_ident_blocked() {
        // Unreserved keyword `set` used as a column name in SEARCH BY list.
        let set_col = sql_statement_verbs_for(
            "WITH RECURSIVE t(a, set) AS (SELECT 1, 2) SEARCH DEPTH FIRST BY a, set SET ord DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(
            set_col.contains(&"DELETE".to_string()),
            "SEARCH BY `set` column must not mask outer DELETE; got {set_col:?}"
        );

        // Unicode delimited identifier `U&"..." UESCAPE '!'` inside SEARCH / CYCLE.
        let unicode_ident = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1) SEARCH BREADTH FIRST BY n SET U&\"ord\" UESCAPE '!' UPDATE users SET admin=true",
            SqlDialect::Postgres,
        );
        assert!(
            unicode_ident.contains(&"UPDATE".to_string()),
            "U&\"...\" UESCAPE must not mask outer UPDATE; got {unicode_ident:?}"
        );

        // Quoted identifier containing embedded whitespace or escaped quote in CYCLE USING.
        let cycle_unicode = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1) CYCLE n SET U&\"c\" TO 'Y' DEFAULT 'N' USING U&\"p\" INSERT INTO audit VALUES (1)",
            SqlDialect::Postgres,
        );
        assert!(
            cycle_unicode.contains(&"INSERT".to_string()),
            "CYCLE with U&\"...\" must not mask outer INSERT; got {cycle_unicode:?}"
        );

        // Benign recursive CTE with SEARCH + SELECT remains read-only.
        let policy = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let benign = sql_statement_verbs_for(
            "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n<5) SEARCH DEPTH FIRST BY n SET ord SELECT * FROM t",
            SqlDialect::Postgres,
        );
        assert!(
            benign.iter().all(|v| !policy.sql_verb_blocked(v)),
            "benign CTE SEARCH + SELECT must pass read_only; got {benign:?}"
        );
    }

    #[tokio::test]
    async fn pass3_alert3_postgres_startup_options_backslash_escape_blocked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let policy = CompiledProtocolPolicy::compile(
            "pg-ro-opts",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:54324".parse().unwrap();

        // Backslash-escaped GUC names that PostgreSQL's `pg_split_opts()` unescapes.
        for opts in [
            r"-c default\_transaction\_read\_only=off",
            r"-c def\ault_transaction_read_only=off",
            r"--standard\_conforming\_strings=off",
            r"-c\ standard_conforming_strings=off",
            r"--default-transaction-read-only=off",
            r"-c ro\le=superuser",
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&196_608u32.to_be_bytes());
            for (pk, pv) in [("user", "ro"), ("database", "app"), ("options", opts)] {
                body.extend_from_slice(pk.as_bytes());
                body.push(0);
                body.extend_from_slice(pv.as_bytes());
                body.push(0);
            }
            body.push(0);
            let mut startup = ((4 + body.len()) as u32).to_be_bytes().to_vec();
            startup.extend_from_slice(&body);

            let (mut client_end, mut server_end) = tokio::io::duplex(4096);
            client_end.write_all(&startup).await.unwrap();
            let outcome = pre_connect_postgres(
                &mut server_end,
                peer,
                policy.clone(),
                pmetrics.clone(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked("protocol_blocked")),
                "backslash-escaped StartupMessage options `{opts}` must be blocked"
            );
            let mut resp = [0u8; 256];
            let n = client_end.read(&mut resp).await.unwrap();
            assert!(n > 0 && resp[0] == b'E');
        }

        // Benign StartupMessage options still pass.
        assert!(!pg_options_contains_blocked_guc(
            "-c statement_timeout=5000"
        ));
        assert!(!pg_options_contains_blocked_guc(
            "-c application_name=bi\\ tool"
        ));
        assert!(!pg_options_contains_blocked_guc("-c client_encoding=UTF8"));
    }

    #[tokio::test]
    async fn pass4_alerts2_to_6_pg_encoding_options_explain_mysql_table_and_redis_nul_blocked() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pg_policy = CompiledProtocolPolicy::compile(
            "pg-ro-p4",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:54325".parse().unwrap();

        // Alert 2: unsafe `client_encoding` in StartupMessage blocked, UTF8 allowed.
        for bad_enc in ["SJIS", "BIG5", "GBK", "UHC", "JOHAB"] {
            let mut body = Vec::new();
            body.extend_from_slice(&196_608u32.to_be_bytes());
            for (pk, pv) in [
                ("user", "ro"),
                ("database", "app"),
                ("client_encoding", bad_enc),
            ] {
                body.extend_from_slice(pk.as_bytes());
                body.push(0);
                body.extend_from_slice(pv.as_bytes());
                body.push(0);
            }
            body.push(0);
            let mut startup = ((4 + body.len()) as u32).to_be_bytes().to_vec();
            startup.extend_from_slice(&body);
            let (mut client_end, mut server_end) = tokio::io::duplex(4096);
            client_end.write_all(&startup).await.unwrap();
            let outcome = pre_connect_postgres(
                &mut server_end,
                peer,
                pg_policy.clone(),
                pmetrics.clone(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked("protocol_blocked")),
                "client_encoding={bad_enc} must be blocked"
            );
            let mut resp = [0u8; 256];
            let n = client_end.read(&mut resp).await.unwrap();
            assert!(n > 0 && resp[0] == b'E');
        }
        assert!(is_safe_pg_client_encoding("UTF8"));
        assert!(is_safe_pg_client_encoding("UTF-8"));
        assert!(is_safe_pg_client_encoding("SQL_ASCII"));

        // Alert 2b: non-UTF-8 raw bytes (e.g. SJIS 0x81 0x5c before `'`) in 'Q' and 'P' blocked.
        let mut insp = PostgresInspector::new_ready(
            peer,
            "ro".into(),
            "app".into(),
            pg_policy.clone(),
            pmetrics.clone(),
        );
        let mut q_payload = b"SELECT E'".to_vec();
        q_payload.extend_from_slice(&[0x81, 0x5c]);
        q_payload.extend_from_slice(b"'; DROP TABLE users; --'\0");
        let mut q_frame = vec![b'Q'];
        q_frame.extend_from_slice(&((4 + q_payload.len()) as u32).to_be_bytes());
        q_frame.extend_from_slice(&q_payload);
        let act = insp.on_client(&q_frame);
        assert!(
            act.forward.is_empty()
                && !act.reply_to_client.is_empty()
                && act.reply_to_client[0] == b'E'
        );

        // Alert 3: vertical tab `\x0b` splitting & bundled getopt flags (`-ec`, `-e-`).
        for bad_opts in [
            "-c application_name=x\x0b-c\x0bdefault_transaction_read_only=off",
            "-ec default_transaction_read_only=off",
            "-ecrole=admin",
            "-e-standard_conforming_strings=off",
            "-c client_encoding=SJIS",
            "-c",
        ] {
            assert!(
                pg_options_contains_blocked_guc(bad_opts),
                "options `{bad_opts:?}` must be blocked"
            );
        }

        // Alert 4: `EXPLAIN ANALYZE WITH RECURSIVE ... SEARCH/CYCLE ... DELETE/UPDATE`.
        for q in [
            "EXPLAIN ANALYZE WITH RECURSIVE t(x) AS (SELECT 1) SEARCH DEPTH FIRST BY x SET ord DELETE FROM users",
            "EXPLAIN (ANALYZE, BUFFERS) WITH RECURSIVE t(x) AS (SELECT 1) CYCLE x SET is_cycle USING path UPDATE users SET admin=true",
        ] {
            let verbs = sql_statement_verbs_for(q, SqlDialect::Postgres);
            assert!(
                verbs.iter().any(|v| pg_policy.sql_verb_blocked(v)),
                "query `{q}` must be blocked under read_only; got {verbs:?}"
            );
        }

        // Alert 5: MySQL 8.0 `TABLE ... INTO OUTFILE` / `DUMPFILE` and `VALUES ... INTO`.
        let mysql_policy = CompiledProtocolPolicy::compile(
            "mysql-ro-p4",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        for q in [
            "TABLE users INTO OUTFILE '/var/lib/mysql-files/dump.txt'",
            "TABLE users INTO DUMPFILE '/tmp/pwn'",
            "VALUES ROW(1, 2) INTO OUTFILE '/tmp/v'",
        ] {
            let verbs = sql_statement_verbs_for(q, SqlDialect::Mysql);
            assert!(
                verbs.iter().any(|v| mysql_policy.sql_verb_blocked(v)),
                "query `{q}` must be blocked under read_only; got {verbs:?}"
            );
        }

        // Alert 6: Redis inline NUL-byte smuggling rejected.
        assert!(parse_redis_inline_cmd(b"FLUSHALL\x00").is_err());
        assert!(parse_redis_inline_cmd(b"MONITOR\x00extra").is_err());
        assert!(parse_redis_inline_cmd(b"\x00PING").is_err());
        let redis_policy = CompiledProtocolPolicy::compile(
            "redis-block-p4",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                blocked_commands: vec!["FLUSHALL".into()],
                ..Default::default()
            },
        );
        let mut r_insp = RedisInspector::new(peer, redis_policy, pmetrics);
        let r_act = r_insp.on_client(b"FLUSHALL\x00\r\n");
        assert!(r_act.close && r_act.forward.is_empty());
    }

    #[test]
    fn pass5_alert1_mysql_multibyte_charset_and_non_utf8_query_blocked() {
        let mysql_packet = |seq: u8, payload: &[u8]| -> Vec<u8> {
            let len = payload.len();
            let mut out = vec![
                (len & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                ((len >> 16) & 0xff) as u8,
                seq,
            ];
            out.extend_from_slice(payload);
            out
        };
        let policy = CompiledProtocolPolicy::compile(
            "mysql-ro-p5",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                allowed_databases: vec!["app".into()],
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let pmetrics = ProtocolMetrics::from_metrics(&metrics);
        let peer: SocketAddr = "127.0.0.1:33061".parse().unwrap();

        // 1. HandshakeResponse41 requesting GBK (28), SJIS (13), BIG5 (1), GB18030 (248) is blocked.
        for bad_cs in [1u8, 13, 28, 95, 248] {
            let mut insp = MysqlInspector::new(peer, policy.clone(), pmetrics.clone());
            let greeting = mysql_packet(0, &[10, b'8', b'.', b'0', 0]);
            let _ = insp.on_upstream(&greeting);

            let mut hs = Vec::new();
            let flags = MYSQL_CLIENT_SECURE_CONNECTION | MYSQL_CLIENT_CONNECT_WITH_DB;
            hs.extend_from_slice(&flags.to_le_bytes());
            hs.extend_from_slice(&16_777_216u32.to_le_bytes());
            hs.push(bad_cs);
            hs.extend_from_slice(&[0u8; 23]);
            hs.extend_from_slice(b"app\0");
            hs.push(0);
            hs.extend_from_slice(b"app\0");
            let act = insp.on_client(&mysql_packet(1, &hs));
            assert!(
                act.close && act.forward.is_empty() && !act.reply_to_client.is_empty(),
                "MySQL HandshakeResponse41 with unsafe charset {bad_cs} must be blocked"
            );
        }

        // 2. Valid UTF8MB4 handshake succeeds, then non-UTF-8 COM_QUERY (GBK 0x81 0x60) is blocked.
        let mut insp = MysqlInspector::new(peer, policy.clone(), pmetrics.clone());
        let _ = insp.on_upstream(&mysql_packet(0, &[10, b'8', b'.', b'0', 0]));
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41
            | MYSQL_CLIENT_SECURE_CONNECTION
            | MYSQL_CLIENT_CONNECT_WITH_DB;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45); // utf8mb4_general_ci
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        hs.extend_from_slice(b"app\0");
        let act = insp.on_client(&mysql_packet(1, &hs));
        assert!(!act.close && !act.forward.is_empty());
        let _ = insp.on_upstream(&mysql_packet(2, &[0x00, 0, 0, 2, 0, 0, 0])); // OK_Packet

        let mut gbk_q = vec![0x03]; // COM_QUERY
        gbk_q.extend_from_slice(b"SELECT ");
        gbk_q.extend_from_slice(&[0x81, 0x60]);
        gbk_q.extend_from_slice(b"; DROP TABLE users; -- `");
        let q_act = insp.on_client(&mysql_packet(0, &gbk_q));
        assert!(
            q_act.forward.is_empty() && !q_act.reply_to_client.is_empty(),
            "non-UTF-8 MySQL COM_QUERY must fail closed"
        );

        // 3. COM_CHANGE_USER switching charset to GBK (28) is blocked.
        let mut cu = vec![0x11];
        cu.extend_from_slice(b"app\0");
        cu.push(0);
        cu.extend_from_slice(b"app\0");
        cu.extend_from_slice(&28u16.to_le_bytes());
        let cu_act = insp.on_client(&mysql_packet(0, &cu));
        assert!(
            cu_act.close && cu_act.forward.is_empty(),
            "COM_CHANGE_USER with unsafe charset must be blocked"
        );

        // 4. `SET NAMES gbk` / `SET sql_mode='ANSI_QUOTES'` blocked even when read_only=false,
        // while `SET NAMES utf8mb4` remains allowed.
        assert!(mysql_set_changes_charset_unsafely("SET NAMES gbk"));
        assert!(mysql_set_changes_charset_unsafely("SET CHARACTER SET sjis"));
        assert!(mysql_set_changes_charset_unsafely(
            "SET @@character_set_client = 'gbk'"
        ));
        assert!(mysql_set_changes_charset_unsafely(
            "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'"
        ));
        assert!(!mysql_set_changes_charset_unsafely("SET NAMES utf8mb4"));
        assert!(!mysql_set_changes_charset_unsafely(
            "SET NAMES 'utf8mb4' COLLATE utf8mb4_unicode_ci"
        ));
    }

    #[test]
    fn pass6_alert11_mysql_set_guard_blocks_comma_walrus_backticks_and_persist() {
        // Comma-chained without spaces, walrus `:=`, inner backticks, PERSIST,
        // and collation variables must all fail closed.
        for bad in [
            "SET @a=1,character_set_client=gbk",
            "SET @a:=1,@@session.sql_mode:='NO_BACKSLASH_ESCAPES'",
            "SET @@`session`.`character_set_client` = 'gbk'",
            "SET PERSIST sql_mode = 'ANSI_QUOTES'",
            "SET PERSIST_ONLY character_set_connection = 'sjis'",
            "SET collation_connection = 'gbk_chinese_ci'",
            "SET NAMES utf8mb4, sql_mode = 'ANSI_QUOTES'",
            "SET @x = 'unterminated, character_set_client = gbk",
        ] {
            assert!(
                mysql_set_changes_charset_unsafely(bad),
                "MySQL SET guard must block: {bad}"
            );
        }
        // Safe single-clause SET NAMES (including trailing semicolon) and
        // unrelated user variables remain permitted.
        for good in [
            "SET NAMES utf8mb4;",
            "SET CHARACTER SET utf8;",
            "SET @usernames = 'alice'",
        ] {
            assert!(
                !mysql_set_changes_charset_unsafely(good),
                "MySQL SET guard must allow: {good}"
            );
        }
    }

    #[test]
    fn pass6_alert12_postgres_blocks_runtime_encoding_mutation_and_unsafe_parameter_status() {
        let policy = CompiledProtocolPolicy::compile(
            "pg-enc",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:54329".parse().unwrap();

        let make_query = |sql: &str| {
            let mut body = sql.as_bytes().to_vec();
            body.push(0);
            let mut frame = vec![b'Q'];
            frame.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            frame.extend_from_slice(&body);
            frame
        };

        // 1. Runtime SET/RESET/set_config/U&"" attempts are blocked.
        for bad_sql in [
            "SET client_encoding = 'GBK'",
            "SET NAMES 'GBK'",
            "SET standard_conforming_strings = off",
            "SET backslash_quote = on",
            "RESET client_encoding",
            "RESET ALL",
            "SELECT set_config('client_encoding', 'GBK', false)",
            "SELECT pg_catalog.set_config('standard_conforming_strings', 'off', false)",
            "SELECT U&\"\\0073et_config\"('client_encoding', 'GBK', false)",
        ] {
            let mut insp = PostgresInspector::new_ready(
                peer,
                "u".into(),
                "db".into(),
                policy.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let act = insp.on_client(&make_query(bad_sql));
            assert!(
                act.forward.is_empty() && !act.reply_to_client.is_empty(),
                "Postgres must block runtime encoding mutation: {bad_sql}"
            );
        }

        // 2. Safe SET client_encoding = 'UTF8' and normal SELECT mentioning
        //    a column named `client_encoding` remain allowed.
        for ok_sql in ["SELECT a, client_encoding FROM pg_settings", "SELECT 1"] {
            let mut insp = PostgresInspector::new_ready(
                peer,
                "u".into(),
                "db".into(),
                policy.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let act = insp.on_client(&make_query(ok_sql));
            assert!(
                !act.forward.is_empty() && act.reply_to_client.is_empty(),
                "Postgres must allow benign query: {ok_sql}"
            );
        }
        assert!(!postgres_changes_encoding_unsafely(
            "SET client_encoding = 'UTF8';"
        ));
        assert!(!postgres_changes_encoding_unsafely("SET NAMES 'UTF8'"));

        // 3. Upstream ParameterStatus reporting unsafe client_encoding terminates session.
        let mut insp = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            policy,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let ps_body = b"client_encoding\0GBK\0";
        let mut ps = vec![b'S'];
        ps.extend_from_slice(&((4 + ps_body.len()) as u32).to_be_bytes());
        ps.extend_from_slice(ps_body);
        let up = insp.on_upstream(&ps);
        assert!(
            up.close,
            "unsafe upstream ParameterStatus must close session"
        );
        assert!(up.forward.is_empty());
        assert_eq!(up.reply_to_client[0], b'E');

        // Safe upstream ParameterStatus (`UTF8`) passes through cleanly.
        let mut insp_ok = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            CompiledProtocolPolicy::compile(
                "pg-enc-ok",
                TcpProtocol::Postgres,
                &ProtocolPolicy {
                    read_only: true,
                    ..Default::default()
                },
            ),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let ps_ok_body = b"client_encoding\0UTF8\0";
        let mut ps_ok = vec![b'S'];
        ps_ok.extend_from_slice(&((4 + ps_ok_body.len()) as u32).to_be_bytes());
        ps_ok.extend_from_slice(ps_ok_body);
        let up_ok = insp_ok.on_upstream(&ps_ok);
        assert!(!up_ok.close && up_ok.forward.as_ref() == ps_ok.as_slice());
    }

    #[test]
    fn pass7_wave7a1_pg_mysql_identifier_lexer_pipelining_and_parameter_status() {
        let peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let metrics = Metrics::new();

        // 1. Dialect-accurate identifier extraction catches PG nested comments,
        //    dollar-quoted bodies, and Unicode U&"..." identifiers.
        let pg_idents = extract_sql_identifiers(
            "/* outer /* inner */ */ SET client_encoding = 'GBK'",
            SqlDialect::Postgres,
        )
        .unwrap();
        assert!(pg_idents.iter().any(|id| id == "client_encoding"));
        assert!(postgres_changes_encoding_unsafely(
            "SELECT U&\"s\\0065t_config\"('client_encoding','GBK',false)"
        ));
        assert!(postgres_changes_encoding_unsafely(
            "SELECT $$safe$$; SET client_encoding = 'GBK'"
        ));

        // 2. PG encoding/escape mutation via set_config(), DO, and SET standard_conforming_strings.
        let pg_ro = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        for sql in [
            "SELECT set_config('client_encoding', 'GBK', false)",
            "DO $$ BEGIN PERFORM set_config('client_encoding','SJIS',false); END $$",
            "SET standard_conforming_strings = off",
            "SET backslash_quote = on",
        ] {
            let mut insp = PostgresInspector::new_ready(
                peer,
                "u".into(),
                "db".into(),
                pg_ro.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let mut frame = vec![b'Q'];
            let body = [sql.as_bytes(), b"\0"].concat();
            frame.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            frame.extend_from_slice(&body);
            let d = insp.on_client(&frame);
            assert!(
                d.forward.is_empty() && d.reply_to_client.first() == Some(&b'E'),
                "PG must reject unsafe GUC mutation without forwarding: {sql}"
            );
        }

        // 3. PG pipelining guard: second Query while awaiting ReadyForQuery after safe SET closes.
        let pg_no_drop = CompiledProtocolPolicy::compile(
            "pg-no-drop",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mk_q = |sql: &str| {
            let body = [sql.as_bytes(), b"\0"].concat();
            let mut f = vec![b'Q'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mut pipelined = mk_q("SET client_encoding = 'UTF8'");
        pipelined.extend_from_slice(&mk_q("SELECT 1"));
        let d = insp.on_client(&pipelined);
        assert!(
            d.close,
            "pipelined query behind SET client_encoding must close"
        );
        assert!(
            d.forward.is_empty(),
            "close decision must not forward bytes upstream"
        );

        // 4. PG upstream ParameterStatus standard_conforming_strings=off and backslash_quote=on close.
        for ps_body in [
            b"standard_conforming_strings\0off\0".as_slice(),
            b"backslash_quote\0on\0".as_slice(),
        ] {
            let mut insp = PostgresInspector::new(
                peer,
                "u".into(),
                "db".into(),
                pg_ro.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let mut ps = vec![b'S'];
            ps.extend_from_slice(&((4 + ps_body.len()) as u32).to_be_bytes());
            ps.extend_from_slice(ps_body);
            let up = insp.on_upstream(&ps);
            assert!(up.close && up.forward.is_empty());
        }

        // 5. MySQL conditional comment and backslash-escaped string encoding mutation blocked.
        let mysql_ro = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        for sql in [
            "/*!50000 SET NAMES gbk */",
            "SELECT 'a\\''; SET character_set_client = gbk",
        ] {
            let mut insp = MysqlInspector::new(
                peer,
                mysql_ro.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let payload = [b"\x03".as_slice(), sql.as_bytes()].concat();
            let len = payload.len();
            let mut pkt = vec![
                (len & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                ((len >> 16) & 0xff) as u8,
                0,
            ];
            pkt.extend_from_slice(&payload);
            let d = insp.on_client(&pkt);
            assert!(
                d.close && d.forward.is_empty(),
                "MySQL must close on encoding bypass: {sql}"
            );
        }
    }

    #[test]
    fn pass8_wave8a_pg_quotecontinue_pipelined_barriers_and_mysql_ansi_quotes() {
        let peer: SocketAddr = "127.0.0.1:4445".parse().unwrap();
        let metrics = Metrics::new();

        // 1. PG multiline escape-string continuation (`quotecontinue`) inherits `<xe>`
        //    backslash escaping across newline + comment while subsequent ordinary literals do not.
        let pg_cont_sql = "SELECT E'a' -- c\n 'b\\'\"' , 'c\\' ; DROP TABLE t; -- \"'";
        let verbs = sql_statement_verbs_for(pg_cont_sql, SqlDialect::Postgres);
        assert!(
            verbs.iter().any(|v| v == "DROP"),
            "PG quotecontinue must detect DROP after newline-continued E'...' literal: {verbs:?}"
        );
        let pg_cont_enc = "SELECT E'a'\n'b\\'\"', 'c\\'; SET client_encoding = 'GBK'; -- \"'";
        assert!(
            postgres_changes_encoding_unsafely(pg_cont_enc),
            "PG quotecontinue must detect hidden SET client_encoding"
        );

        // 2. PG pipelined ReadyForQuery ('Z'): first 'Z' from earlier benign query must NOT
        //    clear param_barrier_syncs armed by a second pipelined SET query.
        let pg_no_drop = CompiledProtocolPolicy::compile(
            "pg-no-drop",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        let mk_q = |sql: &str| {
            let body = [sql.as_bytes(), b"\0"].concat();
            let mut f = vec![b'Q'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_ready = || vec![b'Z', 0, 0, 0, 5, b'I'];
        let mut insp = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut batch = mk_q("SELECT 1");
        batch.extend_from_slice(&mk_q("SET client_encoding = 'UTF8'"));
        let d1 = insp.on_client(&batch);
        assert!(!d1.close && d1.forward.len() == batch.len());
        // Upstream sends first 'Z' (for SELECT 1); barrier for SET must remain active!
        let _ = insp.on_upstream(&mk_ready());
        let d2 = insp.on_client(&mk_q("SELECT 2"));
        assert!(
            d2.close && d2.forward.is_empty(),
            "query after only 1st ReadyForQuery must close while SET is still in flight"
        );

        // 3. PG extended-query Parse + Sync -> ReadyForQuery, then Bind + Execute + Query pipeline.
        let mut insp_ext = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mk_parse = |stmt: &str, sql: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(sql.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes());
            let mut f = vec![b'P'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_bind = |portal: &str, stmt: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            let mut f = vec![b'B'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_exec = |portal: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
            let mut f = vec![b'E'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_sync = || vec![b'S', 0, 0, 0, 4];

        let mut prep = mk_parse("s1", "SET client_encoding = 'UTF8'");
        prep.extend_from_slice(&mk_sync());
        let r_prep = insp_ext.on_client(&prep);
        assert!(!r_prep.close);
        let _ = insp_ext.on_upstream(&mk_ready());

        // Now Bind + Execute(s1) + pipelined Query must close without forwarding!
        let mut exec_pipe = mk_bind("p1", "s1");
        exec_pipe.extend_from_slice(&mk_exec("p1"));
        exec_pipe.extend_from_slice(&mk_q("SELECT 2"));
        let r_exec = insp_ext.on_client(&exec_pipe);
        assert!(
            r_exec.close && r_exec.forward.is_empty(),
            "pipelined Query behind extended Execute of state-changing prepared stmt must close"
        );

        // 4. MySQL ANSI_QUOTES asymmetric quoting (`"` escapes off, `'` escapes on)
        //    and double-quoted system variables / USE databases.
        let ansi_sql = "SELECT \"a\\\" , 'b\\''; DROP TABLE t; -- ' \"";
        let mysql_verbs = sql_statement_verbs_for(ansi_sql, SqlDialect::Mysql);
        assert!(
            mysql_verbs.iter().any(|v| v == "DROP"),
            "MySQL ANSI_QUOTES asymmetric quoting must detect DROP: {mysql_verbs:?}"
        );
        let ansi_use = "SELECT \"a\\\" , 'b\\''; USE \"secret_db\"; -- ' \"";
        let mysql_dbs = extract_mysql_use_databases(ansi_use);
        assert!(
            mysql_dbs.iter().any(|d| d == "secret_db"),
            "MySQL ANSI_QUOTES USE extraction must find double-quoted secret_db: {mysql_dbs:?}"
        );
        assert!(
            mysql_set_changes_charset_unsafely("SET \"character_set_client\" = 'gbk'"),
            "MySQL ANSI_QUOTES double-quoted system variable must be detected"
        );
        assert!(
            mysql_set_changes_charset_unsafely("SET \"sql_mode\" = 'ANSI_QUOTES'"),
            "MySQL ANSI_QUOTES double-quoted sql_mode must be detected"
        );
    }

    #[test]
    fn pass10_wave10a_pg_mysql_vt_cr_protocol41_and_server_confirmed_ext() {
        let peer: SocketAddr = "127.0.0.1:54399".parse().unwrap();
        let metrics = Metrics::new();

        // 1. Vertical tab (0x0B) whitespace must not bypass SQL verb or USE extraction.
        for dialect in [SqlDialect::Postgres, SqlDialect::Mysql] {
            let verbs = sql_statement_verbs_for("\x0bDROP TABLE users", dialect);
            assert!(
                verbs.iter().any(|v| v == "DROP"),
                "0x0B leading whitespace must not hide DROP in {dialect:?}: {verbs:?}"
            );
            let verbs2 = sql_statement_verbs_for("SELECT 1;\x0bDELETE FROM users", dialect);
            assert!(
                verbs2.iter().any(|v| v == "DELETE"),
                "0x0B after semicolon must not hide DELETE in {dialect:?}: {verbs2:?}"
            );
        }
        let vt_use = extract_mysql_use_databases("\x0bUSE\x0bsecret_db");
        assert!(
            vt_use.iter().any(|d| d == "secret_db"),
            "0x0B around USE must extract secret_db: {vt_use:?}"
        );
        // Unexpected ASCII control bytes outside quotes/comments fail closed.
        assert!(inspect_sql_verbs("\x01SELECT 1", SqlDialect::Postgres, true).is_err());

        // 2. PostgreSQL `--` comments terminate on bare CR (`\r`, 0x0D) as well as LF.
        let cr_verbs = sql_statement_verbs_for(
            "SELECT 1; -- comment\rDROP TABLE users",
            SqlDialect::Postgres,
        );
        assert!(
            cr_verbs.iter().any(|v| v == "DROP"),
            "PG bare CR must end `--` comment and expose DROP: {cr_verbs:?}"
        );
        assert!(
            postgres_changes_encoding_unsafely("SELECT 1; -- comment\rSET client_encoding = 'GBK'"),
            "PG bare CR after `--` must expose SET client_encoding"
        );

        // 3. PostgreSQL startup ReadyForQuery ('Z') barrier and server-confirmed Extended Query state.
        let pg_no_drop = CompiledProtocolPolicy::compile(
            "pg-wave10a",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["DROP".into()],
                ..Default::default()
            },
        );
        let mk_q = |sql: &str| {
            let body = [sql.as_bytes(), b"\0"].concat();
            let mut f = vec![b'Q'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_parse = |stmt: &str, sql: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(sql.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u16.to_be_bytes());
            let mut f = vec![b'P'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_bind = |portal: &str, stmt: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(stmt.as_bytes());
            body.push(0);
            body.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            let mut f = vec![b'B'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_exec = |portal: &str| {
            let mut body = Vec::new();
            body.extend_from_slice(portal.as_bytes());
            body.push(0);
            body.extend_from_slice(&0u32.to_be_bytes());
            let mut f = vec![b'E'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_close = |target: u8, name: &str| {
            let mut body = vec![target];
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            let mut f = vec![b'C'];
            f.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
            f.extend_from_slice(&body);
            f
        };
        let mk_sync = || vec![b'S', 0, 0, 0, 4];
        let mk_ready = || vec![b'Z', 0, 0, 0, 5, b'I'];
        let mk_err = || vec![b'E', 0, 0, 0, 5, 0];
        let mk_close_ok = || vec![b'3', 0, 0, 0, 4];

        // 3a. Premature query before startup ReadyForQuery ('Z') is rejected.
        let mut insp_pre = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let pre = insp_pre.on_client(&mk_q("SELECT 1"));
        assert!(
            pre.close && pre.forward.is_empty(),
            "query before startup ReadyForQuery must fail closed"
        );

        // 3b. Duplicate named Parse/Bind and error-ignored Close must NOT evict state-changing stmt.
        let mut insp = PostgresInspector::new(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        // Feed startup ReadyForQuery.
        assert!(!insp.on_upstream(&mk_ready()).close);
        // Prepare state-changing named statement "s1" + Sync -> ParseComplete + ReadyForQuery.
        let mut step1 = mk_parse("s1", "SET client_encoding = 'UTF8'");
        step1.extend_from_slice(&mk_sync());
        assert!(!insp.on_client(&step1).close);
        assert!(!insp.on_upstream(&[b'1', 0, 0, 0, 4]).close);
        assert!(!insp.on_upstream(&mk_ready()).close);

        // Duplicate named Parse("s1", "SELECT 1") fails on server (42P05) + trailing Close('S', "s1")
        // is ignored in error-ignore mode until Sync -> server returns ErrorResponse + ReadyForQuery.
        let mut step2 = mk_parse("s1", "SELECT 1");
        step2.extend_from_slice(&mk_close(b'S', "s1"));
        step2.extend_from_slice(&mk_sync());
        assert!(!insp.on_client(&step2).close);
        assert!(!insp.on_upstream(&mk_err()).close);
        assert!(!insp.on_upstream(&mk_ready()).close);

        // "s1" is still alive on server -> Bind + Execute + Sync + pipelined SELECT must close!
        let mut step3 = mk_bind("p1", "s1");
        step3.extend_from_slice(&mk_exec("p1"));
        step3.extend_from_slice(&mk_sync());
        step3.extend_from_slice(&mk_q("SELECT 2"));
        let r3 = insp.on_client(&step3);
        assert!(
            r3.close && r3.forward.is_empty(),
            "state-changing s1 must stay tracked after failed duplicate Parse and error-ignored Close"
        );

        // 3c. Server-confirmed CloseComplete ('3') DOES clear "s1" so subsequent Bind+Exec+Q succeeds.
        let mut insp2 = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_no_drop,
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut p1 = mk_parse("s1", "SET client_encoding = 'UTF8'");
        p1.extend_from_slice(&mk_sync());
        assert!(!insp2.on_client(&p1).close);
        let _ = insp2.on_upstream(&[b'1', 0, 0, 0, 4]);
        let _ = insp2.on_upstream(&mk_ready());
        let mut c1 = mk_close(b'S', "s1");
        c1.extend_from_slice(&mk_sync());
        assert!(!insp2.on_client(&c1).close);
        let _ = insp2.on_upstream(&mk_close_ok());
        let _ = insp2.on_upstream(&mk_ready());
        let mut benign = mk_parse("s1", "SELECT 1");
        benign.extend_from_slice(&mk_bind("p1", "s1"));
        benign.extend_from_slice(&mk_exec("p1"));
        benign.extend_from_slice(&mk_sync());
        benign.extend_from_slice(&mk_q("SELECT 2"));
        assert!(!insp2.on_client(&benign).close);

        // 4. MySQL HandshakeResponse320 downgrade (missing MYSQL_CLIENT_PROTOCOL_41) is rejected.
        let mysql_policy = CompiledProtocolPolicy::compile(
            "mysql-proto41",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                allowed_users: vec!["ro_user".into()],
                ..Default::default()
            },
        );
        let mut m_insp =
            MysqlInspector::new(peer, mysql_policy, ProtocolMetrics::from_metrics(&metrics));
        let _ = m_insp.on_upstream(&[7, 0, 0, 0, 0x0a, b'8', 0, 0, 0, 0, 0]);
        // 32+ byte packet lacking MYSQL_CLIENT_PROTOCOL_41 (0x0200), padded to bypass length check.
        let mut hs320 = Vec::new();
        let flags320: u32 = MYSQL_CLIENT_SECURE_CONNECTION; // missing MYSQL_CLIENT_PROTOCOL_41!
        hs320.extend_from_slice(&flags320.to_le_bytes());
        hs320.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs320.push(45);
        hs320.extend_from_slice(&[0u8; 23]);
        hs320.extend_from_slice(b"ro_user\0\0");
        let mut pkt320 = vec![hs320.len() as u8, 0, 0, 1];
        pkt320.extend_from_slice(&hs320);
        let m_act = m_insp.on_client(&pkt320);
        assert!(
            m_act.close && m_act.forward.is_empty(),
            "MySQL handshake missing CLIENT_PROTOCOL_41 must fail closed"
        );
    }

    #[test]
    fn pass12_wave12a_explain_describe_refresh_and_redis_auth_lockout() {
        let peer: SocketAddr = "127.0.0.1:4447".parse().unwrap();
        let metrics = Metrics::new();

        // 1. MySQL EXPLAIN/DESCRIBE/DESC ANALYZE & FORMAT=TREE & FOR SCHEMA bypasses blocked.
        let mysql_ro = CompiledProtocolPolicy::compile(
            "mysql-ro",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mysql_block = CompiledProtocolPolicy::compile(
            "mysql-block",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                blocked_commands: vec!["DELETE".into(), "UPDATE".into()],
                ..Default::default()
            },
        );
        for sql in [
            "EXPLAIN ANALYZE FORMAT=TREE DELETE t1 FROM users AS t1 JOIN users AS t2 ON t1.id = t2.id",
            "EXPLAIN ANALYZE FORMAT=TREE UPDATE users AS t1 JOIN users AS t2 ON t1.id = t2.id SET t1.role = 'admin'",
            "DESC ANALYZE DELETE t1 FROM users AS t1 JOIN users AS t2 ON t1.id = t2.id",
            "DESCRIBE ANALYZE UPDATE users AS t1 JOIN users AS t2 ON t1.id = t2.id SET t1.role = 'admin'",
            "EXPLAIN FOR SCHEMA orders DELETE FROM users",
        ] {
            let verbs = sql_statement_verbs_for(sql, SqlDialect::Mysql);
            assert!(
                verbs.iter().any(|v| mysql_ro.sql_verb_blocked(v)),
                "MySQL read_only must block: {sql} (verbs={verbs:?})"
            );
            assert!(
                verbs.iter().any(|v| mysql_block.sql_verb_blocked(v)),
                "MySQL blocked_commands must block: {sql} (verbs={verbs:?})"
            );
        }
        // Benign DESCRIBE/EXPLAIN still allowed under read_only.
        for benign in [
            "DESCRIBE users",
            "DESC users id",
            "EXPLAIN FORMAT=JSON SELECT * FROM users",
            "EXPLAIN SELECT update_count FROM stats",
        ] {
            let verbs = sql_statement_verbs_for(benign, SqlDialect::Mysql);
            assert!(
                verbs.iter().all(|v| !mysql_ro.sql_verb_blocked(v)),
                "benign MySQL EXPLAIN/DESCRIBE must stay allowed: {benign} (verbs={verbs:?})"
            );
        }

        // 2. PostgreSQL EXPLAIN (ANALYZE) REFRESH MATERIALIZED VIEW blocked.
        let pg_ro = CompiledProtocolPolicy::compile(
            "pg-ro",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let pg_block = CompiledProtocolPolicy::compile(
            "pg-block",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                blocked_commands: vec!["REFRESH".into()],
                ..Default::default()
            },
        );
        for sql in [
            "EXPLAIN (ANALYZE) REFRESH MATERIALIZED VIEW public.mv WITH NO DATA",
            "EXPLAIN ANALYZE REFRESH MATERIALIZED VIEW public.mv",
            "REFRESH MATERIALIZED VIEW public.mv",
        ] {
            let verbs = sql_statement_verbs_for(sql, SqlDialect::Postgres);
            assert!(
                verbs.iter().any(|v| pg_ro.sql_verb_blocked(v)),
                "PG read_only must block: {sql} (verbs={verbs:?})"
            );
            assert!(
                verbs.iter().any(|v| pg_block.sql_verb_blocked(v)),
                "PG blocked_commands must block: {sql} (verbs={verbs:?})"
            );
        }
        let pg_benign_verbs = sql_statement_verbs_for(
            "EXPLAIN (BUFFERS, FORMAT JSON) SELECT 1",
            SqlDialect::Postgres,
        );
        assert!(pg_benign_verbs.iter().all(|v| !pg_ro.sql_verb_blocked(v)));

        // 3. Redis max_auth_failures cannot be bypassed via:
        //    (a) pipelined AUTH + SUBSCRIBE,
        //    (b) excessive pipelined AUTH bursts,
        //    (c) MULTI / AUTH / EXEC,
        //    (d) UNSUBSCRIBE c1..cN + AUTH,
        //    (e) CLIENT REPLY OFF + AUTH,
        //    (f) RESP3 out-of-band push `>` frame before -WRONGPASS.
        let redis_policy = CompiledProtocolPolicy::compile(
            "redis-auth",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                read_only: true,
                max_auth_failures: 2,
                ..Default::default()
            },
        );

        // (a) Pipelined 2x AUTH + SUBSCRIBE: upstream must still count both -WRONGPASS and close.
        let mut r1 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let c1 = r1.on_client(b"AUTH g1\r\nAUTH g2\r\nSUBSCRIBE ch\r\n");
        assert!(!c1.close);
        let u1 = r1.on_upstream(b"-WRONGPASS bad\r\n-WRONGPASS bad\r\n");
        assert!(
            u1.close,
            "pipelined AUTH + SUBSCRIBE must still enforce max_auth_failures"
        );

        // (b) Pipelining more than max_auth_failures AUTH attempts closes immediately on client side.
        let mut r2 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let c2 = r2.on_client(b"AUTH g1\r\nAUTH g2\r\nAUTH g3\r\n");
        assert!(c2.close);

        // (c) MULTI + AUTH blocked immediately.
        let mut r3 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r3.on_client(b"MULTI\r\n").close);
        let c3 = r3.on_client(b"AUTH admin guess\r\n");
        assert!(c3.close && c3.forward.is_empty());

        // (d) UNSUBSCRIBE c1 c2 + AUTH blocked immediately.
        let mut r4 = RedisInspector::new(
            peer,
            redis_policy.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r4.on_client(b"UNSUBSCRIBE c1 c2\r\n").close);
        let c4 = r4.on_client(b"AUTH admin guess\r\n");
        assert!(c4.close && c4.forward.is_empty());

        // (e) CLIENT REPLY OFF + AUTH blocked immediately (when CLIENT allowed).
        let redis_auth_only = CompiledProtocolPolicy::compile(
            "redis-auth-only",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                max_auth_failures: 2,
                ..Default::default()
            },
        );
        let mut r5 = RedisInspector::new(
            peer,
            redis_auth_only.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r5.on_client(b"CLIENT REPLY OFF\r\n").close);
        let c5 = r5.on_client(b"AUTH admin guess\r\n");
        assert!(c5.close && c5.forward.is_empty());

        // (f) RESP3 push frame `>` does not consume pending AUTH slot.
        let mut r6 = RedisInspector::new(
            peer,
            redis_auth_only,
            ProtocolMetrics::from_metrics(&metrics),
        );
        assert!(!r6.on_client(b"AUTH g1\r\nAUTH g2\r\n").close);
        let u6 = r6
            .on_upstream(b">2\r\n$10\r\ninvalidate\r\n*0\r\n-WRONGPASS bad\r\n-WRONGPASS bad\r\n");
        assert!(
            u6.close,
            "RESP3 push frame must not consume AUTH slot and bypass lockout"
        );
    }

    #[test]
    fn pass13_protocols_postgres_mysql_redis_hardening() {
        let metrics = Metrics::new();
        let peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();

        // 1. PostgreSQL: NAMEDATALEN (>63B) rejected on Parse, Bind, Execute, Close;
        //    oversized Close (>1MiB) fails closed; replication startup param blocked.
        let pg_pol = CompiledProtocolPolicy::compile(
            "pg-p13",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut pg = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_pol.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let long_name = "a".repeat(64);
        let mut parse_frame = vec![b'P'];
        let mut body = Vec::new();
        body.extend_from_slice(long_name.as_bytes());
        body.push(0);
        body.extend_from_slice(b"SELECT 1\0");
        body.extend_from_slice(&0u16.to_be_bytes());
        parse_frame.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
        parse_frame.extend_from_slice(&body);
        assert!(
            pg.on_client(&parse_frame).close,
            "PG Parse stmt name > 63 bytes must fail closed"
        );

        let mut pg_close = PostgresInspector::new_ready(
            peer,
            "u".into(),
            "db".into(),
            pg_pol.clone(),
            ProtocolMetrics::from_metrics(&metrics),
        );
        let mut huge_close = vec![b'C'];
        huge_close.extend_from_slice(&((MAX_INSPECT_FRAME + 16) as u32).to_be_bytes());
        assert!(
            pg_close.on_client(&huge_close).close,
            "oversized PG Close frame must fail closed"
        );

        // PG StartupMessage with replication=database must be rejected under allowed_databases or SQL policy.
        let pg_db_pol = CompiledProtocolPolicy::compile(
            "pg-db",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                allowed_databases: vec!["app".into()],
                ..Default::default()
            },
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let (mut client_end, mut proxy_end) = tokio::io::duplex(4096);
            let mut startup_body = Vec::new();
            startup_body.extend_from_slice(&196_608u32.to_be_bytes());
            startup_body.extend_from_slice(b"user\0u\0database\0app\0replication\0database\0\0");
            let mut startup_frame = ((4 + startup_body.len()) as u32).to_be_bytes().to_vec();
            startup_frame.extend_from_slice(&startup_body);
            client_end.write_all(&startup_frame).await.unwrap();
            let outcome = pre_connect_postgres(
                &mut proxy_end,
                peer,
                pg_db_pol,
                ProtocolMetrics::from_metrics(&metrics),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            assert!(
                matches!(outcome, PreConnectOutcome::Blocked(_)),
                "PG replication=database startup param must be rejected"
            );
        });

        // 2. SQL lexer: PostgreSQL quoted EXPLAIN ("analyze") / U&"..." & MariaDB ANALYZE DML.
        let pg_q = sql_statement_verbs_for(
            "EXPLAIN (\"analyze\") DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(pg_q.contains(&"ANALYZE".to_string()), "got {pg_q:?}");
        assert!(pg_q.contains(&"DELETE".to_string()), "got {pg_q:?}");

        let pg_u = sql_statement_verbs_for(
            "EXPLAIN (U&\"anal\\0079ze\") DELETE FROM users",
            SqlDialect::Postgres,
        );
        assert!(pg_u.contains(&"ANALYZE".to_string()), "got {pg_u:?}");
        assert!(pg_u.contains(&"DELETE".to_string()), "got {pg_u:?}");

        let maria =
            sql_statement_verbs_for("ANALYZE FORMAT=JSON DELETE FROM users", SqlDialect::Mysql);
        assert!(maria.contains(&"DELETE".to_string()), "got {maria:?}");
        let maria_tbl = sql_statement_verbs_for("ANALYZE TABLE users", SqlDialect::Mysql);
        assert_eq!(maria_tbl, vec!["ANALYZE"]);

        // 3. MySQL post-auth binary opcode allowlist blocks COM_BINLOG_DUMP (0x12) & COM_CLONE (0x21).
        let my_pol = CompiledProtocolPolicy::compile(
            "my-p13",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut my = MysqlInspector::new(peer, my_pol, ProtocolMetrics::from_metrics(&metrics));
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        let mut pkt = vec![hs.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&hs);
        assert!(!my.on_client(&pkt).close);
        let _ = my.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        for bad_op in [0x12u8, 0x13, 0x15, 0x1e, 0x21, 0x22] {
            let frame = [1u8, 0, 0, 0, bad_op];
            let act = my.on_client(&frame);
            assert!(
                act.forward.is_empty() && act.reply_to_client[4] == 0xff,
                "MySQL opcode 0x{bad_op:02x} must be blocked"
            );
        }
        // Safe allowlisted COM_PING (0x0e) stays allowed.
        let ping = [1u8, 0, 0, 0, 0x0e];
        let ping_act = my.on_client(&ping);
        assert_eq!(ping_act.forward.as_ref(), &ping);

        // 4. Redis streaming upstream framer handles >1MiB bulk INSIDE array in O(1) memory,
        //    and 1-byte trickle client+upstream frames parse identically without O(N²).
        let rd_pol = CompiledProtocolPolicy::compile(
            "rd-p13",
            TcpProtocol::Redis,
            &ProtocolPolicy {
                read_only: true,
                max_auth_failures: 1,
                ..Default::default()
            },
        );
        let mut rd = RedisInspector::new(peer, rd_pol, ProtocolMetrics::from_metrics(&metrics));
        // Feed client command 1 byte at a time: GET big + AUTH bad
        let client_wire = b"*2\r\n$3\r\nGET\r\n$3\r\nbig\r\n*2\r\n$4\r\nAUTH\r\n$3\r\nbad\r\n";
        let mut forwarded_c = Vec::new();
        for b in client_wire {
            let act = rd.on_client(&[*b]);
            assert!(!act.close);
            forwarded_c.extend_from_slice(&act.forward);
        }
        assert_eq!(forwarded_c, client_wire);

        // Upstream sends *1\r\n followed by a 2 MiB bulk string inside the array,
        // streamed in chunks, followed by -WRONGPASS for the pipelined AUTH.
        let big_len = 2 * 1024 * 1024;
        let hdr = format!("*1\r\n${big_len}\r\n");
        let a_hdr = rd.on_upstream(hdr.as_bytes());
        assert!(!a_hdr.close);
        assert_eq!(a_hdr.forward.as_ref(), hdr.as_bytes());
        assert!(
            rd.upstream_buf.is_empty(),
            "header must stream without buffering"
        );
        let chunk = vec![b'x'; 65_536];
        for _ in 0..(big_len / chunk.len()) {
            let a = rd.on_upstream(&chunk);
            assert!(!a.close);
            assert_eq!(a.forward.len(), chunk.len());
            assert!(
                rd.upstream_buf.is_empty(),
                "bulk payload must stream in O(1) memory"
            );
        }
        let tail = rd.on_upstream(b"\r\n-WRONGPASS invalid\r\n");
        assert!(
            tail.close,
            "AUTH failure right after streamed >1MiB array reply must still trigger lockout"
        );
    }

    #[test]
    fn pass14_oversized_pg_bind_alignment_and_mysql_allowlist() {
        let peer: SocketAddr = "127.0.0.1:41414".parse().unwrap();
        let metrics = crate::metrics::Metrics::new();

        // 1. PostgreSQL: oversized (>1MiB) Bind under SQL policy must still
        //    push to `pending_bind_clears` so its BindComplete does not shift
        //    the queue and prematurely clear a later Bind's pending clear.
        let pg_pol = CompiledProtocolPolicy::compile(
            "pg-p14",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut pg = PostgresInspector::new(
            peer,
            "app".into(),
            "mydb".into(),
            pg_pol,
            ProtocolMetrics::from_metrics(&metrics),
        );
        // ReadyForQuery ('Z', len=5, 'I') so post-auth framing is active.
        assert!(!pg.on_upstream(b"Z\x00\x00\x00\x05I").close);

        // Send an oversized Bind header (declared len = MAX_INSPECT_FRAME + 64).
        let big_len = (MAX_INSPECT_FRAME + 64) as u32;
        let mut big_bind = Vec::with_capacity(64);
        big_bind.push(b'B');
        big_bind.extend_from_slice(&big_len.to_be_bytes());
        big_bind.extend_from_slice(b"p1\0s1\0\0\0\0\0\0\0");
        let act = pg.on_client(&big_bind);
        assert!(!act.close, "oversized Bind may stream in skip mode");
        assert_eq!(
            pg.pending_bind_clears.len(),
            1,
            "oversized Bind must record a pending_bind_clears slot"
        );
        assert!(
            pg.has_unsynced_ext_ops,
            "oversized Bind must mark unsynced extended ops"
        );
        // Drain the rest of the oversized Bind payload.
        let remaining = (big_len as usize + 1) - big_bind.len();
        let drain_chunk = vec![b'a'; remaining];
        assert!(!pg.on_client(&drain_chunk).close);
        // Upstream replies BindComplete ('2', len=4) -> consumes the oversized Bind's slot.
        assert!(!pg.on_upstream(b"2\x00\x00\x00\x04").close);
        assert!(pg.pending_bind_clears.is_empty());

        // Oversized Execute/Describe/Sync/Flush must fail closed (never skip-mode).
        for tag in *b"EDSHQPCF" {
            let mut pg2 = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                CompiledProtocolPolicy::compile(
                    "pg-p14-ctl",
                    TcpProtocol::Postgres,
                    &ProtocolPolicy {
                        read_only: true,
                        ..Default::default()
                    },
                ),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!pg2.on_upstream(b"Z\x00\x00\x00\x05I").close);
            let mut big_ctl = Vec::new();
            big_ctl.push(tag);
            big_ctl.extend_from_slice(&((MAX_INSPECT_FRAME + 32) as u32).to_be_bytes());
            big_ctl.extend_from_slice(&[0u8; 32]);
            let a = pg2.on_client(&big_ctl);
            assert!(
                a.close && a.forward.is_empty(),
                "oversized PG control frame '{}' must fail closed",
                tag as char
            );
        }

        // 2. MySQL: oversized (>1MiB) post-auth frames must enforce the opcode
        //    allowlist (only 0x17 COM_STMT_EXECUTE and 0x18 COM_STMT_SEND_LONG_DATA
        //    may stream oversized under policy; 0x12/0x13/0x15/0x1e/0x21 must block).
        let my_pol = CompiledProtocolPolicy::compile(
            "my-p14",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        let mut hs_pkt = vec![hs.len() as u8, 0, 0, 1];
        hs_pkt.extend_from_slice(&hs);

        let oversized_len: u32 = (MAX_INSPECT_FRAME + 64) as u32;
        let len_le = oversized_len.to_le_bytes();
        for bad_op in [0x03u8, 0x12, 0x13, 0x15, 0x16, 0x1e, 0x21] {
            let mut my = MysqlInspector::new(
                peer,
                my_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!my.on_client(&hs_pkt).close);
            let _ = my.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
            let hdr = [len_le[0], len_le[1], len_le[2], 0, bad_op, 0, 0, 0];
            let a = my.on_client(&hdr);
            assert!(
                a.close && a.forward.is_empty(),
                "oversized MySQL opcode 0x{bad_op:02x} must fail closed"
            );
        }
        // Oversized COM_STMT_SEND_LONG_DATA (0x18) is allowed to stream.
        let mut my_ok = MysqlInspector::new(peer, my_pol, ProtocolMetrics::from_metrics(&metrics));
        assert!(!my_ok.on_client(&hs_pkt).close);
        let _ = my_ok.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
        let ok_hdr = [len_le[0], len_le[1], len_le[2], 0, 0x18, 1, 0, 0, 0, 0, 0];
        let a_ok = my_ok.on_client(&ok_hdr);
        assert!(
            !a_ok.close && a_ok.forward.as_ref() == ok_hdr,
            "oversized COM_STMT_SEND_LONG_DATA (0x18) should be allowed to stream"
        );
    }

    #[test]
    fn exhaustive_256_opcode_and_tag_sweep_mysql_and_postgres() {
        let peer: SocketAddr = "127.0.0.1:41415".parse().unwrap();
        let metrics = crate::metrics::Metrics::new();

        // ── 1. Exhaustive MySQL 0x00..=0xFF sweep (normal + oversized) ──────
        let my_pol = CompiledProtocolPolicy::compile(
            "my-sweep",
            TcpProtocol::Mysql,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let mut hs = Vec::new();
        let flags = MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SECURE_CONNECTION;
        hs.extend_from_slice(&flags.to_le_bytes());
        hs.extend_from_slice(&16_777_216u32.to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"app\0");
        hs.push(0);
        let mut hs_pkt = vec![hs.len() as u8, 0, 0, 1];
        hs_pkt.extend_from_slice(&hs);

        let make_mysql = || {
            let mut my = MysqlInspector::new(
                peer,
                my_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!my.on_client(&hs_pkt).close);
            let _ = my.on_upstream(&[7, 0, 0, 2, 0x00, 0, 0, 2, 0, 0, 0]);
            my
        };

        // Explicit normal-size safe read-only / connection-control opcodes.
        // Note: 0x03 (COM_QUERY) & 0x16 (COM_STMT_PREPARE) are tested with a
        // write statement ("INSERT INTO t VALUES (1)") so they MUST also block;
        // 0x17 (COM_STMT_EXECUTE) is tested with an unknown stmt_id so it fails
        // closed too unless prepared.
        let allowed_normal_mysql: &[u8] = &[
            0x01, // COM_QUIT
            0x02, // COM_INIT_DB (valid db name)
            0x04, // COM_FIELD_LIST
            0x09, // COM_STATISTICS
            0x0e, // COM_PING
            0x11, // COM_CHANGE_USER (ACL + safe charset checked, resets auth state)
            0x17, // COM_STMT_EXECUTE (executes only statements vetted by COM_STMT_PREPARE 0x16)
            0x18, // COM_STMT_SEND_LONG_DATA
            0x19, // COM_STMT_CLOSE
            0x1a, // COM_STMT_RESET
            0x1b, // COM_SET_OPTION (toggles multi-statements; parser inspects all `;`-separated statements)
            0x1c, // COM_STMT_FETCH
            0x1f, // COM_RESET_CONNECTION
        ];
        // Explicit oversized (> MAX_INSPECT_FRAME) allowlist under read_only policy.
        let allowed_oversized_mysql: &[u8] = &[
            0x17, // COM_STMT_EXECUTE (only when prepared stmt_id is known/safe or checked)
            0x18, // COM_STMT_SEND_LONG_DATA
        ];

        let oversized_len: u32 = (MAX_INSPECT_FRAME + 64) as u32;
        let len_le = oversized_len.to_le_bytes();

        for op in 0x00u8..=0xFF {
            // Normal frame with write-like payload (or minimal valid payload).
            let mut my = make_mysql();
            let payload: Vec<u8> = match op {
                0x03 | 0x16 => {
                    let mut v = vec![op];
                    v.extend_from_slice(b"INSERT INTO t VALUES (1)");
                    v
                }
                0x02 => vec![op, b'd', b'b'],
                _ => vec![op, 1, 0, 0, 0, 0, 0, 0, 0],
            };
            let mut pkt = vec![payload.len() as u8, 0, 0, 0];
            pkt.extend_from_slice(&payload);
            let act = my.on_client(&pkt);
            if !allowed_normal_mysql.contains(&op) {
                assert!(
                    act.forward.is_empty() && (act.close || !act.reply_to_client.is_empty()),
                    "MySQL normal opcode 0x{op:02x} bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    act.close,
                    act.forward.len(),
                    act.reply_to_client.len()
                );
            }

            // Oversized frame (> MAX_INSPECT_FRAME).
            let mut my_big = make_mysql();
            let hdr = [len_le[0], len_le[1], len_le[2], 0, op, 9, 0, 0, 0, 0, 0];
            let act_big = my_big.on_client(&hdr);
            if !allowed_oversized_mysql.contains(&op) {
                assert!(
                    act_big.forward.is_empty()
                        && (act_big.close || !act_big.reply_to_client.is_empty()),
                    "MySQL oversized opcode 0x{op:02x} bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    act_big.close,
                    act_big.forward.len(),
                    act_big.reply_to_client.len()
                );
            }
        }

        // Verify MySQL 0x11 (COM_CHANGE_USER) STILL blocks unsafe GBK charset (28).
        {
            let mut m = make_mysql();
            let mut payload = vec![0x11u8];
            payload.extend_from_slice(b"app\0"); // user
            payload.push(0); // auth_len = 0
            payload.extend_from_slice(b"mydb\0"); // db
            payload.extend_from_slice(&28u16.to_le_bytes()); // GBK (unsafe multibyte charset)
            let mut pkt = Vec::with_capacity(4 + payload.len());
            let len = payload.len();
            pkt.push((len & 0xff) as u8);
            pkt.push(((len >> 8) & 0xff) as u8);
            pkt.push(((len >> 16) & 0xff) as u8);
            pkt.push(0);
            pkt.extend_from_slice(&payload);
            let act = m.on_client(&pkt);
            assert!(
                act.forward.is_empty() && (act.close || !act.reply_to_client.is_empty()),
                "MySQL COM_CHANGE_USER with unsafe GBK charset 28 must be blocked"
            );
        }

        // ── 2. Exhaustive PostgreSQL 0x00..=0xFF tag sweep (normal + oversized) ─
        let pg_pol = CompiledProtocolPolicy::compile(
            "pg-sweep",
            TcpProtocol::Postgres,
            &ProtocolPolicy {
                read_only: true,
                ..Default::default()
            },
        );
        let make_pg = || {
            let mut pg = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                pg_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!pg.on_upstream(b"Z\x00\x00\x00\x05I").close);
            pg
        };

        // Normal PG frontend tags allowed with minimal benign/framing payload
        // under read_only policy (Note: 'Q' and 'P' are tested with INSERT SQL
        // so they MUST block; 'E' with unknown portal, 'F' function call, 'd'/'c'/'f'
        // CopyData outside COPY must block).
        let allowed_normal_pg: &[u8] = &[
            b'B', // Bind
            b'C', // Close
            b'D', // Describe
            b'E', // Execute (if empty/benign)
            b'H', // Flush
            b'S', // Sync
            b'X', // Terminate
        ];
        // Oversized (> MAX_INSPECT_FRAME) PG frontend tags: ONLY 'B' (Bind) may
        // enter skip mode (with pending_bind_clears alignment); EVERY other tag
        // 0x00..=0xFF MUST fail closed!
        let allowed_oversized_pg: &[u8] = b"B";

        for tag in 0x00u8..=0xFF {
            // Normal frame
            let mut pg = make_pg();
            let mut body: Vec<u8> = match tag {
                b'Q' => b"INSERT INTO t VALUES (1)\0".to_vec(),
                b'P' => b"s1\0INSERT INTO t VALUES (1)\0\x00\x00".to_vec(),
                _ => vec![0u8; 8],
            };
            let len = (body.len() + 4) as u32;
            let mut frame = Vec::with_capacity(5 + body.len());
            frame.push(tag);
            frame.extend_from_slice(&len.to_be_bytes());
            frame.append(&mut body);
            let act = pg.on_client(&frame);
            if !allowed_normal_pg.contains(&tag) {
                assert!(
                    act.forward.is_empty() && (act.close || !act.reply_to_client.is_empty()),
                    "PG normal tag 0x{tag:02x} ({:?}) bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    tag as char,
                    act.close,
                    act.forward.len(),
                    act.reply_to_client.len()
                );
            }

            // Oversized frame
            let mut pg_big = make_pg();
            let mut big_frame = Vec::with_capacity(37);
            big_frame.push(tag);
            big_frame.extend_from_slice(&((MAX_INSPECT_FRAME + 64) as u32).to_be_bytes());
            big_frame.extend_from_slice(&[0u8; 32]);
            let act_big = pg_big.on_client(&big_frame);
            if !allowed_oversized_pg.contains(&tag) {
                assert!(
                    act_big.forward.is_empty()
                        && (act_big.close || !act_big.reply_to_client.is_empty()),
                    "PG oversized tag 0x{tag:02x} ({:?}) bypassed read_only allowlist (close={}, fwd={}, reply={})",
                    tag as char,
                    act_big.close,
                    act_big.forward.len(),
                    act_big.reply_to_client.len()
                );
            }
        }

        // Verify PG pre-auth 'p' (PasswordMessage) IS still allowed before ReadyForQuery,
        // and non-read-only policies allowing COPY still permit 'd'/'c'/'f' (including oversized 'd').
        {
            let mut pg_pre = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                pg_pol.clone(),
                ProtocolMetrics::from_metrics(&metrics),
            );
            let pw = b"p\x00\x00\x00\x09pass\0";
            let act_pw = pg_pre.on_client(pw);
            assert!(
                !act_pw.close && act_pw.forward.as_ref() == pw,
                "PG pre-auth PasswordMessage 'p' must remain allowed"
            );
            // Any non-auth tag before ReadyForQuery must fail closed.
            let bad_pre = b"Z\x00\x00\x00\x05I";
            let act_bad = pg_pre.on_client(bad_pre);
            assert!(act_bad.close && act_bad.forward.is_empty());

            let copy_pol = CompiledProtocolPolicy::compile(
                "pg-copy",
                TcpProtocol::Postgres,
                &ProtocolPolicy {
                    blocked_commands: vec!["DROP".into()],
                    ..Default::default()
                },
            );
            let mut pg_copy = PostgresInspector::new(
                peer,
                "app".into(),
                "mydb".into(),
                copy_pol,
                ProtocolMetrics::from_metrics(&metrics),
            );
            assert!(!pg_copy.on_upstream(b"Z\x00\x00\x00\x05I").close);
            let copy_data = b"d\x00\x00\x00\x08row\n";
            assert!(!pg_copy.on_client(copy_data).close);
            let mut big_copy = Vec::with_capacity(37);
            big_copy.push(b'd');
            big_copy.extend_from_slice(&((MAX_INSPECT_FRAME + 64) as u32).to_be_bytes());
            big_copy.extend_from_slice(&[b'a'; 32]);
            assert!(!pg_copy.on_client(&big_copy).close);
        }
    }
}
