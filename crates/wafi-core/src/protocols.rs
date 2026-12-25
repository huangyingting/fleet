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
    pub ssh_require_v2: bool,
    pub ssh_allowed_clients: Vec<String>,
    pub ssh_blocked_clients: Vec<String>,
    pub ssh_banner_timeout: Duration,
    pub ssh_tarpit: Duration,
}

impl CompiledProtocolPolicy {
    pub fn compile(listener: &str, protocol: TcpProtocol, raw: &ProtocolPolicy) -> Arc<Self> {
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
    fn sql_verb_blocked(&self, verb_upper: &str) -> bool {
        if self.blocked_commands.iter().any(|b| b == verb_upper) {
            return true;
        }
        self.read_only && is_sql_mutating(verb_upper)
    }

    #[inline]
    fn redis_cmd_blocked(&self, cmd_upper: &str) -> bool {
        if self.blocked_commands.iter().any(|b| b == cmd_upper) {
            return true;
        }
        self.read_only && is_redis_mutating(cmd_upper)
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
// SQL Helpers (comment-aware multi-statement verb extraction)
// ============================================================================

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

/// Extract the leading uppercase SQL keyword of every statement in `sql`
/// (separated by unquoted `;`), skipping whitespace, `--` line comments,
/// `/* ... */` block comments (including nested), and leading `(`.
///
/// Properly tracks single-quoted strings, double-quoted identifiers, and
/// PostgreSQL `$$...$$` / `$tag$...$tag$` dollar-quoted literals so semicolons
/// inside string literals do not produce false statement splits.
pub fn sql_statement_verbs(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut verbs = Vec::new();
    let mut want_verb = true;

    while i < len {
        // Skip whitespace and comments.
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'#' {
            // MySQL line comment
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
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
                break;
            }
            continue;
        }
        if bytes[i] == b';' {
            want_verb = true;
            i += 1;
            continue;
        }
        // Single-quoted string literal
        if bytes[i] == b'\'' {
            want_verb = false;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < len && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Double-quoted identifier / string
        if bytes[i] == b'"' {
            want_verb = false;
            i += 1;
            while i < len {
                if bytes[i] == b'"' {
                    i += 1;
                    if i < len && bytes[i] == b'"' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Postgres dollar-quoted literal `$tag$...$tag$`
        if bytes[i] == b'$'
            && let Some(tag_end) = find_dollar_tag(bytes, i)
        {
            want_verb = false;
            let tag = &bytes[i..=tag_end];
            i = tag_end + 1;
            while i + tag.len() <= len {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    break;
                }
                i += 1;
            }
            continue;
        }
        if want_verb {
            if bytes[i] == b'(' {
                i += 1;
                continue;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                verbs.push(sql[start..i].to_ascii_uppercase());
                want_verb = false;
                continue;
            }
            want_verb = false;
        }
        i += 1;
    }
    verbs
}

fn find_dollar_tag(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'$' {
            return Some(j);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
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
const PG_CANCEL_REQUEST_CODE: u32 = 80_877_102;
const PG_PROTOCOL_V3: u32 = 196_608; // 3.0

/// Build a valid PostgreSQL v3 `ErrorResponse` (`'E'`) wire message.
pub fn pg_error_response(severity: &str, sqlstate: &str, message: &str) -> Bytes {
    let body_len = (1 + severity.len() + 1)
        + (1 + sqlstate.len() + 1)
        + (1 + message.len() + 1)
        + 1;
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
    loop {
        let mut hdr = [0u8; 8];
        match tokio::time::timeout(timeout, client.read_exact(&mut hdr)).await {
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

        // SSLRequest: client asks whether server supports TLS upgrade.
        if msg_len == 8 && code == PG_SSL_REQUEST_CODE {
            if policy.postgres_reject_ssl {
                // Reply 'N' (no SSL) so the client sends its cleartext StartupMessage next.
                if !matches!(
                    tokio::time::timeout(timeout, client.write_all(b"N")).await,
                    Ok(Ok(()))
                ) {
                    return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
                }
                continue;
            }
            // Pass SSLRequest through to upstream (traffic after upgrade will be encrypted).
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
            match tokio::time::timeout(timeout, client.read_exact(&mut raw[8..])).await {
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
            }
        }
        if database.is_empty() {
            database = user.clone();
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
            inspector: Box::new(PostgresInspector::new(peer, user, database, policy, metrics)),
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
}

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
        }
    }

    fn inspect_sql(&mut self, sql: &str) -> Result<(), String> {
        let verbs = sql_statement_verbs(sql);
        for verb in &verbs {
            if self.policy.sql_verb_blocked(verb) {
                return Err(verb.clone());
            }
        }
        let bucket = verbs
            .first()
            .map(|v| sql_verb_bucket(v))
            .unwrap_or("other");
        self.metrics
            .commands
            .with_label_values(&[self.policy.listener.as_str(), "postgres", bucket])
            .inc();
        if self.pending_queries.len() < MAX_PENDING_TIMESTAMPS {
            self.pending_queries.push_back(Instant::now());
        }
        Ok(())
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
                // Malformed frame length; forward remaining bytes untouched.
                forward.put_slice(&self.client_buf.split());
                break;
            }
            let total = 1 + msg_len;
            if total > MAX_INSPECT_FRAME {
                // Too large to buffer: forward what we have and skip remainder.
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

            match msg_type {
                b'Q' => {
                    // Simple Query: NUL-terminated SQL string.
                    let sql_bytes = payload.split(|&b| b == 0).next().unwrap_or(payload);
                    let sql = String::from_utf8_lossy(sql_bytes);
                    match self.inspect_sql(&sql) {
                        Ok(()) => forward.put_slice(&frame),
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
                            reply.put_slice(&pg_query_rejected_reply(&msg));
                        }
                    }
                }
                b'P' => {
                    // Extended Parse: stmt_name\0 query\0 ...
                    let mut parts = payload.split(|&b| b == 0);
                    let _stmt = parts.next();
                    let sql = parts
                        .next()
                        .map(|s| String::from_utf8_lossy(s))
                        .unwrap_or_default();
                    match self.inspect_sql(&sql) {
                        Ok(()) => forward.put_slice(&frame),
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
                                forward: forward.freeze(),
                                reply_to_client: reply.freeze(),
                                close: true,
                                close_outcome: Some("protocol_blocked"),
                            };
                        }
                    }
                }
                _ => forward.put_slice(&frame),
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
            let _frame = self.upstream_buf.split_to(total);
            match msg_type {
                b'E' => {
                    self.metrics
                        .errors
                        .with_label_values(&[self.policy.listener.as_str(), "postgres"])
                        .inc();
                }
                b'Z' => {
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
const MYSQL_CLIENT_SSL: u32 = 0x0000_0800;
const MYSQL_CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const MYSQL_CLIENT_PLUGIN_AUTH_LENENC: u32 = 0x0020_0000;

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
        0xfc if data.len() >= 3 => {
            Some((u16::from_le_bytes([data[1], data[2]]) as usize, 3))
        }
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

fn parse_mysql_handshake_response(payload: &[u8]) -> Option<(String, String)> {
    // 4B client_flags + 4B max_packet + 1B charset + 23B reserved = 32 bytes
    if payload.len() < 32 {
        return None;
    }
    let flags = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let rest = &payload[32..];
    let nul = rest.iter().position(|&b| b == 0)?;
    let user = String::from_utf8_lossy(&rest[..nul]).into_owned();
    let mut pos = nul + 1;

    // Skip auth response bytes according to negotiated client capability flags.
    if flags & MYSQL_CLIENT_PLUGIN_AUTH_LENENC != 0 {
        let (auth_len, hdr_len) = read_mysql_lenenc_int(rest.get(pos..)?)?;
        pos = pos.checked_add(hdr_len)?.checked_add(auth_len)?;
    } else if flags & MYSQL_CLIENT_SECURE_CONNECTION != 0 {
        let auth_len = *rest.get(pos)? as usize;
        pos = pos.checked_add(1)?.checked_add(auth_len)?;
    } else if let Some(auth_nul) = rest.get(pos..)?.iter().position(|&b| b == 0) {
        pos = pos.checked_add(auth_nul + 1)?;
    } else {
        return Some((user, String::new()));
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
    Some((user, database))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MysqlPhase {
    Handshake,
    Authenticated,
    TlsBypass,
}

struct MysqlInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    phase: MysqlPhase,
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
        self.phase == MysqlPhase::TlsBypass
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
                            // Client initiated native MySQL SSLRequest upgrade; forward untouched.
                            self.phase = MysqlPhase::TlsBypass;
                            forward.put_slice(&frame);
                            forward.put_slice(&self.client_buf.split());
                            break;
                        }
                    }
                    if let Some((user, db)) = parse_mysql_handshake_response(payload) {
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
                    self.phase = MysqlPhase::Authenticated;
                    forward.put_slice(&frame);
                }
                MysqlPhase::Authenticated => {
                    let cmd = payload.first().copied().unwrap_or(0);
                    match cmd {
                        // COM_INIT_DB
                        0x02 => {
                            let db = String::from_utf8_lossy(&payload[1..]).into_owned();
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
                        // COM_QUERY (0x03) or COM_STMT_PREPARE (0x16)
                        0x03 | 0x16 => {
                            let sql = String::from_utf8_lossy(&payload[1..]);
                            let verbs = sql_statement_verbs(&sql);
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
                            let bucket = verbs
                                .first()
                                .map(|v| sql_verb_bucket(v))
                                .unwrap_or("other");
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
                        _ => forward.put_slice(&frame),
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
        let forward = Bytes::copy_from_slice(data);
        if self.phase == MysqlPhase::TlsBypass {
            return InspectAction {
                forward,
                ..Default::default()
            };
        }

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
                self.upstream_buf.clear();
                self.upstream_skip = total.saturating_sub(avail);
                break;
            }
            if self.upstream_buf.len() < total {
                break;
            }
            let frame = self.upstream_buf.split_to(total);
            let first = frame.get(4).copied().unwrap_or(0);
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

        InspectAction {
            forward,
            ..Default::default()
        }
    }
}

// ============================================================================
// Redis RESP2 / RESP3 Wire Protocol (Pipeline-Safe)
// ============================================================================

fn is_redis_mutating(cmd: &str) -> bool {
    matches!(
        cmd,
        "SET"
            | "SETEX"
            | "PSETEX"
            | "SETNX"
            | "MSET"
            | "MSETNX"
            | "APPEND"
            | "GETSET"
            | "GETDEL"
            | "SETRANGE"
            | "INCR"
            | "INCRBY"
            | "INCRBYFLOAT"
            | "DECR"
            | "DECRBY"
            | "DEL"
            | "UNLINK"
            | "EXPIRE"
            | "PEXPIRE"
            | "EXPIREAT"
            | "PEXPIREAT"
            | "PERSIST"
            | "RENAME"
            | "RENAMENX"
            | "COPY"
            | "RESTORE"
            | "HSET"
            | "HSETNX"
            | "HMSET"
            | "HDEL"
            | "HINCRBY"
            | "HINCRBYFLOAT"
            | "LPUSH"
            | "LPUSHX"
            | "RPUSH"
            | "RPUSHX"
            | "LPOP"
            | "RPOP"
            | "LSET"
            | "LREM"
            | "LTRIM"
            | "LMOVE"
            | "SADD"
            | "SREM"
            | "SPOP"
            | "SMOVE"
            | "ZADD"
            | "ZREM"
            | "ZINCRBY"
            | "ZPOPMIN"
            | "ZPOPMAX"
            | "XADD"
            | "XDEL"
            | "XTRIM"
            | "FLUSHDB"
            | "FLUSHALL"
            | "EVAL"
            | "EVALSHA"
            | "FCALL"
            | "SCRIPT"
            | "FUNCTION"
            | "CONFIG"
            | "SHUTDOWN"
            | "SAVE"
            | "BGSAVE"
            | "BGREWRITEAOF"
            | "SLAVEOF"
            | "REPLICAOF"
            | "DEBUG"
            | "MIGRATE"
            | "SWAPDB"
            | "ACL"
            | "MODULE"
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

/// Try to parse one complete RESP2 client command (multibulk `*N\r\n...` or
/// inline `CMD arg\r\n`) from `buf`.
/// Returns `Ok(Some((total_bytes, uppercase_cmd)))`, `Ok(None)` if incomplete,
/// or `Err(())` if malformed / oversized.
fn parse_redis_command(buf: &[u8]) -> Result<Option<(usize, String)>, ()> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] != b'*' {
        // Inline command terminated by \r\n (or \n).
        let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
            return if buf.len() > MAX_INSPECT_FRAME {
                Err(())
            } else {
                Ok(None)
            };
        };
        let line = &buf[..nl];
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        let cmd = std::str::from_utf8(trimmed)
            .unwrap_or("")
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        return Ok(Some((nl + 1, cmd)));
    }

    let Some(first_crlf) = find_crlf(buf) else {
        return if buf.len() > 64 { Err(()) } else { Ok(None) };
    };
    let count_str = std::str::from_utf8(&buf[1..first_crlf]).map_err(|_| ())?;
    let count: i64 = count_str.parse().map_err(|_| ())?;
    if count <= 0 {
        return Ok(Some((first_crlf + 2, String::new())));
    }
    let count = count as usize;
    if count > 100_000 {
        return Err(());
    }

    let mut pos = first_crlf + 2;
    let mut cmd = String::new();
    for idx in 0..count {
        if pos >= buf.len() {
            return Ok(None);
        }
        if buf[pos] != b'$' {
            return Err(());
        }
        let Some(rel_crlf) = find_crlf(&buf[pos..]) else {
            return if buf.len() - pos > 64 {
                Err(())
            } else {
                Ok(None)
            };
        };
        let len_str = std::str::from_utf8(&buf[pos + 1..pos + rel_crlf]).map_err(|_| ())?;
        let bulk_len: i64 = len_str.parse().map_err(|_| ())?;
        pos += rel_crlf + 2;
        if bulk_len < 0 {
            continue;
        }
        let bulk_len = bulk_len as usize;
        if pos.saturating_add(bulk_len).saturating_add(2) > MAX_INSPECT_FRAME {
            return Err(());
        }
        if pos + bulk_len + 2 > buf.len() {
            return Ok(None);
        }
        if idx == 0 {
            cmd = String::from_utf8_lossy(&buf[pos..pos + bulk_len]).to_ascii_uppercase();
        }
        pos += bulk_len + 2;
    }
    Ok(Some((pos, cmd)))
}

/// Try to locate the exact byte length of one complete RESP2/RESP3 server reply
/// in `buf`, plus whether it is a RESP error (`-` or `!`).
fn parse_redis_reply(buf: &[u8], depth: usize) -> Result<Option<(usize, bool)>, ()> {
    if buf.is_empty() {
        return Ok(None);
    }
    if depth > 16 {
        return Err(());
    }
    let prefix = buf[0];
    match prefix {
        // Simple line replies: +OK, -ERR, :123, _ (null), #t/#f, ,1.23, (bignum
        b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => {
            let Some(crlf) = find_crlf(buf) else {
                return if buf.len() > MAX_INSPECT_FRAME {
                    Err(())
                } else {
                    Ok(None)
                };
            };
            Ok(Some((crlf + 2, prefix == b'-')))
        }
        // Bulk strings ($), blob errors (!), verbatim strings (=)
        b'$' | b'!' | b'=' => {
            let Some(crlf) = find_crlf(buf) else {
                return if buf.len() > 64 { Err(()) } else { Ok(None) };
            };
            let len_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
            let n: i64 = len_str.parse().map_err(|_| ())?;
            let header_end = crlf + 2;
            if n < 0 {
                return Ok(Some((header_end, prefix == b'!')));
            }
            let total = header_end.saturating_add(n as usize).saturating_add(2);
            if total > MAX_INSPECT_FRAME {
                return Err(());
            }
            if buf.len() < total {
                return Ok(None);
            }
            Ok(Some((total, prefix == b'!')))
        }
        // Aggregate replies: arrays (*), sets (~), pushes (>), maps (% = 2*N)
        b'*' | b'~' | b'>' | b'%' => {
            let Some(crlf) = find_crlf(buf) else {
                return if buf.len() > 64 { Err(()) } else { Ok(None) };
            };
            let count_str = std::str::from_utf8(&buf[1..crlf]).map_err(|_| ())?;
            let count: i64 = count_str.parse().map_err(|_| ())?;
            let mut pos = crlf + 2;
            if count <= 0 {
                return Ok(Some((pos, false)));
            }
            let items = if prefix == b'%' {
                (count as usize).saturating_mul(2)
            } else {
                count as usize
            };
            if items > 100_000 {
                return Err(());
            }
            for _ in 0..items {
                match parse_redis_reply(&buf[pos..], depth + 1)? {
                    Some((n, _)) => pos += n,
                    None => return Ok(None),
                }
            }
            Ok(Some((pos, false)))
        }
        _ => Err(()),
    }
}

enum RedisReplySlot {
    Upstream { started: Instant, is_auth: bool },
    Synthetic(Bytes),
}

struct RedisInspector {
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
    client_buf: BytesMut,
    upstream_buf: BytesMut,
    reply_queue: VecDeque<RedisReplySlot>,
    auth_failures: u32,
    passthrough: bool,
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
            upstream_buf: BytesMut::new(),
            reply_queue: VecDeque::new(),
            auth_failures: 0,
            passthrough: false,
        }
    }
}

impl ProtocolInspector for RedisInspector {
    fn is_passthrough(&self) -> bool {
        self.passthrough
    }

    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        if self.passthrough {
            return InspectAction {
                forward: Bytes::copy_from_slice(data),
                ..Default::default()
            };
        }
        self.client_buf.put_slice(data);
        let mut forward = BytesMut::with_capacity(data.len());
        let mut reply = BytesMut::new();

        loop {
            match parse_redis_command(&self.client_buf) {
                Ok(Some((frame_len, cmd))) => {
                    let frame = self.client_buf.split_to(frame_len);
                    if !cmd.is_empty() && self.policy.redis_cmd_blocked(&cmd) {
                        self.metrics
                            .blocked
                            .with_label_values(&[
                                self.policy.listener.as_str(),
                                "redis",
                                "command",
                            ])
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
                        // Preserve exact pipeline reply ordering: emit immediately only
                        // when no upstream replies are still pending ahead of it.
                        if self.reply_queue.is_empty() {
                            reply.put_slice(&err);
                        } else if self.reply_queue.len() < MAX_PENDING_TIMESTAMPS {
                            self.reply_queue.push_back(RedisReplySlot::Synthetic(err));
                        }
                    } else {
                        if !cmd.is_empty() {
                            let bucket = redis_cmd_bucket(&cmd);
                            self.metrics
                                .commands
                                .with_label_values(&[
                                    self.policy.listener.as_str(),
                                    "redis",
                                    bucket,
                                ])
                                .inc();
                            // Pub/Sub or MONITOR switches the stream into server-pushed frames.
                            if matches!(
                                cmd.as_str(),
                                "SUBSCRIBE" | "PSUBSCRIBE" | "SSUBSCRIBE" | "MONITOR" | "SYNC"
                            ) {
                                self.passthrough = true;
                            } else if self.reply_queue.len() < MAX_PENDING_TIMESTAMPS {
                                self.reply_queue.push_back(RedisReplySlot::Upstream {
                                    started: Instant::now(),
                                    is_auth: cmd == "AUTH" || cmd == "HELLO",
                                });
                            }
                        }
                        forward.put_slice(&frame);
                    }
                }
                Ok(None) => break,
                Err(()) => {
                    // Oversized or non-RESP stream: fail-open into passthrough for remainder.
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

    fn on_upstream(&mut self, data: &[u8]) -> InspectAction {
        if self.passthrough {
            return InspectAction {
                forward: Bytes::copy_from_slice(data),
                ..Default::default()
            };
        }
        self.upstream_buf.put_slice(data);
        let mut forward = BytesMut::with_capacity(data.len());
        let mut close = false;
        let mut close_outcome = None;

        // Drain any synthetic replies that happen to sit at the head before upstream data.
        while let Some(RedisReplySlot::Synthetic(_)) = self.reply_queue.front() {
            if let Some(RedisReplySlot::Synthetic(err)) = self.reply_queue.pop_front() {
                forward.put_slice(&err);
            }
        }

        loop {
            match parse_redis_reply(&self.upstream_buf, 0) {
                Ok(Some((frame_len, is_err))) => {
                    let frame = self.upstream_buf.split_to(frame_len);
                    forward.put_slice(&frame);
                    if is_err {
                        self.metrics
                            .errors
                            .with_label_values(&[self.policy.listener.as_str(), "redis"])
                            .inc();
                    }
                    if let Some(RedisReplySlot::Upstream { started, is_auth }) =
                        self.reply_queue.pop_front()
                    {
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        if self.policy.slow_command_ms > 0
                            && elapsed_ms >= self.policy.slow_command_ms
                        {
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
                                close = true;
                                close_outcome = Some("protocol_blocked");
                                break;
                            }
                        }
                    }
                    // Flush any synthetic blocked-command replies queued directly after this reply.
                    while let Some(RedisReplySlot::Synthetic(_)) = self.reply_queue.front() {
                        if let Some(RedisReplySlot::Synthetic(err)) = self.reply_queue.pop_front() {
                            forward.put_slice(&err);
                        }
                    }
                }
                Ok(None) => break,
                Err(()) => {
                    // Oversized reply or server-pushed non-tracked framing: flush & switch to passthrough.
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
        let mut insp =
            RedisInspector::new(peer, policy, ProtocolMetrics::from_metrics(&metrics));

        // Pipeline: PING, FLUSHALL (blocked!), GET k
        let pipeline = b"*1\r\n$4\r\nPING\r\n*1\r\n$8\r\nFLUSHALL\r\n*2\r\n$3\r\nGET\r\n$1\r\nk\r\n";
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
            s.starts_with("+PONG\r\n-ERR command 'FLUSHALL' blocked by gateway policy\r\n$3\r\nval\r\n"),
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

        let (user, db) = parse_mysql_handshake_response(&pkt).unwrap();
        assert_eq!(user, "app_ro");
        assert_eq!(db, "analytics");
    }

    #[test]
    fn pg_error_response_wire_format_is_valid() {
        let err = pg_error_response("ERROR", "42501", "blocked");
        assert_eq!(err[0], b'E');
        let declared_len = u32::from_be_bytes([err[1], err[2], err[3], err[4]]) as usize;
        assert_eq!(declared_len + 1, err.len());
        assert_eq!(*err.last().unwrap(), 0);
    }
}
