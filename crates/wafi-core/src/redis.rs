//! A Redis client for the state instances share (`security::shared`):
//! RESP2 over TCP, or TLS for `rediss://` (the system's roots), with
//! `AUTH` by password or user and token (Azure Managed Redis with Entra).
//!
//! One connection serves every task: a background task writes requests as
//! they come (those waiting, together in one write) and hands each reply
//! to its request in order (Redis answers in order), so concurrent
//! commands share round trips and system calls rather than queue behind a
//! lock. Replies are parsed straight from the read buffer. A connection that fails stays failed; the owner opens a
//! new one ([`Client::is_closed`]). Pub/sub takes a connection of its own
//! ([`Subscription`]).
//!
//! Replies are read with limits (sizes, counts, nesting), so a server (or
//! whoever sits between) cannot make the gateway allocate without bound.
//!
//! Protocol: <https://redis.io/docs/latest/develop/reference/protocol-spec/>.

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

/// A bulk string larger than this is refused.
const MAX_BULK: usize = 64 << 20;
/// An array longer than this is refused.
const MAX_ARRAY: usize = 1 << 20;
const MAX_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Nil,
    Int(i64),
    Bulk(Vec<u8>),
    Simple(String),
    Error(String),
    Array(Vec<Value>),
}

impl Value {
    fn into_result(self) -> anyhow::Result<Value> {
        match self {
            Value::Error(e) => bail!("Redis: {e}"),
            v => Ok(v),
        }
    }

    pub fn text(self) -> anyhow::Result<Option<String>> {
        match self {
            Value::Nil => Ok(None),
            Value::Bulk(b) => Ok(Some(
                String::from_utf8(b).context("Redis reply is not UTF-8")?,
            )),
            Value::Simple(s) => Ok(Some(s)),
            Value::Int(n) => Ok(Some(n.to_string())),
            other => bail!("Redis reply {other:?} is not a string"),
        }
    }

    pub fn int(self) -> anyhow::Result<i64> {
        match self {
            Value::Int(n) => Ok(n),
            Value::Bulk(_) | Value::Simple(_) => Ok(self
                .text()?
                .unwrap_or_default()
                .parse()
                .context("Redis reply is not an integer")?),
            other => bail!("Redis reply {other:?} is not an integer"),
        }
    }

    /// An array of field, value pairs (`HGETALL`) as a map.
    pub fn map(self) -> anyhow::Result<HashMap<String, String>> {
        let Value::Array(items) = self else {
            bail!("Redis reply is not an array")
        };
        ensure!(
            items.len() % 2 == 0,
            "Redis reply has an odd number of items"
        );
        let mut out = HashMap::with_capacity(items.len() / 2);
        let mut items = items.into_iter();
        while let (Some(k), Some(v)) = (items.next(), items.next()) {
            out.insert(k.text()?.unwrap_or_default(), v.text()?.unwrap_or_default());
        }
        Ok(out)
    }
}

/// A CRLF-terminated line is at most this long.
const MAX_LINE: usize = 64 * 1024;
/// Reads ask for at least this much room.
const READ_CHUNK: usize = 16 * 1024;
/// A read buffer this large is given back once empty.
const KEEP_BUFFER: usize = 1 << 20;

/// What [`Parser::parse`] made of the bytes so far.
enum Parsed {
    Value(Value),
    /// At least this many more bytes are needed.
    Need(usize),
}

/// Replies from bytes as they arrive: whole values are taken straight
/// from the buffer; arrays split across reads resume where they stopped
/// (the stack of open arrays), so nothing is parsed twice but the head of
/// a bulk string a read cut short.
#[derive(Default)]
struct Parser {
    /// Open arrays: items so far, items expected.
    open: Vec<(Vec<Value>, usize)>,
    /// Bytes of the current line known to hold no LF.
    scanned: usize,
}

impl Parser {
    /// The next reply from `buf[*pos..]`, `pos` advanced past what was used.
    fn parse(&mut self, buf: &[u8], pos: &mut usize) -> anyhow::Result<Parsed> {
        loop {
            let mut value = match self.item(buf, pos)? {
                Item::Value(v) => v,
                Item::Array(count) => {
                    self.open.push((Vec::with_capacity(count.min(1024)), count));
                    continue;
                }
                Item::Need(n) => return Ok(Parsed::Need(n)),
            };
            loop {
                let Some((items, count)) = self.open.last_mut() else {
                    return Ok(Parsed::Value(value));
                };
                items.push(value);
                if items.len() < *count {
                    break;
                }
                let (items, _) = self.open.pop().expect("an open array");
                value = Value::Array(items);
            }
        }
    }

    /// One scalar or the head of a (non-empty) array.
    fn item(&mut self, buf: &[u8], pos: &mut usize) -> anyhow::Result<Item> {
        ensure!(self.open.len() <= MAX_DEPTH, "Redis reply nested too deep");
        let rest = &buf[*pos..];
        let window = &rest[..rest.len().min(MAX_LINE)];
        let Some(end) = window[self.scanned..].iter().position(|&b| b == b'\n') else {
            ensure!(rest.len() < MAX_LINE, "Redis: malformed reply line");
            self.scanned = window.len();
            return Ok(Item::Need(1));
        };
        let end = self.scanned + end;
        self.scanned = 0;
        ensure!(
            end >= 2 && rest[end - 1] == b'\r',
            "Redis: malformed reply line"
        );
        let line =
            std::str::from_utf8(&rest[..end - 1]).context("Redis: reply line is not UTF-8")?;
        let (kind, text) = (line.as_bytes()[0], line.get(1..).unwrap_or_default());
        let number = || -> anyhow::Result<i64> {
            text.parse()
                .with_context(|| format!("Redis: bad number {text:?}"))
        };
        // A length, as hiredis reads one: -1 (nil, as `None`) or digits, no
        // sign; any other negative length is no reply.
        let length = || -> anyhow::Result<Option<usize>> {
            if text == "-1" {
                return Ok(None);
            }
            ensure!(
                !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()),
                "Redis: bad length {text:?}"
            );
            Ok(Some(
                text.parse()
                    .with_context(|| format!("Redis: bad length {text:?}"))?,
            ))
        };
        let head = end + 1;
        let item = match kind {
            b'+' => Item::Value(Value::Simple(text.to_string())),
            b'-' => Item::Value(Value::Error(text.to_string())),
            b':' => Item::Value(Value::Int(number()?)),
            b'$' => match length()? {
                None => Item::Value(Value::Nil),
                Some(len) => {
                    ensure!(len <= MAX_BULK, "Redis reply of {len} bytes is too large");
                    let Some(body) = rest.get(head..head + len + 2) else {
                        return Ok(Item::Need(head + len + 2 - rest.len()));
                    };
                    ensure!(body.ends_with(b"\r\n"), "Redis bulk string not terminated");
                    *pos += head + len + 2;
                    return Ok(Item::Value(Value::Bulk(body[..len].to_vec())));
                }
            },
            b'*' => match length()? {
                None => Item::Value(Value::Nil),
                Some(count) => {
                    ensure!(
                        count <= MAX_ARRAY,
                        "Redis reply of {count} items is too long"
                    );
                    if count == 0 {
                        Item::Value(Value::Array(Vec::new()))
                    } else {
                        Item::Array(count)
                    }
                }
            },
            _ => {
                let kind = line.chars().next().unwrap_or_default();
                bail!("Redis: unknown reply type {:?}", kind.to_string())
            }
        };
        *pos += head;
        Ok(item)
    }
}

enum Item {
    Value(Value),
    Array(usize),
    Need(usize),
}

/// Replies read from a stream, through a buffer of its own.
struct Reader<S> {
    stream: S,
    /// Bytes read and not yet parsed are `buf[start..end]`; after them,
    /// room (zeroed once, when the buffer grows).
    buf: Vec<u8>,
    start: usize,
    end: usize,
    parser: Parser,
}

impl<S: AsyncRead + Unpin> Reader<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            start: 0,
            end: 0,
            parser: Parser::default(),
        }
    }

    /// The next reply.
    async fn next(&mut self) -> anyhow::Result<Value> {
        std::future::poll_fn(|cx| self.poll_next(cx)).await
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<anyhow::Result<Value>> {
        loop {
            let need = match self.parser.parse(&self.buf[..self.end], &mut self.start)? {
                Parsed::Value(v) => return Poll::Ready(Ok(v)),
                Parsed::Need(n) => n,
            };
            if self.start == self.end {
                self.end = 0;
                if self.buf.len() > KEEP_BUFFER {
                    self.buf = Vec::new();
                }
            } else if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
            }
            self.start = 0;
            let room = need.max(READ_CHUNK);
            if self.buf.len() - self.end < room {
                self.buf.resize(self.end + room, 0);
            }
            let mut read = ReadBuf::new(&mut self.buf[self.end..]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n == 0 {
                return Poll::Ready(Err(anyhow::anyhow!(if self.end == 0
                    && self.parser.open.is_empty()
                {
                    "Redis closed the connection"
                } else {
                    "Redis closed the connection mid-reply"
                })));
            }
            self.end += n;
        }
    }
}

/// `count` replies read from `stream` as a connection reads them (the
/// buffer, its compaction, replies resumed across reads), for fuzzing.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub async fn read_replies<S: AsyncRead + Unpin>(
    stream: S,
    count: usize,
) -> anyhow::Result<Vec<Value>> {
    let mut reader = Reader::new(stream);
    let mut replies = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        replies.push(reader.next().await?);
    }
    Ok(replies)
}

/// A command as RESP (an array of bulk strings).
pub fn encode(args: &[&[u8]]) -> Vec<u8> {
    encode_parts(args.len(), args.iter().copied())
}

fn encode_parts<'a>(count: usize, args: impl Iterator<Item = &'a [u8]> + Clone) -> Vec<u8> {
    let size = args.clone().map(|a| a.len() + 16).sum::<usize>() + 16;
    let mut out = Vec::with_capacity(size);
    out.push(b'*');
    push_decimal(&mut out, count);
    for arg in args {
        out.push(b'$');
        push_decimal(&mut out, arg.len());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// `n` in decimal, then CRLF.
fn push_decimal(out: &mut Vec<u8>, mut n: usize) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
    out.extend_from_slice(b"\r\n");
}

/// Where and how to connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: u32,
}

impl Target {
    /// `redis://[user[:password]@]host[:port][/db]`, `rediss://` for TLS.
    pub fn parse(url: &str) -> anyhow::Result<Self> {
        let (tls, rest) = match (url.strip_prefix("redis://"), url.strip_prefix("rediss://")) {
            (Some(rest), _) => (false, rest),
            (_, Some(rest)) => (true, rest),
            _ => bail!("a Redis URL is redis:// or rediss://"),
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let decode = |s: &str| -> anyhow::Result<String> {
            Ok(String::from_utf8(
                wafi_common::percent::decode(s.as_bytes()).into_owned(),
            )?)
        };
        let (username, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((user, pass)) => (
                    (!user.is_empty()).then(|| decode(user)).transpose()?,
                    Some(decode(pass)?),
                ),
                None => ((!u.is_empty()).then(|| decode(u)).transpose()?, None),
            },
            None => (None, None),
        };
        let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
            let (h, after) = v6.split_once(']').context("Redis URL: unclosed [")?;
            (
                h.to_string(),
                after.strip_prefix(':').map(str::parse).transpose()?,
            )
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_string(),
                    Some(p.parse().context("Redis URL: bad port")?),
                ),
                None => (hostport.to_string(), None),
            }
        };
        ensure!(!host.is_empty(), "Redis URL has no host");
        let db = path
            .split('?')
            .next()
            .filter(|d| !d.is_empty())
            .map(str::parse)
            .transpose()
            .context("Redis URL: bad database")?;
        Ok(Self {
            host,
            port: port.unwrap_or(6379),
            tls,
            username,
            password,
            db: db.unwrap_or(0),
        })
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// The TLS configuration for `rediss://`: the system's roots.
pub fn default_tls() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    ))
}

/// A connected, authenticated stream.
async fn open(
    target: &Target,
    tls: Option<Arc<rustls::ClientConfig>>,
    timeout: Duration,
) -> anyhow::Result<Reader<Box<dyn Stream>>> {
    let connect = async {
        let tcp = tokio::net::TcpStream::connect((target.host.as_str(), target.port)).await?;
        tcp.set_nodelay(true)?;
        let stream: Box<dyn Stream> = if target.tls {
            let config = match tls {
                Some(c) => c,
                None => default_tls()?,
            };
            let name = rustls::pki_types::ServerName::try_from(target.host.clone())
                .context("Redis host is not a TLS name")?;
            Box::new(
                tokio_rustls::TlsConnector::from(config)
                    .connect(name, tcp)
                    .await?,
            )
        } else {
            Box::new(tcp)
        };
        let mut stream = Reader::new(stream);
        if let Some(password) = &target.password {
            let auth = match &target.username {
                Some(user) => encode(&[b"AUTH", user.as_bytes(), password.as_bytes()]),
                None => encode(&[b"AUTH", password.as_bytes()]),
            };
            stream.stream.write_all(&auth).await?;
            stream.next().await?.into_result().context("Redis AUTH")?;
        }
        if target.db != 0 {
            stream
                .stream
                .write_all(&encode(&[b"SELECT", target.db.to_string().as_bytes()]))
                .await?;
            stream.next().await?.into_result().context("Redis SELECT")?;
        }
        anyhow::Ok(stream)
    };
    tokio::time::timeout(timeout, connect)
        .await
        .with_context(|| {
            format!(
                "connecting to Redis at {}:{}: timed out",
                target.host, target.port
            )
        })?
        .with_context(|| format!("connecting to Redis at {}:{}", target.host, target.port))
}

struct Request {
    bytes: Vec<u8>,
    reply: oneshot::Sender<anyhow::Result<Value>>,
}

/// A connection shared by every task (cheap to clone).
#[derive(Clone)]
pub struct Client {
    requests: mpsc::Sender<Request>,
    timeout: Duration,
    /// Scripts loaded on this connection: code, SHA-1.
    scripts: Arc<std::sync::Mutex<HashMap<String, Arc<str>>>>,
}

impl Client {
    /// Connect (within `connect_timeout`); each command then waits at most
    /// `timeout` for its reply.
    pub async fn connect(
        target: &Target,
        tls: Option<Arc<rustls::ClientConfig>>,
        connect_timeout: Duration,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let stream = open(target, tls, connect_timeout).await?;
        let (requests, queue) = mpsc::channel(1024);
        tokio::spawn(run(stream, queue));
        Ok(Self {
            requests,
            timeout,
            scripts: Arc::default(),
        })
    }

    /// Whether the connection has failed (a new one is needed).
    pub fn is_closed(&self) -> bool {
        self.requests.is_closed()
    }

    /// Any command; a Redis error reply is an error.
    pub async fn cmd(&self, args: &[&[u8]]) -> anyhow::Result<Value> {
        self.send(encode(args)).await
    }

    /// An encoded command.
    async fn send(&self, bytes: Vec<u8>) -> anyhow::Result<Value> {
        let (reply, answer) = oneshot::channel();
        self.requests
            .send(Request { bytes, reply })
            .await
            .map_err(|_| anyhow::anyhow!("Redis connection closed"))?;
        tokio::time::timeout(self.timeout, answer)
            .await
            .context("Redis: no reply in time")?
            .map_err(|_| anyhow::anyhow!("Redis connection closed"))??
            .into_result()
    }

    pub async fn get(&self, key: &str) -> anyhow::Result<Option<String>> {
        self.cmd(&[b"GET", key.as_bytes()]).await?.text()
    }

    pub async fn set(&self, key: &str, value: &str) -> anyhow::Result<()> {
        self.cmd(&[b"SET", key.as_bytes(), value.as_bytes()])
            .await
            .map(drop)
    }

    pub async fn set_ex(&self, key: &str, value: &str, seconds: u64) -> anyhow::Result<()> {
        self.cmd(&[
            b"SET",
            key.as_bytes(),
            value.as_bytes(),
            b"EX",
            seconds.to_string().as_bytes(),
        ])
        .await
        .map(drop)
    }

    pub async fn del(&self, key: &str) -> anyhow::Result<()> {
        self.cmd(&[b"DEL", key.as_bytes()]).await.map(drop)
    }

    pub async fn incr(&self, key: &str) -> anyhow::Result<i64> {
        self.cmd(&[b"INCR", key.as_bytes()]).await?.int()
    }

    pub async fn hget(&self, key: &str, field: &str) -> anyhow::Result<Option<String>> {
        self.cmd(&[b"HGET", key.as_bytes(), field.as_bytes()])
            .await?
            .text()
    }

    pub async fn hset(&self, key: &str, field: &str, value: &str) -> anyhow::Result<()> {
        self.cmd(&[b"HSET", key.as_bytes(), field.as_bytes(), value.as_bytes()])
            .await
            .map(drop)
    }

    /// Whether the field was new (and so set).
    pub async fn hset_nx(&self, key: &str, field: &str, value: &str) -> anyhow::Result<bool> {
        Ok(self
            .cmd(&[
                b"HSETNX",
                key.as_bytes(),
                field.as_bytes(),
                value.as_bytes(),
            ])
            .await?
            .int()?
            == 1)
    }

    /// How many of the fields there were.
    pub async fn hdel<S: AsRef<str>>(&self, key: &str, fields: &[S]) -> anyhow::Result<i64> {
        if fields.is_empty() {
            return Ok(0);
        }
        let mut args: Vec<&[u8]> = vec![b"HDEL", key.as_bytes()];
        args.extend(fields.iter().map(|f| f.as_ref().as_bytes()));
        self.cmd(&args).await?.int()
    }

    pub async fn hgetall(&self, key: &str) -> anyhow::Result<HashMap<String, String>> {
        self.cmd(&[b"HGETALL", key.as_bytes()]).await?.map()
    }

    pub async fn publish(&self, channel: &str, message: &str) -> anyhow::Result<()> {
        self.cmd(&[b"PUBLISH", channel.as_bytes(), message.as_bytes()])
            .await
            .map(drop)
    }

    /// Run a Lua script: by its SHA-1 once the server has it (loaded on
    /// first use, and again if the server lost it).
    pub async fn eval(&self, script: &str, keys: &[&str], args: &[&str]) -> anyhow::Result<Value> {
        let known = self
            .scripts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(script)
            .cloned();
        let sha = match known {
            Some(sha) => sha,
            None => self.load(script).await?,
        };
        match self.evalsha(&sha, keys, args).await {
            Err(e) if format!("{e}").contains("NOSCRIPT") => {
                let sha = self.load(script).await?;
                self.evalsha(&sha, keys, args).await
            }
            other => other,
        }
    }

    async fn load(&self, script: &str) -> anyhow::Result<Arc<str>> {
        let sha: Arc<str> = self
            .cmd(&[b"SCRIPT", b"LOAD", script.as_bytes()])
            .await?
            .text()?
            .context("SCRIPT LOAD gave nothing")?
            .into();
        self.scripts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(script.to_string(), sha.clone());
        Ok(sha)
    }

    async fn evalsha(&self, sha: &str, keys: &[&str], args: &[&str]) -> anyhow::Result<Value> {
        let count = keys.len().to_string();
        let head: [&[u8]; 3] = [b"EVALSHA", sha.as_bytes(), count.as_bytes()];
        let argv = head
            .into_iter()
            .chain(keys.iter().chain(args).map(|a| a.as_bytes()));
        self.send(encode_parts(3 + keys.len() + args.len(), argv))
            .await
    }
}

type Reply = oneshot::Sender<anyhow::Result<Value>>;

/// Bytes of requests gathered into one write, at most: what Redis reads
/// of a client at a time (`PROTO_IOBUF_LEN`), so that a batch is read, run
/// and answered in one pass of its event loop rather than two.
const MAX_BATCH: usize = 16 * 1024;

/// The connection's task: requests written as they come (those waiting
/// together, in one write), each reply to the oldest waiting request (a
/// requester that gave up has dropped its slot, which is fine). One task
/// does both, so a round trip wakes it once. Ends (and shuts the
/// connection) when the connection fails or every client is gone;
/// requests then fail.
async fn run(io: Reader<Box<dyn Stream>>, queue: mpsc::Receiver<Request>) {
    let mut conn = Connection {
        io,
        queue,
        waiting: VecDeque::new(),
        out: Vec::new(),
        written: 0,
        flushed: true,
    };
    let result = std::future::poll_fn(|cx| conn.poll(cx)).await;
    conn.queue.close();
    if let Err(e) = result {
        let error = format!("{e:#}");
        for reply in conn.waiting.drain(..) {
            let _ = reply.send(Err(anyhow::anyhow!("Redis connection failed: {error}")));
        }
    }
    while let Ok(request) = conn.queue.try_recv() {
        let _ = request
            .reply
            .send(Err(anyhow::anyhow!("Redis connection closed")));
    }
    let _ = conn.io.stream.shutdown().await;
}

struct Connection {
    io: Reader<Box<dyn Stream>>,
    queue: mpsc::Receiver<Request>,
    /// Reply slots of the requests written, oldest first.
    waiting: VecDeque<Reply>,
    /// Requests to write: `out[written..]`.
    out: Vec<u8>,
    written: usize,
    flushed: bool,
}

impl Connection {
    /// Moves requests and replies along until the connection fails (an
    /// error) or every client is gone. Each side is polled every time, so
    /// the task is woken by whichever can go on.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<anyhow::Result<()>> {
        loop {
            let mut moved = false;
            while self.out.len() - self.written < MAX_BATCH {
                match self.queue.poll_recv(cx) {
                    Poll::Ready(Some(request)) => {
                        self.waiting.push_back(request.reply);
                        self.out.extend_from_slice(&request.bytes);
                        moved = true;
                    }
                    Poll::Ready(None) => return Poll::Ready(Ok(())),
                    Poll::Pending => break,
                }
            }
            let stream = Pin::new(&mut self.io.stream);
            if self.written < self.out.len() {
                if let Poll::Ready(n) = stream.poll_write(cx, &self.out[self.written..])? {
                    if n == 0 {
                        return Poll::Ready(Err(anyhow::anyhow!(
                            "Redis: the connection takes no more"
                        )));
                    }
                    self.written += n;
                    self.flushed = false;
                    moved = true;
                    if self.written == self.out.len() {
                        self.out.clear();
                        self.written = 0;
                        if self.out.capacity() > KEEP_BUFFER {
                            self.out = Vec::new();
                        }
                    }
                }
            } else if !self.flushed && stream.poll_flush(cx)?.is_ready() {
                self.flushed = true;
            }
            while let Poll::Ready(value) = self.io.poll_next(cx) {
                let value = value?;
                let reply = self.waiting.pop_front().context("a reply to no request")?;
                let _ = reply.send(Ok(value));
            }
            if !moved {
                return Poll::Pending;
            }
        }
    }
}

/// A connection subscribed to channels: their messages, in order.
pub struct Subscription {
    stream: Reader<Box<dyn Stream>>,
}

impl Subscription {
    pub async fn connect(
        target: &Target,
        tls: Option<Arc<rustls::ClientConfig>>,
        connect_timeout: Duration,
        channels: &[&str],
    ) -> anyhow::Result<Self> {
        let mut stream = open(target, tls, connect_timeout).await?;
        let mut args: Vec<&[u8]> = vec![b"SUBSCRIBE"];
        args.extend(channels.iter().map(|c| c.as_bytes()));
        stream.stream.write_all(&encode(&args)).await?;
        for _ in channels {
            match stream.next().await?.into_result()? {
                Value::Array(items)
                    if items.first() == Some(&Value::Bulk(b"subscribe".to_vec())) => {}
                other => bail!("Redis SUBSCRIBE: unexpected {other:?}"),
            }
        }
        Ok(Self { stream })
    }

    /// The next message's payload; None when the connection ends.
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.stream.next().await.ok()? {
                Value::Array(items)
                    if items.len() == 3 && items[0] == Value::Bulk(b"message".to_vec()) =>
                {
                    if let Some(Value::Bulk(payload)) = items.into_iter().nth(2) {
                        return Some(payload);
                    }
                }
                Value::Error(_) => return None,
                _ => {} // subscribe confirmations, pongs
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(bytes: &[u8]) -> anyhow::Result<Value> {
        Reader::new(bytes).next().await
    }

    #[tokio::test]
    async fn reads_replies_within_limits() {
        assert_eq!(parse(b"+OK\r\n").await.unwrap(), Value::Simple("OK".into()));
        assert_eq!(parse(b":-12\r\n").await.unwrap(), Value::Int(-12));
        assert_eq!(
            parse(b"$4\r\na\r\nb\r\n").await.unwrap(),
            Value::Bulk(b"a\r\nb".to_vec())
        );
        assert_eq!(parse(b"$-1\r\n").await.unwrap(), Value::Nil);
        assert_eq!(
            parse(b"*2\r\n$1\r\nk\r\n*1\r\n:1\r\n").await.unwrap(),
            Value::Array(vec![
                Value::Bulk(b"k".to_vec()),
                Value::Array(vec![Value::Int(1)])
            ])
        );
        assert!(
            parse(b"-ERR wrong\r\n")
                .await
                .unwrap()
                .into_result()
                .is_err()
        );
        assert!(parse(b"$99999999999\r\n").await.is_err());
        assert!(parse(b"*99999999\r\n").await.is_err());
        assert!(parse(&b"*1\r\n".repeat(20)).await.is_err());
        assert!(parse(b"$5\r\nab").await.is_err());
        assert!(parse(b"?\r\n").await.is_err());
        assert_eq!(encode(&[b"GET", b"k"]), b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n");
        assert_eq!(
            encode(&[b"SET", &[b'v'; 1234]])[..20],
            b"*2\r\n$3\r\nSET\r\n$1234\r\n"[..]
        );
        let long = format!("+{}\r\n", "a".repeat(MAX_LINE - 3));
        assert!(parse(long.as_bytes()).await.is_ok());
        let long = format!("+{}\r\n", "a".repeat(MAX_LINE - 2));
        assert!(parse(long.as_bytes()).await.is_err());
        assert!(parse(b"\xff\r\n").await.is_err());
        // Lengths as hiredis reads them: -1 is nil, no other negative, no
        // sign; leading zeros are fine.
        assert_eq!(parse(b"*-1\r\n").await.unwrap(), Value::Nil);
        for bad in [
            &b"*-2\r\n"[..],
            b"$-2\r\n",
            b"$+3\r\nabc\r\n",
            b"*+1\r\n:1\r\n",
            b"$\r\n",
        ] {
            assert!(parse(bad).await.is_err(), "{bad:?}");
        }
        assert_eq!(
            parse(b"$03\r\nabc\r\n").await.unwrap(),
            Value::Bulk(b"abc".to_vec())
        );
        assert!(parse(b"+OK\n").await.is_err());
    }

    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    async fn the_fuzzing_hook_reads_as_a_connection_does() {
        let replies = read_replies(&b"+OK\r\n*1\r\n$1\r\nx\r\n:5\r\n"[..], 3)
            .await
            .unwrap();
        assert_eq!(
            replies,
            [
                Value::Simple("OK".into()),
                Value::Array(vec![Value::Bulk(b"x".to_vec())]),
                Value::Int(5)
            ]
        );
        assert!(read_replies(&b"+OK\r\n"[..], 2).await.is_err());
    }

    /// Replies cut anywhere by reads (here, a byte at a time) come out
    /// whole, in order.
    #[tokio::test]
    async fn reads_replies_cut_anywhere() {
        let bytes = b"*3\r\n$4\r\na\r\nb\r\n*2\r\n:1\r\n$-1\r\n*0\r\n+OK\r\n$0\r\n\r\n";
        let (mut tx, rx) = tokio::io::duplex(1);
        tokio::spawn(async move { tx.write_all(bytes).await });
        let mut reader = Reader::new(rx);
        assert_eq!(
            reader.next().await.unwrap(),
            Value::Array(vec![
                Value::Bulk(b"a\r\nb".to_vec()),
                Value::Array(vec![Value::Int(1), Value::Nil]),
                Value::Array(vec![]),
            ])
        );
        assert_eq!(reader.next().await.unwrap(), Value::Simple("OK".into()));
        assert_eq!(reader.next().await.unwrap(), Value::Bulk(vec![]));
        assert!(reader.next().await.is_err());
    }

    #[test]
    fn parses_urls() {
        let t = Target::parse("rediss://me:p%40ss@cache.redis.azure.net:10000/2").unwrap();
        assert_eq!(
            t,
            Target {
                host: "cache.redis.azure.net".into(),
                port: 10000,
                tls: true,
                username: Some("me".into()),
                password: Some("p@ss".into()),
                db: 2
            }
        );
        let t = Target::parse("redis://:secret@[::1]").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.username, t.password.as_deref()),
            ("::1", 6379, None, Some("secret"))
        );
        assert!(Target::parse("http://x").is_err());
        assert!(Target::parse("redis://x:port").is_err());
    }

    /// Against a real server, where at hand (WAFI_TEST_REDIS_URL).
    #[tokio::test]
    async fn talks_to_redis() {
        let Ok(url) = std::env::var("WAFI_TEST_REDIS_URL") else {
            return;
        };
        let target = Target::parse(&url).unwrap();
        let client = Client::connect(
            &target,
            None,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let key = format!("wafi-test-{}", wafi_common::rand::u64(..));
        let channel = format!("{key}:events");
        let mut subscription =
            Subscription::connect(&target, None, Duration::from_secs(5), &[&channel])
                .await
                .unwrap();
        assert_eq!(client.get(&key).await.unwrap(), None);
        client.set_ex(&key, "v", 60).await.unwrap();
        assert_eq!(client.get(&key).await.unwrap().as_deref(), Some("v"));
        client.del(&key).await.unwrap();
        assert_eq!(client.incr(&key).await.unwrap(), 1);
        client.del(&key).await.unwrap();
        client.hset(&key, "a", "1").await.unwrap();
        assert!(!client.hset_nx(&key, "a", "2").await.unwrap());
        assert!(client.hset_nx(&key, "b", "2").await.unwrap());
        assert_eq!(client.hget(&key, "b").await.unwrap().as_deref(), Some("2"));
        assert_eq!(client.hgetall(&key).await.unwrap().len(), 2);
        assert_eq!(client.hdel(&key, &["a", "zz"]).await.unwrap(), 1);
        client.del(&key).await.unwrap();
        // Scripts (loaded once, again after SCRIPT FLUSH), many at once.
        let script = "return redis.call('INCRBY', KEYS[1], ARGV[1])";
        let keys = [key.as_str()];
        let calls = (0..200).map(|_| client.eval(script, &keys, &["2"]));
        let results = futures_util::future::join_all(calls).await;
        assert!(results.iter().all(|r| r.is_ok()));
        assert_eq!(client.get(&key).await.unwrap().as_deref(), Some("400"));
        client.cmd(&[b"SCRIPT", b"FLUSH"]).await.unwrap();
        assert_eq!(
            client.eval(script, &[&key], &["1"]).await.unwrap(),
            Value::Int(401)
        );
        client.del(&key).await.unwrap();
        // Writes larger than a batch, and than the socket takes at once.
        let big: Vec<(String, String)> = (0..64)
            .map(|i| (i.to_string(), format!("{i}:").repeat(30_000)))
            .collect();
        let sets = big.iter().map(|(f, v)| client.hset(&key, f, v));
        let results = futures_util::future::join_all(sets).await;
        assert!(results.iter().all(|r| r.is_ok()));
        let all = client.hgetall(&key).await.unwrap();
        assert!(big.iter().all(|(f, v)| all.get(f) == Some(v)));
        client.del(&key).await.unwrap();
        client.publish(&channel, "hello").await.unwrap();
        assert_eq!(subscription.next().await.as_deref(), Some(&b"hello"[..]));
        assert!(client.cmd(&[b"NO-SUCH-COMMAND"]).await.is_err());
        assert!(!client.is_closed());
    }

    /// Authentication (a password; a user and password, as Entra tokens
    /// are) and TLS, against servers where at hand: WAFI_TEST_REDIS_AUTH_URL
    /// and WAFI_TEST_REDIS_ACL_URL (with credentials), WAFI_TEST_REDIS_TLS_URL
    /// with WAFI_TEST_REDIS_CA (its CA, PEM).
    #[tokio::test]
    async fn authenticates_and_speaks_tls() {
        let timeout = Duration::from_secs(5);
        for var in ["WAFI_TEST_REDIS_AUTH_URL", "WAFI_TEST_REDIS_ACL_URL"] {
            let Ok(url) = std::env::var(var) else {
                continue;
            };
            let target = Target::parse(&url).unwrap();
            let client = Client::connect(&target, None, timeout, timeout)
                .await
                .unwrap();
            assert_eq!(
                client.cmd(&[b"PING"]).await.unwrap(),
                Value::Simple("PONG".into())
            );
            let mut wrong = target.clone();
            wrong.password = Some("wrong".into());
            assert!(
                Client::connect(&wrong, None, timeout, timeout)
                    .await
                    .is_err(),
                "{var}"
            );
        }
        if let (Ok(url), Ok(ca)) = (
            std::env::var("WAFI_TEST_REDIS_TLS_URL"),
            std::env::var("WAFI_TEST_REDIS_CA"),
        ) {
            use rustls::pki_types::pem::PemObject;
            let target = Target::parse(&url).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls::pki_types::CertificateDer::pem_file_iter(&ca).unwrap() {
                roots.add(cert.unwrap()).unwrap();
            }
            let tls = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
            );
            let client = Client::connect(&target, Some(tls.clone()), timeout, timeout)
                .await
                .unwrap();
            let key = format!("wafi-test-{}", wafi_common::rand::u64(..));
            client.set_ex(&key, "over tls", 60).await.unwrap();
            assert_eq!(client.get(&key).await.unwrap().as_deref(), Some("over tls"));
            client.del(&key).await.unwrap();
            let value = "t".repeat(200_000);
            let fields = ["0", "1", "2", "3", "4", "5", "6", "7"];
            let sets = fields.iter().map(|f| client.hset(&key, f, &value));
            let results = futures_util::future::join_all(sets).await;
            assert!(results.iter().all(|r| r.is_ok()));
            let all = client.hgetall(&key).await.unwrap();
            assert!(all.len() == 8 && all.values().all(|v| *v == value));
            client.del(&key).await.unwrap();
            let mut subscription = Subscription::connect(&target, Some(tls), timeout, &[&key])
                .await
                .unwrap();
            client.publish(&key, "m").await.unwrap();
            assert_eq!(subscription.next().await.as_deref(), Some(&b"m"[..]));
            // The system's roots do not know the test CA: refused.
            assert!(
                Client::connect(&target, None, timeout, timeout)
                    .await
                    .is_err()
            );
        }
    }
}
