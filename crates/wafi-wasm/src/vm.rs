//! One instance of a plugin: a Wasmtime store with the proxy-wasm host
//! functions, its root context, and the contexts of the requests it serves.
//!
//! The sandbox: no files, no environment, no sockets (WASI with nothing
//! granted); network only through `proxy_http_call` to the upstreams the
//! configuration names; memory capped; every callback interrupted after its
//! time limit. A trap (time, memory, a panic in the plugin) poisons the
//! instance, which is then replaced.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use wasmtime::{
    Caller, Engine, Extern, Instance, InstancePre, Linker, Memory, Store, StoreLimits,
    StoreLimitsBuilder, Val,
};

use tokio::sync::mpsc;

use crate::abi::{self, Pairs, action, buffer, map, metric, status, stream};
use crate::grpc::{self, StreamSend};

/// Plugin-wide state, shared by its instances.
pub struct Shared {
    pub name: String,
    pub plugin_configuration: Vec<u8>,
    pub vm_configuration: Vec<u8>,
    /// Upstreams `proxy_http_call` may reach, by name.
    pub upstreams: HashMap<String, String>,
    pub memory_bytes: usize,
    /// Per callback, in epoch ticks (milliseconds).
    pub timeout_ticks: u64,
    data: Mutex<HashMap<String, (Vec<u8>, u32)>>,
    queues: Mutex<Queues>,
    metrics: Mutex<Vec<(i32, String)>>,
    pub prom: PluginMetrics,
}

#[derive(Default)]
struct Queues {
    by_name: HashMap<String, u32>,
    items: HashMap<u32, std::collections::VecDeque<Vec<u8>>>,
}

/// Metrics plugins define, as `wafi_gateway_plugin_*{plugin, name}`.
#[derive(Clone)]
pub struct PluginMetrics {
    pub counters: wafi_common::metrics::IntCounterVec,
    pub gauges: wafi_common::metrics::IntGaugeVec,
    pub histograms: wafi_common::metrics::HistogramVec,
}

impl Shared {
    pub fn new(
        name: String,
        plugin_configuration: Vec<u8>,
        vm_configuration: Vec<u8>,
        upstreams: HashMap<String, String>,
        memory_bytes: usize,
        timeout: Duration,
        prom: PluginMetrics,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            plugin_configuration,
            vm_configuration,
            upstreams,
            memory_bytes,
            timeout_ticks: (timeout.as_millis() as u64).max(1),
            data: Mutex::default(),
            queues: Mutex::default(),
            metrics: Mutex::default(),
            prom,
        })
    }
}

/// A response a plugin sent instead of the site's.
#[derive(Clone, Debug)]
pub struct Local {
    pub status: u16,
    pub headers: Pairs,
    pub body: Vec<u8>,
}

/// An HTTP call a plugin dispatched.
#[derive(Clone, Debug)]
pub struct Call {
    pub token: u32,
    pub base: String,
    pub headers: Pairs,
    pub body: Vec<u8>,
    pub timeout: Duration,
}

/// Work a callback asked for, started once it returns.
pub enum Op {
    Http(Call),
    Grpc {
        token: u32,
        request: grpc::Request,
        sends: mpsc::UnboundedReceiver<StreamSend>,
    },
}

#[derive(Clone, Debug, Default)]
pub struct CallResponse {
    pub headers: Pairs,
    pub body: Vec<u8>,
}

/// What the host knows about a request besides its headers.
#[derive(Clone, Debug)]
pub struct Props {
    pub request_id: String,
    pub source: SocketAddr,
    pub site: String,
    pub principal: Option<String>,
    pub protocol: String,
    /// TCP: the address the client connected to.
    pub destination: Option<SocketAddr>,
    /// TCP: the name the client asked for (SNI).
    pub server_name: Option<String>,
}

/// A request's state in the instance.
pub struct Ctx {
    pub request_headers: Pairs,
    pub request_trailers: Pairs,
    pub request_body: Option<Vec<u8>>,
    /// TCP: data from the client, and from the upstream.
    pub downstream_data: Option<Vec<u8>>,
    pub upstream_data: Option<Vec<u8>>,
    pub response_headers: Pairs,
    pub response_trailers: Pairs,
    pub response_body: Option<Vec<u8>>,
    pub local: Option<Local>,
    pub resumed: bool,
    pub closed: bool,
    /// Calls to start when the callback returns.
    pub ops: Vec<Op>,
    /// Calls whose answer the plugin awaits.
    pub open: HashSet<u32>,
    /// Of those, unary gRPC calls (and the message received so far).
    pub unary: HashMap<u32, Option<Vec<u8>>>,
    pub call_response: Option<CallResponse>,
    pub grpc_initial: Pairs,
    pub grpc_trailing: Pairs,
    pub grpc_message: Option<Vec<u8>>,
    /// Status of the last gRPC call closed (`proxy_get_status`).
    pub status: (u32, Vec<u8>),
    pub props: Props,
    custom: HashMap<Vec<u8>, Vec<u8>>,
}

impl Ctx {
    pub fn new(props: Props) -> Self {
        Self {
            request_headers: Vec::new(),
            request_trailers: Vec::new(),
            request_body: None,
            downstream_data: None,
            upstream_data: None,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            response_body: None,
            local: None,
            resumed: false,
            closed: false,
            ops: Vec::new(),
            open: HashSet::new(),
            unary: HashMap::new(),
            call_response: None,
            grpc_initial: Vec::new(),
            grpc_trailing: Vec::new(),
            grpc_message: None,
            status: (0, Vec::new()),
            props,
            custom: HashMap::new(),
        }
    }
}

pub struct Host {
    limits: StoreLimits,
    shared: Arc<Shared>,
    effective: u32,
    pub contexts: HashMap<u32, Ctx>,
    pub tick: Option<Duration>,
    next_token: u32,
    /// Open gRPC streams the plugin sends on, by token.
    pub grpc_streams: HashMap<u32, mpsc::UnboundedSender<StreamSend>>,
}

impl Host {
    fn ctx(&mut self) -> Option<&mut Ctx> {
        self.contexts.get_mut(&self.effective)
    }

    fn token(&mut self) -> u32 {
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1).max(1);
        token
    }
}

/// The linker with every host function, built once per plugin.
pub fn linker(engine: &Engine) -> anyhow::Result<Linker<Host>> {
    let mut linker: Linker<Host> = Linker::new(engine);
    define_host_functions(&mut linker)?;
    define_wasi(&mut linker)?;
    Ok(linker)
}

/// One instance and its root context.
pub struct Vm {
    pub store: Store<Host>,
    instance: Instance,
    pub root: u32,
    next_ctx: u32,
    pub poisoned: bool,
}

const ROOT: u32 = 1;

impl Vm {
    pub fn new(pre: &InstancePre<Host>, shared: Arc<Shared>) -> anyhow::Result<Self> {
        let host = Host {
            limits: StoreLimitsBuilder::new()
                .memory_size(shared.memory_bytes)
                .instances(1)
                .tables(4)
                .memories(1)
                .build(),
            shared: shared.clone(),
            effective: ROOT,
            contexts: HashMap::new(),
            tick: None,
            next_token: 1,
            grpc_streams: HashMap::new(),
        };
        let mut store = Store::new(pre.module().engine(), host);
        store.limiter(|h| &mut h.limits);
        store.epoch_deadline_trap();
        store.set_epoch_deadline(shared.timeout_ticks * 20);
        let instance = pre
            .instantiate(&mut store)
            .map_err(|e| anyhow!("{e:#}"))
            .context("instantiating")?;
        let mut vm = Self {
            store,
            instance,
            root: ROOT,
            next_ctx: ROOT + 1,
            poisoned: false,
        };
        // As Envoy starts plugins: the runtime's initialisation, then
        // `main` if the SDK put the plugin's set-up there. Start-up gets a
        // longer allowance than a callback.
        for init in ["_initialize", "_start"] {
            if vm.instance.get_func(&mut vm.store, init).is_some() {
                vm.invoke(init, &[], shared.timeout_ticks * 20)?;
                break;
            }
        }
        if vm.instance.get_func(&mut vm.store, "main").is_some() {
            vm.invoke("main", &[0, 0], shared.timeout_ticks * 20)?;
        }
        vm.store.data_mut().contexts.insert(
            ROOT,
            Ctx::new(Props {
                request_id: String::new(),
                source: SocketAddr::from(([0, 0, 0, 0], 0)),
                site: String::new(),
                principal: None,
                protocol: String::new(),
                destination: None,
                server_name: None,
            }),
        );
        vm.callback(ROOT, "proxy_on_context_create", &[ROOT as i32, 0])?;
        let vm_size = shared.vm_configuration.len() as i32;
        if vm.callback(ROOT, "proxy_on_vm_start", &[ROOT as i32, vm_size])? == Some(0) {
            bail!("the plugin refused to start (proxy_on_vm_start)");
        }
        let size = shared.plugin_configuration.len() as i32;
        if vm.callback(ROOT, "proxy_on_configure", &[ROOT as i32, size])? == Some(0) {
            bail!("the plugin refused its configuration (proxy_on_configure)");
        }
        Ok(vm)
    }

    fn invoke(&mut self, name: &str, args: &[i32], ticks: u64) -> anyhow::Result<Option<i32>> {
        let Some(func) = self.instance.get_func(&mut self.store, name) else {
            return Ok(None);
        };
        let ty = func.ty(&self.store);
        let params: Vec<Val> = ty
            .params()
            .zip(args.iter().chain(std::iter::repeat(&0)))
            .map(|(t, v)| match t {
                wasmtime::ValType::I64 => Val::I64(*v as i64),
                _ => Val::I32(*v),
            })
            .collect();
        let mut results = vec![Val::I32(0); ty.results().len()];
        self.store.set_epoch_deadline(ticks);
        if let Err(e) = func.call(&mut self.store, &params, &mut results) {
            self.poisoned = true;
            return Err(anyhow!("{e:#}")).with_context(|| format!("plugin trapped in {name}"));
        }
        Ok(results.first().and_then(|v| match v {
            Val::I32(n) => Some(*n),
            Val::I64(n) => Some(*n as i32),
            _ => None,
        }))
    }

    /// A callback as `context` (missing exports count as "continue").
    pub fn callback(
        &mut self,
        context: u32,
        name: &str,
        args: &[i32],
    ) -> anyhow::Result<Option<i32>> {
        self.store.data_mut().effective = context;
        let ticks = self.store.data().shared.timeout_ticks;
        self.invoke(name, args, ticks)
    }

    /// A new request context.
    pub fn begin(&mut self, props: Props) -> anyhow::Result<u32> {
        let id = self.next_ctx;
        self.next_ctx = self.next_ctx.wrapping_add(1).max(ROOT + 1);
        self.store.data_mut().contexts.insert(id, Ctx::new(props));
        self.callback(
            id,
            "proxy_on_context_create",
            &[id as i32, self.root as i32],
        )?;
        Ok(id)
    }

    /// The request is over: log, done, delete.
    pub fn end(&mut self, context: u32) {
        if !self.poisoned {
            let _ = self.callback(context, "proxy_on_log", &[context as i32]);
            let _ = self.callback(context, "proxy_on_done", &[context as i32]);
            let _ = self.callback(context, "proxy_on_delete", &[context as i32]);
        }
        let host = self.store.data_mut();
        if let Some(ctx) = host.contexts.remove(&context) {
            for token in ctx.open {
                if let Some(sender) = host.grpc_streams.remove(&token) {
                    let _ = sender.send(StreamSend::Cancel);
                }
            }
        }
    }

    pub fn ctx(&mut self, context: u32) -> Option<&mut Ctx> {
        self.store.data_mut().contexts.get_mut(&context)
    }

    pub fn tick(&mut self) -> anyhow::Result<()> {
        let root = self.root;
        self.callback(root, "proxy_on_tick", &[root as i32])
            .map(|_| ())
    }
}

// ---- host functions

type C<'a> = Caller<'a, Host>;

fn memory(caller: &mut C) -> Option<Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(m)) => Some(m),
        _ => None,
    }
}

fn read(caller: &mut C, ptr: i32, len: i32) -> Option<Vec<u8>> {
    if len == 0 {
        return Some(Vec::new());
    }
    let mem = memory(caller)?;
    let (ptr, len) = (ptr as u32 as usize, len as u32 as usize);
    mem.data(&*caller)
        .get(ptr..ptr.checked_add(len)?)
        .map(<[u8]>::to_vec)
}

fn write(caller: &mut C, ptr: i32, bytes: &[u8]) -> bool {
    let Some(mem) = memory(caller) else {
        return false;
    };
    let ptr = ptr as u32 as usize;
    match mem
        .data_mut(&mut *caller)
        .get_mut(ptr..ptr.saturating_add(bytes.len()))
    {
        Some(slot) => {
            slot.copy_from_slice(bytes);
            true
        }
        None => false,
    }
}

/// Hand `data` to the plugin: memory it allocates, its address and size at
/// `ret_ptr` and `ret_size`.
fn give(caller: &mut C, data: &[u8], ret_ptr: i32, ret_size: i32) -> anyhow::Result<i32> {
    let alloc = ["proxy_on_memory_allocate", "malloc"]
        .iter()
        .find_map(|name| caller.get_export(name)?.into_func())
        .context("the plugin exports no allocator")?;
    let mut out = [Val::I32(0)];
    alloc
        .call(&mut *caller, &[Val::I32(data.len() as i32)], &mut out)
        .map_err(|e| anyhow!("{e:#}"))?;
    let Val::I32(addr) = out[0] else {
        bail!("allocator returned no address");
    };
    if (addr == 0 && !data.is_empty())
        || !write(caller, addr, data)
        || !write(caller, ret_ptr, &(addr as u32).to_le_bytes())
        || !write(caller, ret_size, &(data.len() as u32).to_le_bytes())
    {
        return Ok(status::INTERNAL_FAILURE);
    }
    Ok(status::OK)
}

fn pairs_mut(host: &mut Host, map_type: i32) -> Option<&mut Pairs> {
    let ctx = host.ctx()?;
    match map_type {
        map::HTTP_REQUEST_HEADERS => Some(&mut ctx.request_headers),
        map::HTTP_REQUEST_TRAILERS => Some(&mut ctx.request_trailers),
        map::HTTP_RESPONSE_HEADERS => Some(&mut ctx.response_headers),
        map::HTTP_RESPONSE_TRAILERS => Some(&mut ctx.response_trailers),
        map::HTTP_CALL_RESPONSE_HEADERS => ctx.call_response.as_mut().map(|r| &mut r.headers),
        map::HTTP_CALL_RESPONSE_TRAILERS => None,
        map::GRPC_RECEIVE_INITIAL_METADATA => Some(&mut ctx.grpc_initial),
        map::GRPC_RECEIVE_TRAILING_METADATA => Some(&mut ctx.grpc_trailing),
        _ => None,
    }
}

fn buffer_of(host: &mut Host, buffer_type: i32) -> Option<Vec<u8>> {
    match buffer_type {
        buffer::VM_CONFIGURATION => Some(host.shared.vm_configuration.clone()),
        buffer::PLUGIN_CONFIGURATION => Some(host.shared.plugin_configuration.clone()),
        _ => {
            let ctx = host.ctx()?;
            match buffer_type {
                buffer::HTTP_REQUEST_BODY => ctx.request_body.clone(),
                buffer::HTTP_RESPONSE_BODY => ctx.response_body.clone(),
                buffer::HTTP_CALL_RESPONSE_BODY => {
                    ctx.call_response.as_ref().map(|r| r.body.clone())
                }
                buffer::GRPC_RECEIVE_BUFFER => ctx.grpc_message.clone(),
                buffer::DOWNSTREAM_DATA => ctx.downstream_data.clone(),
                buffer::UPSTREAM_DATA => ctx.upstream_data.clone(),
                _ => None,
            }
        }
    }
}

fn header_value(pairs: &Pairs, name: &str) -> Option<Vec<u8>> {
    let values: Vec<&[u8]> = pairs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
        .collect();
    (!values.is_empty()).then(|| values.join(&b","[..]))
}

fn property(host: &mut Host, path: &[u8]) -> Option<Vec<u8>> {
    let plugin = host.shared.name.clone();
    let ctx = host.ctx()?;
    if let Some(v) = ctx.custom.get(path) {
        return Some(v.clone());
    }
    let header = |name: &str| header_value(&ctx.request_headers, name);
    let parts: Vec<&[u8]> = path.split(|b| *b == 0).collect();
    let key: Vec<String> = parts
        .iter()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    let key: Vec<&str> = key.iter().map(String::as_str).collect();
    match key.as_slice() {
        ["request", "path"] => header(":path"),
        ["request", "url_path"] => header(":path").map(|p| {
            let end = p.iter().position(|b| *b == b'?').unwrap_or(p.len());
            p[..end].to_vec()
        }),
        ["request", "host"] => header(":authority"),
        ["request", "method"] => header(":method"),
        ["request", "scheme"] => header(":scheme"),
        ["request", "id"] => Some(ctx.props.request_id.as_bytes().to_vec()),
        ["request", "protocol"] => Some(ctx.props.protocol.as_bytes().to_vec()),
        ["source", "address"] => Some(ctx.props.source.to_string().into_bytes()),
        ["source", "port"] => Some(u64::from(ctx.props.source.port()).to_le_bytes().to_vec()),
        ["response", "code"] => header_value(&ctx.response_headers, ":status")
            .and_then(|s| String::from_utf8(s).ok()?.parse::<u64>().ok())
            .map(|code| code.to_le_bytes().to_vec()),
        ["plugin_name"] | ["plugin_root_id"] => Some(plugin.into_bytes()),
        ["plugin_vm_id"] => Some(Vec::new()),
        ["destination", "address"] => ctx.props.destination.map(|a| a.to_string().into_bytes()),
        ["destination", "port"] => ctx
            .props
            .destination
            .map(|a| u64::from(a.port()).to_le_bytes().to_vec()),
        ["connection", "requested_server_name"] => ctx
            .props
            .server_name
            .as_ref()
            .map(|n| n.as_bytes().to_vec()),
        ["wafi", "site"] => Some(ctx.props.site.as_bytes().to_vec()),
        ["wafi", "principal"] => ctx.props.principal.as_ref().map(|p| p.as_bytes().to_vec()),
        _ => None,
    }
}

macro_rules! host_fn {
    ($linker:expr, $name:literal, |$caller:ident $(, $arg:ident : $ty:ty)*| $body:block) => {
        $linker
            .func_wrap("env", $name, move |#[allow(unused_mut)] mut $caller: C, $($arg: $ty),*| -> wasmtime::Result<i32> {
                // A closure, so `return` in a body returns its status.
                #[allow(clippy::redundant_closure_call)]
                let result: anyhow::Result<i32> = (|| $body)();
                result.map_err(|e| wasmtime::format_err!("{e:#}"))
            })
            .map_err(|e| anyhow!("{e:#}"))?;
    };
}

fn define_host_functions(linker: &mut Linker<Host>) -> anyhow::Result<()> {
    host_fn!(
        linker,
        "proxy_log",
        |caller, level: i32, ptr: i32, len: i32| {
            let message = read(&mut caller, ptr, len).unwrap_or_default();
            let message = String::from_utf8_lossy(&message);
            let plugin = caller.data().shared.name.clone();
            match level {
                0 => tracing::trace!(%plugin, "{message}"),
                1 => tracing::debug!(%plugin, "{message}"),
                2 => tracing::info!(%plugin, "{message}"),
                3 => tracing::warn!(%plugin, "{message}"),
                _ => tracing::error!(%plugin, "{message}"),
            }
            Ok(status::OK)
        }
    );
    host_fn!(linker, "proxy_get_log_level", |caller, ret: i32| {
        let level: u32 = if tracing::enabled!(tracing::Level::DEBUG) {
            1
        } else {
            2
        };
        Ok(if write(&mut caller, ret, &level.to_le_bytes()) {
            status::OK
        } else {
            status::BAD_ARGUMENT
        })
    });
    host_fn!(
        linker,
        "proxy_get_current_time_nanoseconds",
        |caller, ret: i32| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            Ok(if write(&mut caller, ret, &now.to_le_bytes()) {
                status::OK
            } else {
                status::BAD_ARGUMENT
            })
        }
    );
    host_fn!(
        linker,
        "proxy_set_tick_period_milliseconds",
        |caller, period: i32| {
            caller.data_mut().tick =
                (period > 0).then(|| Duration::from_millis(period as u32 as u64));
            Ok(status::OK)
        }
    );
    host_fn!(
        linker,
        "proxy_get_buffer_bytes",
        |caller, kind: i32, start: i32, max: i32, ret_ptr: i32, ret_size: i32| {
            let Some(data) = buffer_of(caller.data_mut(), kind) else {
                return Ok(status::NOT_FOUND);
            };
            let start = (start as u32 as usize).min(data.len());
            let end = start.saturating_add(max as u32 as usize).min(data.len());
            give(&mut caller, &data[start..end], ret_ptr, ret_size)
        }
    );
    host_fn!(
        linker,
        "proxy_set_buffer_bytes",
        |caller, kind: i32, start: i32, size: i32, ptr: i32, len: i32| {
            let Some(bytes) = read(&mut caller, ptr, len) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let Some(ctx) = caller.data_mut().ctx() else {
                return Ok(status::NOT_FOUND);
            };
            let target = match kind {
                buffer::HTTP_REQUEST_BODY => &mut ctx.request_body,
                buffer::HTTP_RESPONSE_BODY => &mut ctx.response_body,
                buffer::DOWNSTREAM_DATA => &mut ctx.downstream_data,
                buffer::UPSTREAM_DATA => &mut ctx.upstream_data,
                _ => return Ok(status::NOT_FOUND),
            };
            let buf = target.get_or_insert_with(Vec::new);
            let start = (start as u32 as usize).min(buf.len());
            let end = start.saturating_add(size as u32 as usize).min(buf.len());
            buf.splice(start..end, bytes);
            Ok(status::OK)
        }
    );
    host_fn!(
        linker,
        "proxy_get_header_map_pairs",
        |caller, kind: i32, ret_ptr: i32, ret_size: i32| {
            let Some(pairs) = pairs_mut(caller.data_mut(), kind).map(|p| abi::encode_pairs(p))
            else {
                return Ok(status::NOT_FOUND);
            };
            give(&mut caller, &pairs, ret_ptr, ret_size)
        }
    );
    host_fn!(
        linker,
        "proxy_set_header_map_pairs",
        |caller, kind: i32, ptr: i32, len: i32| {
            let Some(new) = read(&mut caller, ptr, len).and_then(|b| abi::decode_pairs(&b)) else {
                return Ok(status::BAD_ARGUMENT);
            };
            match pairs_mut(caller.data_mut(), kind) {
                Some(pairs) => {
                    *pairs = new;
                    Ok(status::OK)
                }
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_get_header_map_value",
        |caller, kind: i32, kptr: i32, klen: i32, ret_ptr: i32, ret_size: i32| {
            let Some(key) = read(&mut caller, kptr, klen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let key = String::from_utf8_lossy(&key).to_ascii_lowercase();
            let Some(value) =
                pairs_mut(caller.data_mut(), kind).and_then(|p| header_value(p, &key))
            else {
                return Ok(status::NOT_FOUND);
            };
            give(&mut caller, &value, ret_ptr, ret_size)
        }
    );
    host_fn!(
        linker,
        "proxy_replace_header_map_value",
        |caller, kind: i32, kptr: i32, klen: i32, vptr: i32, vlen: i32| {
            let (Some(key), Some(value)) =
                (read(&mut caller, kptr, klen), read(&mut caller, vptr, vlen))
            else {
                return Ok(status::BAD_ARGUMENT);
            };
            let key = String::from_utf8_lossy(&key).to_ascii_lowercase();
            match pairs_mut(caller.data_mut(), kind) {
                Some(pairs) => {
                    match pairs.iter().position(|(k, _)| *k == key) {
                        Some(at) => {
                            pairs[at].1 = value;
                            let mut i = at + 1;
                            while i < pairs.len() {
                                if pairs[i].0 == key {
                                    pairs.remove(i);
                                } else {
                                    i += 1;
                                }
                            }
                        }
                        None => pairs.push((key, value)),
                    }
                    Ok(status::OK)
                }
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_add_header_map_value",
        |caller, kind: i32, kptr: i32, klen: i32, vptr: i32, vlen: i32| {
            let (Some(key), Some(value)) =
                (read(&mut caller, kptr, klen), read(&mut caller, vptr, vlen))
            else {
                return Ok(status::BAD_ARGUMENT);
            };
            let key = String::from_utf8_lossy(&key).to_ascii_lowercase();
            match pairs_mut(caller.data_mut(), kind) {
                Some(pairs) => {
                    pairs.push((key, value));
                    Ok(status::OK)
                }
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_remove_header_map_value",
        |caller, kind: i32, kptr: i32, klen: i32| {
            let Some(key) = read(&mut caller, kptr, klen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let key = String::from_utf8_lossy(&key).to_ascii_lowercase();
            match pairs_mut(caller.data_mut(), kind) {
                Some(pairs) => {
                    pairs.retain(|(k, _)| *k != key);
                    Ok(status::OK)
                }
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_get_property",
        |caller, pptr: i32, plen: i32, ret_ptr: i32, ret_size: i32| {
            let Some(path) = read(&mut caller, pptr, plen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            match property(caller.data_mut(), &path) {
                Some(value) => give(&mut caller, &value, ret_ptr, ret_size),
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_set_property",
        |caller, pptr: i32, plen: i32, vptr: i32, vlen: i32| {
            let (Some(path), Some(value)) =
                (read(&mut caller, pptr, plen), read(&mut caller, vptr, vlen))
            else {
                return Ok(status::BAD_ARGUMENT);
            };
            if let Some(ctx) = caller.data_mut().ctx() {
                ctx.custom.insert(path, value);
            }
            Ok(status::OK)
        }
    );
    host_fn!(
        linker,
        "proxy_get_shared_data",
        |caller, kptr: i32, klen: i32, ret_ptr: i32, ret_size: i32, ret_cas: i32| {
            let Some(key) = read(&mut caller, kptr, klen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let key = String::from_utf8_lossy(&key).into_owned();
            let found = caller.data().shared.data.lock().unwrap().get(&key).cloned();
            let Some((value, cas)) = found else {
                return Ok(status::NOT_FOUND);
            };
            if !write(&mut caller, ret_cas, &cas.to_le_bytes()) {
                return Ok(status::BAD_ARGUMENT);
            }
            give(&mut caller, &value, ret_ptr, ret_size)
        }
    );
    host_fn!(
        linker,
        "proxy_set_shared_data",
        |caller, kptr: i32, klen: i32, vptr: i32, vlen: i32, cas: i32| {
            let (Some(key), Some(value)) =
                (read(&mut caller, kptr, klen), read(&mut caller, vptr, vlen))
            else {
                return Ok(status::BAD_ARGUMENT);
            };
            let key = String::from_utf8_lossy(&key).into_owned();
            let shared = caller.data().shared.clone();
            let mut data = shared.data.lock().unwrap();
            let current = data.get(&key).map_or(0, |(_, c)| *c);
            if cas != 0 && cas as u32 != current {
                return Ok(status::CAS_MISMATCH);
            }
            // CAS values start at 1, so 0 always means "no check".
            data.insert(key, (value, current.wrapping_add(1).max(1)));
            Ok(status::OK)
        }
    );
    host_fn!(
        linker,
        "proxy_register_shared_queue",
        |caller, nptr: i32, nlen: i32, ret_id: i32| {
            let Some(name) = read(&mut caller, nptr, nlen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let name = String::from_utf8_lossy(&name).into_owned();
            let shared = caller.data().shared.clone();
            let id = {
                let mut queues = shared.queues.lock().unwrap();
                let next = queues.by_name.len() as u32 + 1;
                let id = *queues.by_name.entry(name).or_insert(next);
                queues.items.entry(id).or_default();
                id
            };
            Ok(if write(&mut caller, ret_id, &id.to_le_bytes()) {
                status::OK
            } else {
                status::BAD_ARGUMENT
            })
        }
    );
    host_fn!(
        linker,
        "proxy_resolve_shared_queue",
        |caller, _vptr: i32, _vlen: i32, nptr: i32, nlen: i32, ret_id: i32| {
            let Some(name) = read(&mut caller, nptr, nlen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let name = String::from_utf8_lossy(&name).into_owned();
            let id = caller
                .data()
                .shared
                .queues
                .lock()
                .unwrap()
                .by_name
                .get(&name)
                .copied();
            match id {
                Some(id) if write(&mut caller, ret_id, &id.to_le_bytes()) => Ok(status::OK),
                Some(_) => Ok(status::BAD_ARGUMENT),
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_enqueue_shared_queue",
        |caller, id: i32, ptr: i32, len: i32| {
            let Some(value) = read(&mut caller, ptr, len) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let shared = caller.data().shared.clone();
            let mut queues = shared.queues.lock().unwrap();
            match queues.items.get_mut(&(id as u32)) {
                Some(q) if q.len() < 10_000 => {
                    q.push_back(value);
                    Ok(status::OK)
                }
                Some(_) => Ok(status::INTERNAL_FAILURE),
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_dequeue_shared_queue",
        |caller, id: i32, ret_ptr: i32, ret_size: i32| {
            let item = {
                let shared = caller.data().shared.clone();
                let mut queues = shared.queues.lock().unwrap();
                match queues.items.get_mut(&(id as u32)) {
                    Some(q) => q.pop_front().ok_or(status::EMPTY),
                    None => Err(status::NOT_FOUND),
                }
            };
            match item {
                Ok(value) => give(&mut caller, &value, ret_ptr, ret_size),
                Err(code) => Ok(code),
            }
        }
    );
    host_fn!(linker, "proxy_continue_stream", |caller, kind: i32| {
        if let Some(ctx) = caller.data_mut().ctx()
            && matches!(
                kind,
                stream::HTTP_REQUEST
                    | stream::HTTP_RESPONSE
                    | stream::DOWNSTREAM
                    | stream::UPSTREAM
            )
        {
            ctx.resumed = true;
        }
        Ok(status::OK)
    });
    host_fn!(linker, "proxy_close_stream", |caller, _kind: i32| {
        if let Some(ctx) = caller.data_mut().ctx() {
            ctx.closed = true;
        }
        Ok(status::OK)
    });
    host_fn!(linker, "proxy_continue_request", |caller| {
        if let Some(ctx) = caller.data_mut().ctx() {
            ctx.resumed = true;
        }
        Ok(status::OK)
    });
    host_fn!(linker, "proxy_continue_response", |caller| {
        if let Some(ctx) = caller.data_mut().ctx() {
            ctx.resumed = true;
        }
        Ok(status::OK)
    });
    host_fn!(
        linker,
        "proxy_send_local_response",
        |caller,
         code: i32,
         _dptr: i32,
         _dlen: i32,
         bptr: i32,
         blen: i32,
         hptr: i32,
         hlen: i32,
         _grpc: i32| {
            let body = read(&mut caller, bptr, blen).unwrap_or_default();
            let Some(headers) = read(&mut caller, hptr, hlen).and_then(|b| abi::decode_pairs(&b))
            else {
                return Ok(status::BAD_ARGUMENT);
            };
            let Ok(code) = u16::try_from(code) else {
                return Ok(status::BAD_ARGUMENT);
            };
            match caller.data_mut().ctx() {
                Some(ctx) => {
                    ctx.local = Some(Local {
                        status: code,
                        headers,
                        body,
                    });
                    Ok(status::OK)
                }
                None => Ok(status::NOT_FOUND),
            }
        }
    );
    host_fn!(
        linker,
        "proxy_http_call",
        |caller,
         uptr: i32,
         ulen: i32,
         hptr: i32,
         hlen: i32,
         bptr: i32,
         blen: i32,
         _tptr: i32,
         _tlen: i32,
         timeout: i32,
         ret_token: i32| {
            let Some(upstream) = read(&mut caller, uptr, ulen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let upstream = String::from_utf8_lossy(&upstream).into_owned();
            let Some(base) = caller.data().shared.upstreams.get(&upstream).cloned() else {
                // Only the upstreams the configuration names are reachable.
                return Ok(status::BAD_ARGUMENT);
            };
            let Some(headers) = read(&mut caller, hptr, hlen).and_then(|b| abi::decode_pairs(&b))
            else {
                return Ok(status::BAD_ARGUMENT);
            };
            let body = read(&mut caller, bptr, blen).unwrap_or_default();
            let host = caller.data_mut();
            let token = host.token();
            let Some(ctx) = host.ctx() else {
                return Ok(status::BAD_ARGUMENT);
            };
            ctx.open.insert(token);
            ctx.ops.push(Op::Http(Call {
                token,
                base,
                headers,
                body,
                timeout: Duration::from_millis((timeout as u32 as u64).clamp(1, 60_000)),
            }));
            Ok(if write(&mut caller, ret_token, &token.to_le_bytes()) {
                status::OK
            } else {
                status::BAD_ARGUMENT
            })
        }
    );
    host_fn!(
        linker,
        "proxy_get_status",
        |caller, ret_code: i32, ret_ptr: i32, ret_size: i32| {
            let (code, message) = caller
                .data_mut()
                .ctx()
                .map(|c| c.status.clone())
                .unwrap_or_default();
            if !write(&mut caller, ret_code, &code.to_le_bytes()) {
                return Ok(status::BAD_ARGUMENT);
            }
            give(&mut caller, &message, ret_ptr, ret_size)
        }
    );
    host_fn!(
        linker,
        "proxy_grpc_call",
        |caller,
         uptr: i32,
         ulen: i32,
         sptr: i32,
         slen: i32,
         mptr: i32,
         mlen: i32,
         hptr: i32,
         hlen: i32,
         bptr: i32,
         blen: i32,
         timeout: i32,
         ret_token: i32| {
            let Some((request, token)) = grpc_request(
                &mut caller,
                [uptr, ulen, sptr, slen, mptr, mlen, hptr, hlen],
                Some(timeout),
            )?
            else {
                return Ok(status::PARSE_FAILURE);
            };
            let message = read(&mut caller, bptr, blen).unwrap_or_default();
            let (sender, sends) = mpsc::unbounded_channel();
            let _ = sender.send(StreamSend::Message(message));
            let _ = sender.send(StreamSend::End);
            let Some(ctx) = caller.data_mut().ctx() else {
                return Ok(status::INTERNAL_FAILURE);
            };
            ctx.open.insert(token);
            ctx.unary.insert(token, None);
            ctx.ops.push(Op::Grpc {
                token,
                request,
                sends,
            });
            Ok(if write(&mut caller, ret_token, &token.to_le_bytes()) {
                status::OK
            } else {
                status::INTERNAL_FAILURE
            })
        }
    );
    host_fn!(
        linker,
        "proxy_grpc_stream",
        |caller,
         uptr: i32,
         ulen: i32,
         sptr: i32,
         slen: i32,
         mptr: i32,
         mlen: i32,
         hptr: i32,
         hlen: i32,
         ret_token: i32| {
            let Some((request, token)) = grpc_request(
                &mut caller,
                [uptr, ulen, sptr, slen, mptr, mlen, hptr, hlen],
                None,
            )?
            else {
                return Ok(status::PARSE_FAILURE);
            };
            let (sender, sends) = mpsc::unbounded_channel();
            let host = caller.data_mut();
            host.grpc_streams.insert(token, sender);
            let Some(ctx) = host.ctx() else {
                return Ok(status::INTERNAL_FAILURE);
            };
            ctx.open.insert(token);
            ctx.ops.push(Op::Grpc {
                token,
                request,
                sends,
            });
            Ok(if write(&mut caller, ret_token, &token.to_le_bytes()) {
                status::OK
            } else {
                status::INTERNAL_FAILURE
            })
        }
    );
    host_fn!(
        linker,
        "proxy_grpc_send",
        |caller, token: i32, ptr: i32, len: i32, end: i32| {
            let Some(message) = read(&mut caller, ptr, len) else {
                return Ok(status::BAD_ARGUMENT);
            };
            let Some(sender) = caller.data().grpc_streams.get(&(token as u32)).cloned() else {
                return Ok(status::NOT_FOUND);
            };
            if len > 0 || end == 0 {
                let _ = sender.send(StreamSend::Message(message));
            }
            if end != 0 {
                let _ = sender.send(StreamSend::End);
            }
            Ok(status::OK)
        }
    );
    host_fn!(linker, "proxy_grpc_cancel", |caller, token: i32| {
        let token = token as u32;
        let host = caller.data_mut();
        if let Some(sender) = host.grpc_streams.remove(&token) {
            let _ = sender.send(StreamSend::Cancel);
        }
        // Its answer, if it still comes, is not delivered.
        Ok(if forget(host, token) {
            status::OK
        } else {
            status::NOT_FOUND
        })
    });
    host_fn!(linker, "proxy_grpc_close", |caller, token: i32| {
        let token = token as u32;
        let host = caller.data_mut();
        match host.grpc_streams.get(&token) {
            // No more messages from the plugin; the answer still comes.
            Some(sender) => {
                let _ = sender.send(StreamSend::End);
                Ok(status::OK)
            }
            None => Ok(if forget(host, token) {
                status::OK
            } else {
                status::NOT_FOUND
            }),
        }
    });
    host_fn!(
        linker,
        "proxy_set_effective_context",
        |caller, context: i32| {
            let host = caller.data_mut();
            if host.contexts.contains_key(&(context as u32)) {
                host.effective = context as u32;
                Ok(status::OK)
            } else {
                Ok(status::BAD_ARGUMENT)
            }
        }
    );
    host_fn!(linker, "proxy_done", |caller| {
        let _ = caller;
        Ok(status::OK)
    });
    host_fn!(
        linker,
        "proxy_call_foreign_function",
        |caller, _nptr: i32, _nlen: i32, _aptr: i32, _alen: i32, _ret_ptr: i32, _ret_size: i32| {
            let _ = caller;
            Ok(status::NOT_FOUND)
        }
    );
    host_fn!(
        linker,
        "proxy_define_metric",
        |caller, kind: i32, nptr: i32, nlen: i32, ret_id: i32| {
            let Some(name) = read(&mut caller, nptr, nlen) else {
                return Ok(status::BAD_ARGUMENT);
            };
            if !matches!(kind, metric::COUNTER | metric::GAUGE | metric::HISTOGRAM) {
                return Ok(status::BAD_ARGUMENT);
            }
            let name = String::from_utf8_lossy(&name).into_owned();
            let shared = caller.data().shared.clone();
            let id = {
                let mut metrics = shared.metrics.lock().unwrap();
                match metrics.iter().position(|(k, n)| *k == kind && *n == name) {
                    Some(at) => at,
                    None => {
                        if metrics.len() >= 1_000 {
                            return Ok(status::INTERNAL_FAILURE);
                        }
                        metrics.push((kind, name));
                        metrics.len() - 1
                    }
                }
            } as u32;
            Ok(if write(&mut caller, ret_id, &id.to_le_bytes()) {
                status::OK
            } else {
                status::BAD_ARGUMENT
            })
        }
    );
    host_fn!(
        linker,
        "proxy_increment_metric",
        |caller, id: i32, offset: i64| {
            let shared = caller.data().shared.clone();
            let Some((kind, name)) = shared
                .metrics
                .lock()
                .unwrap()
                .get(id as u32 as usize)
                .cloned()
            else {
                return Ok(status::NOT_FOUND);
            };
            let labels = [shared.name.as_str(), name.as_str()];
            match kind {
                metric::COUNTER if offset >= 0 => shared
                    .prom
                    .counters
                    .with_label_values(&labels)
                    .inc_by(offset as u64),
                metric::GAUGE => shared.prom.gauges.with_label_values(&labels).add(offset),
                _ => return Ok(status::BAD_ARGUMENT),
            }
            Ok(status::OK)
        }
    );
    host_fn!(
        linker,
        "proxy_record_metric",
        |caller, id: i32, value: i64| {
            let shared = caller.data().shared.clone();
            let Some((kind, name)) = shared
                .metrics
                .lock()
                .unwrap()
                .get(id as u32 as usize)
                .cloned()
            else {
                return Ok(status::NOT_FOUND);
            };
            let labels = [shared.name.as_str(), name.as_str()];
            match kind {
                metric::GAUGE => shared.prom.gauges.with_label_values(&labels).set(value),
                metric::HISTOGRAM => shared
                    .prom
                    .histograms
                    .with_label_values(&labels)
                    .observe(value as u64 as f64),
                _ => return Ok(status::BAD_ARGUMENT),
            }
            Ok(status::OK)
        }
    );
    host_fn!(linker, "proxy_get_metric", |caller, id: i32, ret: i32| {
        let shared = caller.data().shared.clone();
        let Some((kind, name)) = shared
            .metrics
            .lock()
            .unwrap()
            .get(id as u32 as usize)
            .cloned()
        else {
            return Ok(status::NOT_FOUND);
        };
        let labels = [shared.name.as_str(), name.as_str()];
        let value: u64 = match kind {
            metric::COUNTER => shared.prom.counters.with_label_values(&labels).get(),
            metric::GAUGE => shared.prom.gauges.with_label_values(&labels).get() as u64,
            _ => return Ok(status::BAD_ARGUMENT),
        };
        Ok(if write(&mut caller, ret, &value.to_le_bytes()) {
            status::OK
        } else {
            status::BAD_ARGUMENT
        })
    });
    Ok(())
}

/// Stop waiting for a call's answer; false when there was no such call.
fn forget(host: &mut Host, token: u32) -> bool {
    match host.ctx() {
        Some(ctx) if ctx.open.contains(&token) => {
            ctx.open.remove(&token);
            ctx.unary.remove(&token);
            true
        }
        _ => false,
    }
}

/// A gRPC call's upstream, service, method and metadata, and its token.
/// None when the plugin named an upstream the configuration does not
/// declare, or a service or method that is not a name.
fn grpc_request(
    caller: &mut C,
    [uptr, ulen, sptr, slen, mptr, mlen, hptr, hlen]: [i32; 8],
    timeout: Option<i32>,
) -> anyhow::Result<Option<(grpc::Request, u32)>> {
    let text = |caller: &mut C, ptr, len| {
        read(caller, ptr, len).map(|b| String::from_utf8_lossy(&b).into_owned())
    };
    let (Some(upstream), Some(service), Some(method)) = (
        text(caller, uptr, ulen),
        text(caller, sptr, slen),
        text(caller, mptr, mlen),
    ) else {
        return Ok(None);
    };
    let Some(metadata) = read(caller, hptr, hlen).and_then(|b| abi::decode_pairs(&b)) else {
        return Ok(None);
    };
    let Some(base) = caller.data().shared.upstreams.get(&upstream).cloned() else {
        return Ok(None);
    };
    // A service or method cannot leave the path.
    let name_ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    if !name_ok(&service) || !name_ok(&method) {
        return Ok(None);
    }
    let token = caller.data_mut().token();
    Ok(Some((
        grpc::Request {
            base,
            service,
            method,
            metadata,
            timeout: timeout
                .filter(|t| *t > 0)
                .map(|t| Duration::from_millis(t as u32 as u64)),
        },
        token,
    )))
}

/// The little of WASI (preview 1) plugins need: their output goes to the
/// log, randomness, clocks, and no arguments, environment or files. Any
/// other WASI function traps if called.
fn define_wasi(linker: &mut Linker<Host>) -> anyhow::Result<()> {
    const W: &str = "wasi_snapshot_preview1";
    const SUCCESS: i32 = 0;
    const BADF: i32 = 8;
    const NOSYS: i32 = 52;
    let wrap = |e: wasmtime::Error| anyhow!("{e:#}");
    linker
        .func_wrap(
            W,
            "fd_write",
            |mut caller: C, fd: i32, iovs: i32, count: i32, written: i32| -> i32 {
                if fd != 1 && fd != 2 {
                    return BADF;
                }
                let mut text = Vec::new();
                for i in 0..count.clamp(0, 1024) {
                    let Some(iov) = read(&mut caller, iovs + i * 8, 8) else {
                        return BADF;
                    };
                    let ptr = i32::from_le_bytes(iov[0..4].try_into().unwrap());
                    let len = i32::from_le_bytes(iov[4..8].try_into().unwrap());
                    match read(&mut caller, ptr, len) {
                        Some(bytes) => text.extend_from_slice(&bytes),
                        None => return BADF,
                    }
                }
                let plugin = caller.data().shared.name.clone();
                for line in String::from_utf8_lossy(&text)
                    .lines()
                    .filter(|l| !l.is_empty())
                {
                    tracing::warn!(%plugin, "{line}");
                }
                if write(&mut caller, written, &(text.len() as u32).to_le_bytes()) {
                    SUCCESS
                } else {
                    BADF
                }
            },
        )
        .map_err(wrap)?;
    linker
        .func_wrap(
            W,
            "random_get",
            |mut caller: C, buf: i32, len: i32| -> i32 {
                let mut bytes = vec![0u8; len.clamp(0, 1 << 20) as usize];
                if getrandom::fill(&mut bytes).is_err() || !write(&mut caller, buf, &bytes) {
                    return BADF;
                }
                SUCCESS
            },
        )
        .map_err(wrap)?;
    linker
        .func_wrap(
            W,
            "clock_time_get",
            |mut caller: C, id: i32, _precision: i64, ret: i32| -> i32 {
                static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
                let ns = match id {
                    // Monotonic (and process/thread CPU time, approximated).
                    1..=3 => START
                        .get_or_init(std::time::Instant::now)
                        .elapsed()
                        .as_nanos() as u64,
                    _ => std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                };
                if write(&mut caller, ret, &ns.to_le_bytes()) {
                    SUCCESS
                } else {
                    BADF
                }
            },
        )
        .map_err(wrap)?;
    for name in ["environ_sizes_get", "args_sizes_get"] {
        linker
            .func_wrap(W, name, |mut caller: C, count: i32, size: i32| -> i32 {
                if write(&mut caller, count, &0u32.to_le_bytes())
                    && write(&mut caller, size, &0u32.to_le_bytes())
                {
                    SUCCESS
                } else {
                    BADF
                }
            })
            .map_err(wrap)?;
    }
    for name in ["environ_get", "args_get"] {
        linker
            .func_wrap(W, name, |_: C, _: i32, _: i32| -> i32 { SUCCESS })
            .map_err(wrap)?;
    }
    linker
        .func_wrap(W, "proc_exit", |_: C, code: i32| -> wasmtime::Result<()> {
            Err(wasmtime::format_err!("the plugin exited ({code})"))
        })
        .map_err(wrap)?;
    linker
        .func_wrap(W, "sched_yield", |_: C| -> i32 { SUCCESS })
        .map_err(wrap)?;
    for name in ["fd_close", "fd_sync", "fd_datasync"] {
        linker
            .func_wrap(W, name, |_: C, _: i32| -> i32 { BADF })
            .map_err(wrap)?;
    }
    for name in ["fd_fdstat_get", "fd_prestat_get", "fd_filestat_get"] {
        linker
            .func_wrap(W, name, |_: C, _: i32, _: i32| -> i32 { BADF })
            .map_err(wrap)?;
    }
    linker
        .func_wrap(
            W,
            "fd_prestat_dir_name",
            |_: C, _: i32, _: i32, _: i32| -> i32 { BADF },
        )
        .map_err(wrap)?;
    linker
        .func_wrap(
            W,
            "fd_seek",
            |_: C, _: i32, _: i64, _: i32, _: i32| -> i32 { BADF },
        )
        .map_err(wrap)?;
    linker
        .func_wrap(
            W,
            "fd_read",
            |_: C, _: i32, _: i32, _: i32, _: i32| -> i32 { BADF },
        )
        .map_err(wrap)?;
    linker
        .func_wrap(
            W,
            "poll_oneoff",
            |_: C, _: i32, _: i32, _: i32, _: i32| -> i32 { NOSYS },
        )
        .map_err(wrap)?;
    Ok(())
}

/// Continue, unless the plugin asked to pause.
pub fn paused(result: Option<i32>) -> bool {
    result == Some(action::PAUSE)
}
