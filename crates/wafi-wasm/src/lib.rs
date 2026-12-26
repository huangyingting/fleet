//! Plugins for the gateway core: proxy-wasm modules (ABI 0.2.1, as written
//! for Envoy and Istio with the Rust, Go or C++ SDKs) run in Wasmtime as
//! request and response filters of the sites that list them.
//!
//! ```toml
//! [[plugins]]
//! name = "headers"
//! file = "/etc/wafi/plugins/headers.wasm"
//! sha256 = "…"                  # refuse any other file
//! configuration = "…"           # a string, or a table passed as JSON
//! upstreams = { auth = "http://127.0.0.1:9000" }   # what proxy_http_call may reach
//!
//! [[sites]]
//! plugins = ["headers"]
//! ```

pub mod abi;
mod grpc;
mod vm;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail, ensure};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use wafi_common::metrics::{
    HistogramOpts, HistogramVec, IntCounterVec, IntGaugeVec, Opts, Registry,
};
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::{
    Extension, Filter, FilterContext, FilterStream, Module, StreamContext, StreamFilter, StreamOut,
    StreamSession,
};
use wafi_core::security::policy::Policy;
use wafi_core::sites::Site;
use wafi_http::Body;
use wafi_http::router::Response;
use wasmtime::{Engine, InstancePre};

use crate::abi::Pairs;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::vm::{Call, CallResponse, Host, Op, Props, Shared, Vm};

/// The top-level key this module owns.
pub const CONFIG_KEYS: &[&str] = &["plugins"];

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmConfig {
    #[serde(default)]
    pub plugins: Vec<PluginConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    pub name: String,
    /// The compiled module (`.wasm`).
    pub file: PathBuf,
    /// Its SHA-256: any other file is refused.
    pub sha256: Option<String>,
    /// Given to `proxy_on_configure`: a string as is, anything else as JSON.
    pub configuration: Option<toml::Value>,
    /// Given to `proxy_on_vm_start`.
    pub vm_configuration: Option<toml::Value>,
    /// Show it request bodies (buffered up to the site's limit).
    #[serde(default)]
    pub request_body: bool,
    /// Show it response bodies, chunk by chunk as they stream (it pauses to
    /// hold data back, e.g. until the end).
    #[serde(default)]
    pub response_body: bool,
    /// Upstreams it may call (`proxy_http_call`), by the name it uses.
    #[serde(default)]
    pub upstreams: BTreeMap<String, String>,
    /// Instances serving requests in parallel (default: CPUs, at most 8).
    pub instances: Option<usize>,
    #[serde(default = "default_memory")]
    pub max_memory_mb: usize,
    /// Per callback.
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    /// When the plugin fails (trap, timeout), let the request through
    /// rather than refuse it.
    #[serde(default)]
    pub fail_open: bool,
}

fn default_memory() -> usize {
    64
}
fn default_timeout() -> u64 {
    100
}

impl PluginConfig {
    fn bytes(value: &Option<toml::Value>) -> Vec<u8> {
        match value {
            None => Vec::new(),
            Some(toml::Value::String(s)) => s.as_bytes().to_vec(),
            Some(other) => serde_json::to_vec(other).unwrap_or_default(),
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            !self.name.is_empty()
                && self
                    .name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "plugin name {:?}: letters, digits, - and _ only",
            self.name
        );
        for (name, url) in &self.upstreams {
            validate_upstream_url(url)
                .map_err(|e| anyhow!("plugin {}: upstream {name} invalid URL: {e}", self.name))?;
        }
        ensure!(
            (1..=4096).contains(&self.max_memory_mb),
            "plugin {}: max_memory_mb out of range",
            self.name
        );
        ensure!(
            (1..=10_000).contains(&self.timeout_ms),
            "plugin {}: timeout_ms out of range",
            self.name
        );
        ensure!(
            self.instances.is_none_or(|n| (1..=256).contains(&n)),
            "plugin {}: instances out of range",
            self.name
        );
        Ok(())
    }

    /// The module's bytes, checked against `sha256`.
    fn read(&self) -> anyhow::Result<Vec<u8>> {
        let bytes = std::fs::read(&self.file)
            .with_context(|| format!("plugin {}: reading {}", self.name, self.file.display()))?;
        if let Some(expected) = &self.sha256 {
            let actual = wafi_common::hex::encode(Sha256::digest(&bytes));
            ensure!(
                actual.eq_ignore_ascii_case(expected.trim()),
                "plugin {}: {} has SHA-256 {actual}, not {expected}",
                self.name,
                self.file.display()
            );
        }
        Ok(bytes)
    }
}

/// The module, for a product's list.
pub static MODULE: WasmModule = WasmModule;

pub struct WasmModule;

fn site_plugins(config: &Config) -> anyhow::Result<HashMap<String, Vec<String>>> {
    let mut by_site = HashMap::new();
    for site in &config.sites {
        if let Some(names) = config.site_section::<Vec<String>>(site, "plugins")? {
            let name = site
                .hosts
                .first()
                .cloned()
                .unwrap_or_else(|| "default".into());
            by_site.insert(name, names);
        }
    }
    Ok(by_site)
}

impl Module for WasmModule {
    fn name(&self) -> &'static str {
        "wasm"
    }

    fn config_keys(&self) -> &'static [&'static str] {
        CONFIG_KEYS
    }

    fn site_keys(&self) -> &'static [&'static str] {
        &["plugins"]
    }

    fn validate(&self, config: &Config) -> anyhow::Result<()> {
        let wasm: WasmConfig = config.section(CONFIG_KEYS)?;
        let mut names = std::collections::HashSet::new();
        for plugin in &wasm.plugins {
            plugin.validate()?;
            ensure!(
                names.insert(plugin.name.as_str()),
                "plugin {} is defined twice",
                plugin.name
            );
        }
        for (site, list) in site_plugins(config)? {
            for name in list {
                ensure!(
                    names.contains(name.as_str()),
                    "site {site}: no plugin named {name}"
                );
            }
        }
        for tcp in &config.tcp {
            for name in &tcp.plugins {
                ensure!(
                    names.contains(name.as_str()),
                    "tcp {}: no plugin named {name}",
                    tcp.name
                );
            }
        }
        Ok(())
    }

    fn check(&self, config: &Config, _policy: &Policy) -> anyhow::Result<Vec<String>> {
        let wasm: WasmConfig = config.section(CONFIG_KEYS)?;
        let engine = engine()?;
        let mut lines = Vec::new();
        for plugin in &wasm.plugins {
            // Loaded and started as when serving: a plugin that refuses its
            // configuration fails here.
            let loaded = Plugin::load(&engine, plugin, metrics_for_check(), 1)?;
            lines.push(format!(
                "plugin {}: {} ({} bytes{}{})",
                plugin.name,
                plugin.file.display(),
                loaded.size,
                if plugin.sha256.is_some() {
                    ", SHA-256 pinned"
                } else {
                    ""
                },
                if plugin.fail_open { ", fails open" } else { "" }
            ));
        }
        Ok(lines)
    }

    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>> {
        let config: WasmConfig = app.config.section(CONFIG_KEYS)?;
        Ok(Wasm::new(app, config, site_plugins(&app.config)?)?)
    }
}

/// Wasmtime, with time limits by epochs: one tick a millisecond, from one
/// thread for the process.
fn engine() -> anyhow::Result<Engine> {
    static ENGINE: std::sync::OnceLock<Engine> = std::sync::OnceLock::new();
    if let Some(engine) = ENGINE.get() {
        return Ok(engine.clone());
    }
    let mut config = wasmtime::Config::new();
    config.epoch_interruption(true);
    let engine = Engine::new(&config).map_err(|e| anyhow!("{e:#}"))?;
    let engine = ENGINE.get_or_init(|| engine).clone();
    let ticker = engine.clone();
    std::thread::Builder::new()
        .name("wasm-epoch".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(1));
                ticker.increment_epoch();
            }
        })?;
    Ok(engine)
}

fn metrics_for_check() -> vm::PluginMetrics {
    plugin_metrics(&Registry::new())
}

fn plugin_metrics(registry: &Registry) -> vm::PluginMetrics {
    let labels = &["plugin", "name"];
    let metrics = vm::PluginMetrics {
        counters: IntCounterVec::new(
            Opts::new("plugin_counter_total", "Counters defined by plugins"),
            labels,
        )
        .unwrap(),
        gauges: IntGaugeVec::new(
            Opts::new("plugin_gauge", "Gauges defined by plugins"),
            labels,
        )
        .unwrap(),
        histograms: HistogramVec::new(
            HistogramOpts::new("plugin_histogram", "Histograms defined by plugins"),
            labels,
        )
        .unwrap(),
    };
    let _ = registry.register(Box::new(metrics.counters.clone()));
    let _ = registry.register(Box::new(metrics.gauges.clone()));
    let _ = registry.register(Box::new(metrics.histograms.clone()));
    metrics
}

/// The running extension.
pub struct Wasm {
    plugins: HashMap<String, Arc<Plugin>>,
    by_site: HashMap<String, Vec<String>>,
}

impl Wasm {
    pub fn new(
        app: &Arc<App>,
        config: WasmConfig,
        by_site: HashMap<String, Vec<String>>,
    ) -> anyhow::Result<Arc<Self>> {
        let engine = engine()?;
        let metrics = plugin_metrics(&app.metrics.registry);
        let mut plugins = HashMap::new();
        for plugin in &config.plugins {
            plugin.validate()?;
            let instances = plugin.instances.unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map_or(2, |n| n.get())
                    .min(8)
            });
            let loaded = Plugin::load(&engine, plugin, metrics.clone(), instances)?;
            tracing::info!(plugin = %plugin.name, instances, "plugin loaded");
            plugins.insert(plugin.name.clone(), Arc::new(loaded));
        }
        Ok(Arc::new(Self { plugins, by_site }))
    }
}

impl Extension for Wasm {
    fn name(&self) -> &'static str {
        "wasm"
    }

    fn filters(&self, site: &Site) -> anyhow::Result<Vec<Arc<dyn Filter>>> {
        let Some(names) = self.by_site.get(&site.name) else {
            return Ok(Vec::new());
        };
        names
            .iter()
            .map(|name| {
                let plugin = self
                    .plugins
                    .get(name)
                    .ok_or_else(|| anyhow!("site {}: no plugin named {name}", site.name))?;
                Ok(Arc::new(WasmFilter(plugin.clone())) as Arc<dyn Filter>)
            })
            .collect()
    }

    fn stream_filters(
        &self,
        tcp: &wafi_core::config::TcpProxy,
    ) -> anyhow::Result<Vec<Arc<dyn StreamFilter>>> {
        tcp.plugins
            .iter()
            .map(|name| {
                let plugin = self
                    .plugins
                    .get(name)
                    .ok_or_else(|| anyhow!("tcp {}: no plugin named {name}", tcp.name))?;
                Ok(Arc::new(WasmStreamFilter(plugin.clone())) as Arc<dyn StreamFilter>)
            })
            .collect()
    }

    fn spawn_tasks(&self) {
        // Answers to calls root contexts made (in on_vm_start, on_tick, ...).
        for plugin in self.plugins.values() {
            let Some(mut events) = plugin
                .root_events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            else {
                continue;
            };
            let plugin = plugin.clone();
            tokio::spawn(async move {
                while let Some((slot, generation, event)) = events.recv().await {
                    let sink = plugin.root_sink(slot, generation);
                    let delivered = plugin.with_root(slot, generation, |vm| {
                        let root = vm.root;
                        deliver(vm, root, event)?;
                        Ok(start_ops(vm, root, &plugin.client, &sink))
                    });
                    if let Err(e) = delivered {
                        tracing::debug!(plugin = %plugin.shared.name, error = %format!("{e:#}"), "answer for a replaced instance dropped");
                    }
                }
            });
        }
        // Ticks for plugins that asked for them (proxy_set_tick_period).
        let plugins: Vec<Arc<Plugin>> = self.plugins.values().cloned().collect();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(50));
            let mut last: HashMap<(String, usize), Instant> = HashMap::new();
            loop {
                interval.tick().await;
                for plugin in &plugins {
                    for (i, slot) in plugin.slots.iter().enumerate() {
                        let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
                        let Some(period) = slot.vm.store.data().tick else {
                            continue;
                        };
                        let key = (plugin.shared.name.clone(), i);
                        let due = last.get(&key).is_none_or(|t| t.elapsed() >= period);
                        if due {
                            last.insert(key, Instant::now());
                            if let Err(e) = slot.vm.tick() {
                                tracing::warn!(plugin = %plugin.shared.name, error = %format!("{e:#}"), "plugin tick failed");
                            }
                            let root = slot.vm.root;
                            let sink = plugin.root_sink(i, slot.generation);
                            let handles = start_ops(&mut slot.vm, root, &plugin.client, &sink);
                            slot.track_root_ops(handles);
                        }
                    }
                }
            }
        });
    }
}

/// An instance, and how many times it was replaced (a request's context
/// belongs to one generation).
struct Slot {
    vm: Vm,
    generation: u64,
    root_tasks: Vec<AbortHandle>,
}

impl Slot {
    fn track_root_ops(&mut self, handles: Vec<AbortHandle>) {
        self.root_tasks.retain(|h| !h.is_finished());
        self.root_tasks.extend(handles);
    }

    fn abort_root_ops(&mut self) {
        for h in self.root_tasks.drain(..) {
            h.abort();
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.abort_root_ops();
    }
}

pub struct Plugin {
    config: PluginConfig,
    shared: Arc<Shared>,
    pre: InstancePre<Host>,
    slots: Vec<Mutex<Slot>>,
    next: AtomicUsize,
    generations: AtomicU64,
    client: wafi_http::client::Client,
    size: usize,
    /// Answers for root contexts, tagged with their instance.
    root_tx: mpsc::UnboundedSender<(usize, u64, Event)>,
    root_events: Mutex<Option<mpsc::UnboundedReceiver<(usize, u64, Event)>>>,
}

impl Plugin {
    fn load(
        engine: &Engine,
        config: &PluginConfig,
        metrics: vm::PluginMetrics,
        instances: usize,
    ) -> anyhow::Result<Self> {
        let bytes = config.read()?;
        let module = wasmtime::Module::new(engine, &bytes)
            .map_err(|e| anyhow!("{e:#}"))
            .with_context(|| {
                format!(
                    "plugin {}: compiling {}",
                    config.name,
                    config.file.display()
                )
            })?;
        let mut linker = vm::linker(engine)?;
        // Foreign functions, TCP-only calls and anything newer than the ABI:
        // a trap if ever called.
        linker
            .define_unknown_imports_as_traps(&module)
            .map_err(|e| anyhow!("{e:#}"))?;
        let pre = linker
            .instantiate_pre(&module)
            .map_err(|e| anyhow!("{e:#}"))
            .with_context(|| format!("plugin {}", config.name))?;
        for (name, url) in &config.upstreams {
            validate_upstream_url(url)
                .map_err(|e| anyhow!("plugin {}: upstream {name} invalid URL: {e}", config.name))?;
        }
        let shared = Shared::new(
            config.name.clone(),
            PluginConfig::bytes(&config.configuration),
            PluginConfig::bytes(&config.vm_configuration),
            config.upstreams.clone().into_iter().collect(),
            config.max_memory_mb * 1024 * 1024,
            Duration::from_millis(config.timeout_ms),
            metrics,
        );
        let client = wafi_http::client::Client::builder()
            .redirect(wafi_http::client::Redirect::none())
            .no_proxy()
            .dns_resolver(Arc::new(wafi_core::SafeBackendDnsResolver))
            .build()?;
        let (root_tx, root_events) = mpsc::unbounded_channel();
        let mut slots = Vec::with_capacity(instances);
        for i in 0..instances {
            let mut vm = Vm::new(&pre, shared.clone())
                .with_context(|| format!("plugin {}: starting", config.name))?;
            let root = vm.root;
            let root_tasks = start_ops(&mut vm, root, &client, &tagged(&root_tx, i, 0));
            slots.push(Mutex::new(Slot {
                vm,
                generation: 0,
                root_tasks,
            }));
        }
        Ok(Self {
            config: config.clone(),
            shared,
            pre,
            slots,
            next: AtomicUsize::new(0),
            generations: AtomicU64::new(0),
            client,
            size: bytes.len(),
            root_tx,
            root_events: Mutex::new(Some(root_events)),
        })
    }

    fn root_sink(&self, slot: usize, generation: u64) -> Sink {
        tagged(&self.root_tx, slot, generation)
    }

    /// A fresh instance for a poisoned one.
    fn replace(&self, i: usize, slot: &mut Slot) -> anyhow::Result<()> {
        slot.abort_root_ops();
        slot.vm = Vm::new(&self.pre, self.shared.clone())?;
        slot.generation = self.generations.fetch_add(1, Ordering::Relaxed) + 1;
        let root = slot.vm.root;
        let handles = start_ops(
            &mut slot.vm,
            root,
            &self.client,
            &self.root_sink(i, slot.generation),
        );
        slot.track_root_ops(handles);
        tracing::warn!(plugin = %self.shared.name, "plugin instance replaced after a failure");
        Ok(())
    }

    /// Run `f` on slot `i` if it is still `generation`; a poisoned instance
    /// is replaced first (its requests then fail).
    fn with<R>(
        &self,
        i: usize,
        generation: u64,
        f: impl FnOnce(&mut Vm) -> anyhow::Result<R>,
    ) -> anyhow::Result<R> {
        let mut slot = self.slots[i].lock().unwrap_or_else(|e| e.into_inner());
        if slot.vm.poisoned {
            self.replace(i, &mut slot)?;
        }
        ensure!(
            slot.generation == generation,
            "the plugin instance serving this request failed"
        );
        f(&mut slot.vm)
    }

    /// Run a root-context callback and retain any newly spawned background
    /// task handles on the slot so `replace()`/`Drop` aborts them.
    fn with_root(
        &self,
        i: usize,
        generation: u64,
        f: impl FnOnce(&mut Vm) -> anyhow::Result<Vec<AbortHandle>>,
    ) -> anyhow::Result<()> {
        let mut slot = self.slots[i].lock().unwrap_or_else(|e| e.into_inner());
        if slot.vm.poisoned {
            self.replace(i, &mut slot)?;
        }
        ensure!(
            slot.generation == generation,
            "the plugin instance serving this request failed"
        );
        let handles = f(&mut slot.vm)?;
        slot.track_root_ops(handles);
        Ok(())
    }
}

struct WasmFilter(Arc<Plugin>);

impl Filter for WasmFilter {
    fn name(&self) -> &str {
        &self.0.shared.name
    }

    fn wants_request_body(&self) -> bool {
        self.0.config.request_body
    }

    fn wants_response_body(&self) -> bool {
        self.0.config.response_body
    }

    fn begin(&self, ctx: &FilterContext) -> anyhow::Result<Box<dyn FilterStream>> {
        let props = Props {
            request_id: ctx.request_id.clone(),
            source: ctx.client,
            site: ctx.site.clone(),
            principal: ctx.principal.clone(),
            protocol: String::new(),
            destination: None,
            server_name: None,
        };
        Ok(Box::new(WasmStream {
            d: Driver::begin(self.0.clone(), props)?,
            scheme: ctx.scheme,
            failed: false,
            held: Vec::new(),
        }))
    }
}

/// A context in a plugin instance (an HTTP request's or a TCP
/// connection's), the calls it made, and their answers.
struct Driver {
    plugin: Arc<Plugin>,
    slot: usize,
    generation: u64,
    context: u32,
    /// Answers to the calls this context made.
    events: mpsc::UnboundedReceiver<Event>,
    sink: Sink,
    /// Those calls, stopped if the context ends first.
    tasks: Vec<AbortHandle>,
}

impl Driver {
    /// A new context on the next instance.
    fn begin(plugin: Arc<Plugin>, props: Props) -> anyhow::Result<Self> {
        let slot = plugin.next.fetch_add(1, Ordering::Relaxed) % plugin.slots.len();
        let generation = {
            let mut s = plugin.slots[slot].lock().unwrap_or_else(|e| e.into_inner());
            if s.vm.poisoned {
                plugin.replace(slot, &mut s)?;
            }
            s.generation
        };
        let context = plugin.with(slot, generation, |vm| vm.begin(props))?;
        let (tx, events) = mpsc::unbounded_channel();
        Ok(Self {
            plugin,
            slot,
            generation,
            context,
            events,
            sink: Arc::new(move |event| {
                let _ = tx.send(event);
            }),
            tasks: Vec::new(),
        })
    }
}

/// A request's passage through an HTTP plugin.
struct WasmStream {
    d: Driver,
    scheme: &'static str,
    /// Failed with `fail_open`: out of the way for the rest of the request.
    failed: bool,
    /// Response data the plugin holds back (it paused).
    held: Vec<u8>,
}

/// What a phase came to.
enum Outcome {
    Continue,
    Respond(Response),
    /// The plugin closed the stream (`proxy_close_stream`).
    Close,
}

impl Driver {
    fn with<R>(&self, f: impl FnOnce(&mut Vm, u32) -> anyhow::Result<R>) -> anyhow::Result<R> {
        let context = self.context;
        self.plugin
            .with(self.slot, self.generation, |vm| f(vm, context))
    }

    /// Call `callback`, then, while the plugin is paused on calls (HTTP,
    /// gRPC) it made, deliver their answers. A plugin that pauses must
    /// answer or resume once its calls are done.
    async fn phase(&mut self, callback: &'static str, args: [i32; 2]) -> anyhow::Result<Outcome> {
        self.phase_paused(callback, args)
            .await
            .map(|(outcome, _)| outcome)
    }

    /// [`Self::phase`], and whether the plugin paused (for bodies: hold the
    /// data back).
    async fn phase_paused(
        &mut self,
        callback: &'static str,
        args: [i32; 2],
    ) -> anyhow::Result<(Outcome, bool)> {
        let id = self.context as i32;
        // Answers that came in since the last phase, first.
        while let Ok(event) = self.events.try_recv() {
            self.deliver(event)?;
        }
        let (client, sink) = (self.plugin.client.clone(), self.sink.clone());
        let (paused, started) = self.with(|vm, ctx| {
            if let Some(c) = vm.ctx(ctx) {
                c.resumed = false;
            }
            let paused = vm::paused(vm.callback(ctx, callback, &[id, args[0], args[1]])?);
            Ok((paused, start_ops(vm, ctx, &client, &sink)))
        })?;
        let mut had_calls = !started.is_empty();
        self.tasks.extend(started);
        loop {
            let waiting = self.with(|vm, ctx| {
                Ok(vm.ctx(ctx).is_some_and(|c| {
                    paused && !c.resumed && c.local.is_none() && !c.closed && !c.open.is_empty()
                }))
            })?;
            if !waiting {
                break;
            }
            let event = tokio::time::timeout(MAX_WAIT, self.events.recv())
                .await
                .map_err(|_| anyhow!("the plugin waited more than {MAX_WAIT:?} for its calls"))?
                .ok_or_else(|| anyhow!("the plugin's calls were lost"))?;
            had_calls |= self.deliver(event)?;
        }
        self.with(|vm, ctx| {
            let c = vm.ctx(ctx).ok_or_else(|| anyhow!("request context lost"))?;
            if let Some(local) = c.local.take() {
                return Ok((Outcome::Respond(local_response(local)), paused));
            }
            if c.closed {
                return Ok((Outcome::Close, paused));
            }
            // Pausing for more of a body is fine; pausing on calls without
            // resuming once they are answered would hang the request.
            ensure!(
                !(paused && had_calls && !c.resumed),
                "the plugin left the request paused"
            );
            Ok((Outcome::Continue, paused && !had_calls))
        })
    }

    /// Hand an answer to the plugin; true when that started more calls.
    fn deliver(&mut self, event: Event) -> anyhow::Result<bool> {
        let (client, sink) = (self.plugin.client.clone(), self.sink.clone());
        let started = self.with(|vm, ctx| {
            deliver(vm, ctx, event)?;
            Ok(start_ops(vm, ctx, &client, &sink))
        })?;
        let more = !started.is_empty();
        self.tasks.extend(started);
        Ok(more)
    }
}

impl WasmStream {
    /// With `fail_open`, a failed plugin steps aside for the rest of the
    /// request (`None`); otherwise the request fails.
    fn fail(&mut self, error: anyhow::Error) -> anyhow::Result<Option<Response>> {
        if self.d.plugin.config.fail_open {
            tracing::warn!(plugin = %self.d.plugin.shared.name, error = %format!("{error:#}"), "plugin failed; request let through (fail_open)");
            self.failed = true;
            Ok(None)
        } else {
            Err(error)
        }
    }
}

impl FilterStream for WasmStream {
    fn request<'a>(
        &'a mut self,
        parts: &'a mut http::request::Parts,
        body: Option<&'a mut Bytes>,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>> {
        Box::pin(async move {
            if self.failed {
                return Ok(None);
            }
            match self.request_phases(parts, body).await {
                Ok(outcome) => Ok(outcome),
                Err(e) => self.fail(e),
            }
        })
    }

    fn response<'a>(
        &'a mut self,
        parts: &'a mut http::response::Parts,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>> {
        Box::pin(async move {
            if self.failed {
                return Ok(None);
            }
            match self.response_headers(parts).await {
                Ok(outcome) => Ok(outcome),
                Err(e) => self.fail(e),
            }
        })
    }

    fn response_body(&mut self, chunk: Bytes, end: bool) -> BoxFuture<'_, anyhow::Result<Bytes>> {
        Box::pin(async move {
            if self.failed {
                let mut out = std::mem::take(&mut self.held);
                out.extend_from_slice(&chunk);
                return Ok(Bytes::from(out));
            }
            self.held.extend_from_slice(&chunk);
            let before = self.held.clone();
            match self.response_chunk(end).await {
                Ok(out) => Ok(out),
                Err(e) => {
                    // With fail_open the data goes on as it came.
                    self.fail(e)?;
                    self.held.clear();
                    Ok(Bytes::from(before))
                }
            }
        })
    }
}

impl WasmStream {
    async fn request_phases(
        &mut self,
        parts: &mut http::request::Parts,
        body: Option<&mut Bytes>,
    ) -> anyhow::Result<Option<Response>> {
        let pairs = request_pairs(parts, self.scheme);
        let count = pairs.len() as i32;
        let has_body = body.as_ref().is_some_and(|b| !b.is_empty())
            || (body.is_none()
                && parts
                    .extensions
                    .get::<wafi_core::ext::RequestHasBody>()
                    .map_or_else(|| declares_body(&parts.headers), |r| r.0));
        let protocol = format!("{:?}", parts.version);
        self.d.with(|vm, ctx| {
            if let Some(c) = vm.ctx(ctx) {
                c.request_headers = pairs;
                c.props.protocol = protocol;
            }
            Ok(())
        })?;
        let headers_phase = self
            .d
            .phase("proxy_on_request_headers", [count, i32::from(!has_body)])
            .await?;
        match headers_phase {
            Outcome::Respond(response) => return Ok(Some(response)),
            Outcome::Close => bail!("the plugin reset the request"),
            Outcome::Continue => {}
        }
        if let Some(body) = body {
            let (len, bytes) = (body.len() as i32, body.to_vec());
            self.d.with(|vm, ctx| {
                if let Some(c) = vm.ctx(ctx) {
                    c.request_body = Some(bytes);
                }
                Ok(())
            })?;
            match self.d.phase("proxy_on_request_body", [len, 1]).await? {
                Outcome::Respond(response) => return Ok(Some(response)),
                Outcome::Close => bail!("the plugin reset the request"),
                Outcome::Continue => {}
            }
            if let Some(new) = self
                .d
                .with(|vm, ctx| Ok(vm.ctx(ctx).and_then(|c| c.request_body.take())))?
            {
                *body = Bytes::from(new);
            }
        }
        let pairs = self.d.with(|vm, ctx| {
            Ok(vm
                .ctx(ctx)
                .map(|c| std::mem::take(&mut c.request_headers))
                .unwrap_or_default())
        })?;
        apply_request(parts, &pairs)?;
        Ok(None)
    }

    async fn response_headers(
        &mut self,
        parts: &mut http::response::Parts,
    ) -> anyhow::Result<Option<Response>> {
        let mut pairs: Pairs = vec![(":status".into(), parts.status.as_str().as_bytes().to_vec())];
        pairs.extend(header_pairs(&parts.headers));
        let count = pairs.len() as i32;
        // Without a body to follow, the headers end the response.
        let end_of_stream = !self.d.plugin.config.response_body
            && parts
                .headers
                .get(http::header::CONTENT_LENGTH)
                .is_some_and(|v| v.as_bytes() == b"0");
        self.d.with(|vm, ctx| {
            if let Some(c) = vm.ctx(ctx) {
                c.response_headers = pairs;
            }
            Ok(())
        })?;
        let headers_phase = self
            .d
            .phase(
                "proxy_on_response_headers",
                [count, i32::from(end_of_stream)],
            )
            .await?;
        match headers_phase {
            Outcome::Respond(response) => return Ok(Some(response)),
            Outcome::Close => bail!("the plugin reset the request"),
            Outcome::Continue => {}
        }
        let pairs = self.d.with(|vm, ctx| {
            Ok(vm
                .ctx(ctx)
                .map(|c| std::mem::take(&mut c.response_headers))
                .unwrap_or_default())
        })?;
        apply_response(parts, &pairs)?;
        Ok(None)
    }

    /// The held data (with the new chunk) to the plugin: it lets it go on,
    /// possibly changed, or pauses to hold it until more arrives.
    async fn response_chunk(&mut self, end: bool) -> anyhow::Result<Bytes> {
        ensure!(
            self.held.len() <= MAX_HELD,
            "the plugin held back more than {MAX_HELD} bytes of the response"
        );
        let data = std::mem::take(&mut self.held);
        let len = data.len() as i32;
        self.d.with(|vm, ctx| {
            if let Some(c) = vm.ctx(ctx) {
                c.response_body = Some(data);
            }
            Ok(())
        })?;
        let (outcome, paused) = self
            .d
            .phase_paused("proxy_on_response_body", [len, i32::from(end)])
            .await?;
        match outcome {
            Outcome::Respond(_) => bail!("the plugin answered after the response had started"),
            Outcome::Close => bail!("the plugin reset the response"),
            Outcome::Continue => {}
        }
        let data = self
            .d
            .with(|vm, ctx| Ok(vm.ctx(ctx).and_then(|c| c.response_body.take())))?
            .unwrap_or_default();
        if paused && !end {
            self.held = data;
            return Ok(Bytes::new());
        }
        Ok(Bytes::from(data))
    }
}

/// A plugin as a TCP stream filter (its root context says it serves
/// streams).
struct WasmStreamFilter(Arc<Plugin>);

impl StreamFilter for WasmStreamFilter {
    fn name(&self) -> &str {
        &self.0.shared.name
    }

    fn begin(&self, ctx: &StreamContext) -> anyhow::Result<Box<dyn StreamSession>> {
        let props = Props {
            request_id: String::new(),
            source: ctx.client,
            site: ctx.listener.clone(),
            principal: None,
            protocol: "TCP".into(),
            destination: Some(ctx.local),
            server_name: ctx.server_name.clone(),
        };
        Ok(Box::new(WasmSession {
            d: Driver::begin(self.0.clone(), props)?,
            failed: false,
            held_down: Vec::new(),
            held_up: Vec::new(),
        }))
    }
}

/// A TCP connection's passage through a plugin.
struct WasmSession {
    d: Driver,
    /// Failed with `fail_open`: out of the way for the rest of the
    /// connection.
    failed: bool,
    /// Data the plugin holds back, from the client and from the upstream.
    held_down: Vec<u8>,
    held_up: Vec<u8>,
}

impl WasmSession {
    fn fail(&mut self, error: anyhow::Error) -> anyhow::Result<()> {
        if self.d.plugin.config.fail_open {
            tracing::warn!(plugin = %self.d.plugin.shared.name, error = %format!("{error:#}"), "plugin failed; connection let through (fail_open)");
            self.failed = true;
            Ok(())
        } else {
            Err(error)
        }
    }

    /// Data one way: what the plugin lets through, holds back, or closes.
    async fn data(
        &mut self,
        downstream: bool,
        data: Bytes,
        end: bool,
    ) -> anyhow::Result<StreamOut> {
        let held = if downstream {
            &mut self.held_down
        } else {
            &mut self.held_up
        };
        held.extend_from_slice(&data);
        if self.failed {
            return Ok(StreamOut::pass(Bytes::from(std::mem::take(held))));
        }
        let before = held.clone();
        match self.data_phase(downstream, end).await {
            Ok(out) => Ok(out),
            Err(e) => {
                self.fail(e)?;
                if downstream {
                    self.held_down.clear();
                } else {
                    self.held_up.clear();
                }
                Ok(StreamOut::pass(Bytes::from(before)))
            }
        }
    }

    async fn data_phase(&mut self, downstream: bool, end: bool) -> anyhow::Result<StreamOut> {
        let held = if downstream {
            &mut self.held_down
        } else {
            &mut self.held_up
        };
        ensure!(
            held.len() <= MAX_HELD,
            "the plugin held back more than {MAX_HELD} bytes"
        );
        let data = std::mem::take(held);
        let len = data.len() as i32;
        self.d.with(|vm, ctx| {
            if let Some(c) = vm.ctx(ctx) {
                if downstream {
                    c.downstream_data = Some(data);
                } else {
                    c.upstream_data = Some(data);
                }
            }
            Ok(())
        })?;
        let callback = if downstream {
            "proxy_on_downstream_data"
        } else {
            "proxy_on_upstream_data"
        };
        let (outcome, paused) = self.d.phase_paused(callback, [len, i32::from(end)]).await?;
        let data = self
            .d
            .with(|vm, ctx| {
                Ok(vm.ctx(ctx).and_then(|c| {
                    if downstream {
                        c.downstream_data.take()
                    } else {
                        c.upstream_data.take()
                    }
                }))
            })?
            .unwrap_or_default();
        if let Outcome::Close = outcome {
            return Ok(StreamOut {
                data: Bytes::new(),
                close: true,
            });
        }
        if paused && !end {
            if downstream {
                self.held_down = data;
            } else {
                self.held_up = data;
            }
            return Ok(StreamOut::pass(Bytes::new()));
        }
        Ok(StreamOut::pass(Bytes::from(data)))
    }
}

impl StreamSession for WasmSession {
    fn connect(&mut self) -> BoxFuture<'_, anyhow::Result<bool>> {
        Box::pin(async move {
            match self.d.phase("proxy_on_new_connection", [0, 0]).await {
                Ok(Outcome::Close) => Ok(false),
                Ok(_) => Ok(true),
                Err(e) => self.fail(e).map(|()| true),
            }
        })
    }

    fn downstream(&mut self, data: Bytes, end: bool) -> BoxFuture<'_, anyhow::Result<StreamOut>> {
        Box::pin(self.data(true, data, end))
    }

    fn upstream(&mut self, data: Bytes, end: bool) -> BoxFuture<'_, anyhow::Result<StreamOut>> {
        Box::pin(self.data(false, data, end))
    }
}

impl Drop for WasmSession {
    fn drop(&mut self) {
        let _ = self.d.with(|vm, ctx| {
            let id = ctx as i32;
            vm.callback(
                ctx,
                "proxy_on_downstream_connection_close",
                &[id, abi::peer::REMOTE],
            )?;
            vm.callback(
                ctx,
                "proxy_on_upstream_connection_close",
                &[id, abi::peer::REMOTE],
            )?;
            Ok(())
        });
    }
}

/// Response data a plugin may hold back while it waits for more.
const MAX_HELD: usize = 16 * 1024 * 1024;

impl Drop for Driver {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        let _ = self.with(|vm, ctx| {
            vm.end(ctx);
            Ok(())
        });
    }
}

/// How long a request may wait on its plugin's calls.
const MAX_WAIT: Duration = Duration::from_secs(60);

/// An answer for a plugin, to a call it made.
enum Event {
    Http { token: u32, response: CallResponse },
    Grpc { token: u32, event: grpc::GrpcEvent },
}

/// Where a context's answers go.
type Sink = Arc<dyn Fn(Event) + Send + Sync>;

fn tagged(tx: &mpsc::UnboundedSender<(usize, u64, Event)>, slot: usize, generation: u64) -> Sink {
    let tx = tx.clone();
    Arc::new(move |event| {
        let _ = tx.send((slot, generation, event));
    })
}

/// Start the calls a callback of `ctx` asked for; their answers go to
/// `sink`.
fn start_ops(
    vm: &mut Vm,
    ctx: u32,
    client: &wafi_http::client::Client,
    sink: &Sink,
) -> Vec<AbortHandle> {
    let ops = vm
        .ctx(ctx)
        .map(|c| std::mem::take(&mut c.ops))
        .unwrap_or_default();
    if ops.is_empty() {
        return Vec::new();
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        tracing::warn!("plugin calls outside a running gateway are not made");
        return Vec::new();
    };
    ops.into_iter()
        .map(|op| {
            let sink = sink.clone();
            match op {
                Op::Http { call, guard } => {
                    let client = client.clone();
                    let token = call.token;
                    runtime
                        .spawn(async move {
                            let _guard = guard;
                            let response = execute(&client, call).await;
                            sink(Event::Http { token, response });
                        })
                        .abort_handle()
                }
                Op::Grpc {
                    token,
                    request,
                    sends,
                    cancel,
                    guard,
                } => runtime
                    .spawn(async move {
                        let _guard = guard;
                        grpc::call(request, sends, cancel, move |event| {
                            sink(Event::Grpc { token, event })
                        })
                        .await;
                    })
                    .abort_handle(),
            }
        })
        .collect()
}

/// Hand an answer to the plugin, as the SDKs expect it: an HTTP call's
/// response; a unary gRPC call's message (`proxy_on_grpc_receive`) or, if it
/// failed, its status (`proxy_on_grpc_close`); a gRPC stream's metadata,
/// messages, trailers and close.
fn deliver(vm: &mut Vm, ctx: u32, event: Event) -> anyhow::Result<()> {
    let id = ctx as i32;
    match event {
        Event::Http { token, response } => {
            let Some(c) = vm.ctx(ctx) else {
                return Ok(());
            };
            if !c.open.remove(&token) {
                return Ok(());
            }
            let (headers, body) = (response.headers.len() as i32, response.body.len() as i32);
            c.call_response = Some(response);
            vm.callback(
                ctx,
                "proxy_on_http_call_response",
                &[id, token as i32, headers, body, 0],
            )?;
            if let Some(c) = vm.ctx(ctx) {
                c.call_response = None;
            }
        }
        Event::Grpc { token, event } => {
            let t = token as i32;
            let Some(c) = vm.ctx(ctx) else {
                return Ok(());
            };
            if !c.open.contains(&token) {
                return Ok(());
            }
            let unary = c.unary.contains_key(&token);
            match event {
                grpc::GrpcEvent::InitialMetadata(pairs) if !unary => {
                    let n = pairs.len() as i32;
                    c.grpc_initial = pairs;
                    vm.callback(ctx, "proxy_on_grpc_receive_initial_metadata", &[id, t, n])?;
                }
                grpc::GrpcEvent::Message(message) if unary => {
                    c.unary.insert(token, Some(message));
                }
                grpc::GrpcEvent::Message(message) => {
                    let n = message.len() as i32;
                    c.grpc_message = Some(message);
                    vm.callback(ctx, "proxy_on_grpc_receive", &[id, t, n])?;
                    if let Some(c) = vm.ctx(ctx) {
                        c.grpc_message = None;
                    }
                }
                grpc::GrpcEvent::TrailingMetadata(pairs) if !unary => {
                    let n = pairs.len() as i32;
                    c.grpc_trailing = pairs;
                    vm.callback(ctx, "proxy_on_grpc_receive_trailing_metadata", &[id, t, n])?;
                }
                grpc::GrpcEvent::Close { code, message } => {
                    c.open.remove(&token);
                    let received = c.unary.remove(&token).flatten();
                    vm.store.data_mut().grpc_streams.remove(&token);
                    vm.store.data_mut().unary_cancels.remove(&token);
                    let c = vm.ctx(ctx).expect("checked");
                    match received {
                        Some(body) if code == 0 => {
                            let n = body.len() as i32;
                            c.grpc_message = Some(body);
                            vm.callback(ctx, "proxy_on_grpc_receive", &[id, t, n])?;
                        }
                        _ => {
                            c.status = (code, message.into_bytes());
                            vm.callback(ctx, "proxy_on_grpc_close", &[id, t, code as i32])?;
                        }
                    }
                    if let Some(c) = vm.ctx(ctx) {
                        c.grpc_message = None;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn declares_body(headers: &HeaderMap) -> bool {
    headers.contains_key(http::header::TRANSFER_ENCODING)
        || headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .is_some_and(|n| n > 0)
}

fn header_pairs(headers: &HeaderMap) -> Pairs {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
        .collect()
}

/// Headers as plugins expect them: pseudo-headers first.
fn request_pairs(parts: &http::request::Parts, scheme: &str) -> Pairs {
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .as_bytes()
        .to_vec();
    let authority = parts
        .uri
        .authority()
        .map(|a| a.as_str().as_bytes().to_vec())
        .or_else(|| {
            parts
                .headers
                .get(http::header::HOST)
                .map(|h| h.as_bytes().to_vec())
        })
        .unwrap_or_default();
    let mut pairs: Pairs = vec![
        (":method".into(), parts.method.as_str().as_bytes().to_vec()),
        (":path".into(), path),
        (":authority".into(), authority),
        (":scheme".into(), scheme.as_bytes().to_vec()),
    ];
    pairs.extend(header_pairs(&parts.headers));
    pairs
}

fn build_headers(pairs: &Pairs) -> anyhow::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for (k, v) in pairs.iter().filter(|(k, _)| !k.starts_with(':')) {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| anyhow!("the plugin set an invalid header name {k:?}"))?;
        let value = HeaderValue::from_bytes(v)
            .map_err(|_| anyhow!("the plugin set an invalid value for {k}"))?;
        headers.append(name, value);
    }
    Ok(headers)
}

fn pseudo<'a>(pairs: &'a Pairs, name: &str) -> Option<&'a [u8]> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_slice())
}

fn apply_request(parts: &mut http::request::Parts, pairs: &Pairs) -> anyhow::Result<()> {
    if let Some(method) = pseudo(pairs, ":method") {
        parts.method = Method::from_bytes(method).context("the plugin set an invalid :method")?;
    }
    if let Some(path) = pseudo(pairs, ":path") {
        let path = std::str::from_utf8(path).context(":path")?;
        if parts.uri.path_and_query().map(|p| p.as_str()) != Some(path) {
            bail_if_not_origin_form(path)?;
            let mut uri = parts.uri.clone().into_parts();
            uri.path_and_query = Some(path.parse().context("the plugin set an invalid :path")?);
            parts.uri = Uri::from_parts(uri).context("the plugin set an invalid :path")?;
        }
    }
    let mut headers = build_headers(pairs)?;
    if let Some(authority) = pseudo(pairs, ":authority")
        && !authority.is_empty()
        && !headers.contains_key(http::header::HOST)
    {
        headers.insert(
            http::header::HOST,
            HeaderValue::from_bytes(authority).context(":authority")?,
        );
    }
    parts.headers = headers;
    Ok(())
}

fn bail_if_not_origin_form(path: &str) -> anyhow::Result<()> {
    if !path.starts_with('/') {
        bail!("the plugin set :path {path:?}, which is not a path");
    }
    Ok(())
}

fn apply_response(parts: &mut http::response::Parts, pairs: &Pairs) -> anyhow::Result<()> {
    if let Some(code) = pseudo(pairs, ":status") {
        let code: u16 = std::str::from_utf8(code)
            .ok()
            .and_then(|s| s.parse().ok())
            .context("the plugin set an invalid :status")?;
        parts.status = StatusCode::from_u16(code).context(":status")?;
    }
    parts.headers = build_headers(pairs)?;
    Ok(())
}

fn local_response(local: vm::Local) -> Response {
    let mut response = Response::new(Body::from(local.body));
    *response.status_mut() =
        StatusCode::from_u16(local.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (k, v) in local.headers.iter().filter(|(k, _)| !k.starts_with(':')) {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v),
        ) {
            response.headers_mut().append(name, value);
        }
    }
    response
}

/// Validate a configured plugin upstream base URL using WHATWG URL parsing,
/// rejecting userinfo, port 0, query/fragment, cloud metadata hosts, and
/// forbidden backend IP ranges.
pub(crate) fn validate_upstream_url(raw: &str) -> anyhow::Result<wafi_http::url::Url> {
    let parsed =
        wafi_http::url::Url::parse(raw).map_err(|e| anyhow!("invalid http(s) URL: {e}"))?;
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "upstream URL must not contain userinfo"
    );
    ensure!(parsed.port() != Some(0), "upstream URL has invalid port 0");
    ensure!(
        parsed.query().is_none() && parsed.fragment().is_none(),
        "upstream URL must not contain query or fragment"
    );
    match parsed.host() {
        wafi_http::url::Host::Domain(d) => ensure!(
            !wafi_core::is_forbidden_metadata_host(d),
            "upstream URL cannot target metadata host {d}"
        ),
        wafi_http::url::Host::Ipv4(v4) => ensure!(
            !wafi_core::is_forbidden_backend_ip(std::net::IpAddr::V4(*v4)),
            "upstream URL cannot target forbidden IP {v4}"
        ),
        wafi_http::url::Host::Ipv6(v6) => ensure!(
            !wafi_core::is_forbidden_backend_ip(std::net::IpAddr::V6(*v6)),
            "upstream URL cannot target forbidden IP {v6}"
        ),
    }
    Ok(parsed)
}

fn percent_decode_segment(seg: &str) -> String {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((h << 4) | l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_unsafe_path_segments(path: &str) -> bool {
    let path_only = path.split('?').next().unwrap_or(path);
    if path_only.contains(';') {
        return true;
    }
    // Check raw segments and up to 4 iterative percent-decoding passes so
    // double-encoded traversal (`%252e%252e`), matrix params (`..;`, `%3b`),
    // slashes (`%2f`, `%5c`), and control bytes cannot escape the upstream
    // base path prefix.
    let mut current = path_only.to_string();
    for _ in 0..4 {
        for seg in current.split('/') {
            if seg == ".."
                || seg == "."
                || seg.contains('\\')
                || seg.contains(';')
                || seg.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return true;
            }
            let decoded_seg = percent_decode_segment(seg);
            if decoded_seg == ".."
                || decoded_seg == "."
                || decoded_seg.contains('\\')
                || decoded_seg.contains('/')
                || decoded_seg.contains(';')
                || decoded_seg.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return true;
            }
        }
        let next = percent_decode_segment(&current);
        if next == current {
            break;
        }
        current = next;
    }
    false
}

fn is_forbidden_plugin_call_header(name: &HeaderName) -> bool {
    *name == http::header::HOST
        || *name == http::header::CONTENT_LENGTH
        || *name == http::header::TRANSFER_ENCODING
        || *name == http::header::CONNECTION
        || *name == http::header::TE
        || *name == http::header::TRAILER
        || *name == http::header::UPGRADE
        || *name == http::header::PROXY_AUTHENTICATE
        || *name == http::header::PROXY_AUTHORIZATION
        || name.as_str().eq_ignore_ascii_case("keep-alive")
        || name.as_str().eq_ignore_ascii_case("proxy-connection")
}

/// Make a call a plugin dispatched. Its path must be a path: the plugin
/// chooses the path, never the host.
async fn execute(client: &wafi_http::client::Client, call: Call) -> CallResponse {
    let method = pseudo(&call.headers, ":method").unwrap_or(b"GET").to_vec();
    let path = pseudo(&call.headers, ":path").unwrap_or(b"/").to_vec();
    let Ok(path) = String::from_utf8(path) else {
        return CallResponse::default();
    };
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('\\')
        || path.contains('#')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || has_unsafe_path_segments(&path)
    {
        tracing::warn!(%path, "plugin call refused: unsafe path");
        return CallResponse::default();
    }
    let Ok(method) = Method::from_bytes(&method) else {
        return CallResponse::default();
    };
    let Ok(base_url) = validate_upstream_url(&call.base) else {
        tracing::warn!("plugin call refused: invalid upstream base URL");
        return CallResponse::default();
    };
    let joined = format!("{}{path}", base_url.to_string().trim_end_matches('/'));
    let Ok(final_url) = wafi_http::url::Url::parse(&joined) else {
        tracing::warn!(%path, "plugin call refused: malformed final URL");
        return CallResponse::default();
    };
    let base_prefix = base_url.path().trim_end_matches('/');
    let prefix_ok = base_prefix.is_empty()
        || final_url.path() == base_prefix
        || final_url.path().starts_with(&format!("{base_prefix}/"));
    if final_url.scheme() != base_url.scheme()
        || final_url.host() != base_url.host()
        || final_url.port_or_known_default() != base_url.port_or_known_default()
        || !final_url.username().is_empty()
        || final_url.password().is_some()
        || !prefix_ok
    {
        tracing::warn!(%path, "plugin call refused: escaped configured upstream scope");
        return CallResponse::default();
    }
    let mut request = client
        .request(method, final_url.to_string())
        .timeout(call.timeout)
        .body(call.body);
    for (k, v) in call.headers.iter().filter(|(k, _)| !k.starts_with(':')) {
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v),
        ) && !is_forbidden_plugin_call_header(&name)
        {
            request = request.header(name, value);
        }
    }
    let Ok(response) = request.send().await else {
        return CallResponse::default();
    };
    let mut headers: Pairs = vec![(
        ":status".into(),
        response.status().as_str().as_bytes().to_vec(),
    )];
    headers.extend(header_pairs(response.headers()));
    // Answers are for decisions, not downloads.
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    use futures_util::StreamExt;
    while let Some(Ok(chunk)) = stream.next().await {
        if body.len() + chunk.len() > 1024 * 1024 {
            break;
        }
        body.extend_from_slice(&chunk);
    }
    CallResponse { headers, body }
}

/// Check that a configured plugin loads (`check`, tests).
pub fn load_for_check(config: &PluginConfig) -> anyhow::Result<()> {
    config.validate()?;
    Plugin::load(&engine()?, config, metrics_for_check(), 1).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_url_validation_rejects_ssrf_and_smuggling() {
        assert!(validate_upstream_url("https://api.example.com/v1").is_ok());
        assert!(validate_upstream_url("http://10.0.0.10:8080/auth").is_ok());
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://user:pass@api.example.com/v1",
            "https://api.example.com:0/v1",
            "https://api.example.com/v1?x=1",
            "https://api.example.com/v1#frag",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_upstream_url(bad).is_err(),
                "expected upstream URL rejection: {bad}"
            );
        }
    }

    #[test]
    fn plugin_path_and_header_guards_block_escape_and_smuggling() {
        assert!(!has_unsafe_path_segments("/v1/check?a=1"));
        for bad in [
            "/../admin",
            "/v1/%2e%2e/admin",
            "/v1/%2fadmin",
            "/v1/%5cadmin",
            "/v1/./admin",
            "/v1/..;/admin",
            "/v1/foo;bar/admin",
            "/v1/%3b/admin",
            "/v1/%252e%252e/admin",
            "/v1/%25252e%25252e/admin",
            "/v1/%252fadmin",
            "/v1/a%09b",
        ] {
            assert!(
                has_unsafe_path_segments(bad),
                "expected unsafe path segment detection: {bad}"
            );
        }
        assert!(is_forbidden_plugin_call_header(&HeaderName::from_static(
            "host"
        )));
        assert!(is_forbidden_plugin_call_header(&HeaderName::from_static(
            "transfer-encoding"
        )));
        assert!(is_forbidden_plugin_call_header(&HeaderName::from_static(
            "content-length"
        )));
        assert!(!is_forbidden_plugin_call_header(&HeaderName::from_static(
            "authorization"
        )));
    }
}
