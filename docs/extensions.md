# Gateway extensions

The gateway is a core (`crates/fleet-core`) with modules compiled in. The core
serves `proxy` and `static` sites behind the edge guard. Modules add
authentication (`fleet-auth`), the LLM API (`fleet-llm`) and plugins
(`fleet-wasm`). This document is for writing a module. For configuring the
ones that exist, see [gateway.md](gateway.md).

Modules are Rust crates, compiled into a product: no plugin loading at run
time, no ABI to keep stable, the same performance and type checking as the
core. To change behaviour without building the gateway, use a WebAssembly
plugin (below) or an external service (`forward_auth`, DNS `exec` hooks).

## The request path

The core fixes the order, so a module cannot skip a security stage:

| # | Stage | Who |
| --- | --- | --- |
| 1 | Connection limits, bans in the kernel (XDP) and before TLS, TLS | core |
| 2 | Host checks, policy rules and bans, per-address budget | core |
| 3 | Authentication | an [`Authenticator`](../crates/fleet-core/src/ext.rs) (fleet-auth) |
| 4 | WAF on the request line and headers | core |
| 5 | `forward_auth` (an external service, so after the WAF) | core |
| 6 | Request filters, in order | [`Filter`](../crates/fleet-core/src/ext.rs)s (plugins) |
| 7 | The site: proxy or files (WAF on the body), or a module's [`SiteHandler`](../crates/fleet-core/src/ext.rs) | core or module |
| 8 | Response filters, in reverse order | `Filter`s |

Refusals at stages 2–3 are audited, counted toward automatic bans when they
are the client's fault, logged, and rendered by the site's handler (JSON for
the LLM API, text for web sites).

## A module

A module has two parts:

* a static [`Module`](../crates/fleet-core/src/ext.rs), which describes it
  before anything runs;
* the [`Extension`](../crates/fleet-core/src/ext.rs) that `Module::start`
  returns for a running gateway.

```rust
pub static MODULE: MyModule = MyModule;

impl Module for MyModule {
    fn name(&self) -> &'static str { "mine" }
    fn config_keys(&self) -> &'static [&'static str] { &["mine"] }     // top-level keys it owns
    fn site_keys(&self) -> &'static [&'static str] { &["mine"] }       // keys in [[sites]]
    fn site_kinds(&self) -> &'static [&'static str] { &["grpc"] }      // kind = "grpc"
    fn policy_sections(&self) -> &'static [&'static str] { &["mine"] } // [mine] in the policy file
    fn compile_policy(&self, section: &str, value: toml::Value) -> anyhow::Result<PolicyPart> { ... }
    fn validate(&self, config: &Config) -> anyhow::Result<()> { ... }  // when loading, and for `check`
    fn check(&self, config: &Config, policy: &Policy) -> anyhow::Result<Vec<String>> { ... }
    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>> { ... }
    fn command(&self) -> Option<clap::Command> { ... }                 // `fleet-gateway mine ...`
}
```

**Configuration.** Each key a module claims is set aside for it. The module
reads its own settings, and any key nobody claims is an error:

* `config.section::<T>(KEYS)` reads its top-level keys as one struct;
* `config.site_section::<T>(site, "mine")` reads its key in a site.

Errors keep the line and column of the file. A configuration therefore loads
only in a product that includes every module it uses.

**Policy sections** are compiled on every policy (re)load, together with the
rest of the policy file: a broken section keeps the previous policy in force.
The site handler finds the compiled section with `policy.part::<T>("mine")`.

**The running extension** may provide:

* `site_handler(kind)`: serves requests to sites of its kinds.
  `requires_auth` makes the core authenticate every request except
  `public_paths`. `error_response` renders refusals. `refused` sees the
  requests refused before they reached it, for metrics.
* `authenticator()`: at most one per product. It answers `Skip`,
  `Allow(Principal)` or `Deny`. The principal reaches the site as a request
  extension. Only the gateway may set `X-Fleet-Principal` headers; the core
  removes clients' copies first.
* `filters(site)`: request and response filters for a site, run in order.
  Each request gets its own `FilterStream` from `Filter::begin`.
  * A filter can change the request, answer it, or change the response.
  * Bodies are buffered only for filters that ask for them.
  * A failing filter stops the request: filters may be security controls.
* `admin_routes()`: routes on the admin listener, behind its token.
* `spawn_tasks()` and `before_metrics()`: background work, and refreshing
  gauges before `/metrics` is rendered.

**Metrics** are registered in the core's registry (`app.metrics.registry`),
so they keep the `fleet_gateway_` prefix.

**The request log** is the core's `RequestRecord`. Module fields go in
`record.ext`, and `reqlog.set_defaults` gives every record the same keys.

## A product

A product is a `main` that lists its modules:

```rust
fn main() -> anyhow::Result<()> {
    fleet_core::cli::main(Product {
        name: "fleet-edge",
        about: "Fleet edge: reverse proxy and WAF",
        modules: vec![&fleet_auth::MODULE],
        default_kind: SiteKind::PROXY,
        implicit_site: false,
    })
}
```

The command line (`serve`, `check`, `reload`, `waf`, `xdp`, `version`, and
the modules' commands) is the core's. `fleet-gateway`
(`crates/fleet-gateway`) and `fleet-edge` (`crates/fleet-edge`) are the two
products.

## Testing

* The core's unit tests run without modules.
* A module tests its configuration and logic on its own.
* The products' integration tests (`crates/fleet-gateway/tests`,
  `crates/fleet-edge/tests`) run whole gateways on loopback sockets. A test
  that builds a gateway in code uses `fleet_gateway::build` with typed
  `Settings`; a test that starts from configuration text calls
  `fleet_gateway::install()` and then `Config::parse`.
