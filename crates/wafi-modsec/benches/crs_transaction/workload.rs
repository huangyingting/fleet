//! Full OWASP CRS, one transaction per request, as the gateway runs it: the
//! rules the gateway loads (deploy/gateway/waf with third_party/coreruleset),
//! blocking mode, and the four requests of scripts/profile (a GET with a
//! query and browser headers, a 1.8 KB JSON POST, a form POST and a blocked
//! SQL injection). Each transaction covers creation, the request line and
//! headers, phase 1, the body and phase 2, and drop.
//!
//! The engine is `super::engine`, so that an A/B comparison can include this
//! file once per engine version; common.rs times it.
//!
//! Environment: `WAFI_REPO` (default: the repository this file is in),
//! `CRS_TX_ONLY` (scenarios whose names contain it), `CRS_TX_OUTCOMES` (a
//! directory to write what each scenario's transaction did, for comparing
//! engine versions).

use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use super::engine::{ModSecurity, Transaction};

pub struct Scenario {
    pub name: &'static str,
    method: &'static str,
    uri: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    /// Whether the rules must block it.
    blocked: bool,
}

const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";

/// scripts/profile/profile.sh's body.json, as Python's json.dumps writes it.
fn order_json() -> String {
    let items: Vec<String> = (0..18)
        .map(|i| {
            format!(
                r#"{{"sku": "SKU-{i}", "qty": {}, "price": {}, "note": "fragile, handle with care"}}"#,
                i % 5 + 1,
                9.99 + f64::from(i)
            )
        })
        .collect();
    format!(
        r#"{{"user": {{"name": "Alice Example", "email": "alice@example.com", "tags": ["a", "b", "c"]}}, "order": {{"id": 12345, "items": [{}]}}, "comment": "Please deliver after 5pm. Thanks!"}}"#,
        items.join(", ")
    )
}

pub fn scenarios() -> Vec<Scenario> {
    let form = b"username=alice&password=correct-horse-battery-staple&remember=1&redirect=%2Fdashboard%3Ftab%3Dorders".to_vec();
    let json = order_json().into_bytes();
    let ids: Vec<String> = (0..4000).map(|i| (i * 7919 % 50000).to_string()).collect();
    let tokens = format!(r#"{{"input":[{}]}}"#, ids.join(",")).into_bytes();
    vec![
        Scenario {
            name: "get_query",
            method: "GET",
            uri: "/products/search?q=wireless+headphones&category=audio&sort=price_asc&page=2",
            headers: vec![
                ("host", "app.test".into()),
                ("user-agent", USER_AGENT.into()),
                (
                    "accept",
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into(),
                ),
                ("accept-language", "en-US,en;q=0.9".into()),
                ("cookie", "session=0123456789abcdef; theme=dark".into()),
            ],
            body: Vec::new(),
            blocked: false,
        },
        Scenario {
            name: "post_json",
            method: "POST",
            uri: "/api/orders",
            headers: vec![
                ("host", "app.test".into()),
                ("content-type", "application/json".into()),
                ("content-length", json.len().to_string()),
            ],
            body: json,
            blocked: false,
        },
        Scenario {
            name: "post_form",
            method: "POST",
            uri: "/login",
            headers: vec![
                ("host", "app.test".into()),
                ("content-type", "application/x-www-form-urlencoded".into()),
                ("content-length", form.len().to_string()),
            ],
            body: form,
            blocked: false,
        },
        Scenario {
            name: "attack",
            method: "GET",
            uri: "/search?q=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
            headers: vec![("host", "app.test".into())],
            body: Vec::new(),
            blocked: true,
        },
        // An embeddings request of token ids: 4000 values, and as many
        // identical argument names (`input.input`).
        Scenario {
            name: "tokens",
            method: "POST",
            uri: "/api/embed",
            headers: vec![
                ("host", "app.test".into()),
                ("content-type", "application/json".into()),
                ("content-length", tokens.len().to_string()),
            ],
            body: tokens,
            blocked: false,
        },
    ]
}

fn repo() -> PathBuf {
    std::env::var_os("WAFI_REPO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")))
}

/// What the gateway generates for scripts/profile's proxy site
/// (wafi-core's security/waf_tuning.rs): the CRS defaults for methods and
/// content types, for its hosts.
const TUNING: &str = r#"SecRule REQUEST_HEADERS:Host "@rx ^(?:app\.test|localhost)(?::[0-9]+)?$" "id:9000100,phase:1,pass,nolog,t:none,t:lowercase,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|'""#;

/// The rules as the gateway loads them (scripts/profile/gateway.toml.in),
/// with the tuning it generates inserted before the CRS rules.
pub fn load() -> ModSecurity {
    let repo = repo().canonicalize().expect("the repository");
    let r = repo.display();
    let directives = format!(
        "Include \"{r}/deploy/gateway/waf/wafi-engine.conf\"\n\
         Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
         Include \"{r}/deploy/gateway/waf/wafi-before-crs.conf\"\n\
         {TUNING}\n\
         Include \"{r}/third_party/coreruleset/rules/*.conf\"\n"
    );
    ModSecurity::from_string(&directives).expect("load the gateway's rules")
}

/// One request as the gateway's body phase evaluates it (`Waf::check_body`).
pub fn inspect(engine: &ModSecurity, s: &Scenario) -> Transaction {
    let mut tx = engine.new_transaction();
    tx.set_client_addr("127.0.0.1", 40000);
    tx.process_uri(s.uri, s.method, "HTTP/1.1").unwrap();
    for (name, value) in &s.headers {
        tx.add_request_header_bytes(name.as_bytes(), value.as_bytes())
            .unwrap();
    }
    tx.process_request_headers().unwrap();
    if tx.intervention().is_none() {
        tx.append_request_body(&s.body).unwrap();
        tx.process_request_body().unwrap();
    }
    tx
}

/// What the transaction did, to compare across engine versions.
pub fn outcome(tx: &Transaction) -> String {
    let mut out = format!(
        "intervention={:?}\nrules={:?}\n",
        tx.intervention()
            .map(|i| (i.status, i.rule_ids.clone(), i.log.clone())),
        tx.matched_rules()
    );
    for m in tx.messages() {
        out += &format!(
            "msg {:?} {:?} {:?} {:?}\n",
            m.rule_id, m.msg, m.data, m.severity
        );
    }
    for d in tx.matched_data() {
        out += &format!(
            "data {:?} {:?} {:?} {:?}\n",
            d.rule_id, d.variable, d.value, d.matched_portion
        );
    }
    out
}

/// The gateway's rules and the scenarios, checked.
pub struct Bench {
    engine: ModSecurity,
    scenarios: Vec<Scenario>,
}

impl Bench {
    pub fn new() -> Self {
        let engine = load();
        let only = std::env::var("CRS_TX_ONLY").unwrap_or_default();
        let scenarios: Vec<Scenario> = scenarios()
            .into_iter()
            .filter(|s| s.name.contains(only.as_str()))
            .collect();
        for s in &scenarios {
            let tx = inspect(&engine, s);
            assert_eq!(
                tx.intervention().is_some(),
                s.blocked,
                "{}: {}",
                s.name,
                outcome(&tx)
            );
            if let Some(dir) = std::env::var_os("CRS_TX_OUTCOMES") {
                std::fs::write(PathBuf::from(dir).join(s.name), outcome(&tx)).unwrap();
            }
        }
        Self { engine, scenarios }
    }
}

impl crate::common::Engine for Bench {
    fn names(&self) -> Vec<&'static str> {
        self.scenarios.iter().map(|s| s.name).collect()
    }

    fn run(&self, i: usize, n: u64) -> f64 {
        let s = &self.scenarios[i];
        let start = Instant::now();
        for _ in 0..n {
            drop(black_box(inspect(&self.engine, s)));
        }
        start.elapsed().as_nanos() as f64 / n as f64
    }

    fn allocations(&self, i: usize) -> (u64, u64) {
        crate::common::allocations(|| drop(black_box(inspect(&self.engine, &self.scenarios[i]))))
    }
}
