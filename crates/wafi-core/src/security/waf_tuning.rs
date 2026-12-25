//! CRS tuning as SecLang: paranoia level, anomaly threshold, disabled rules,
//! variable exclusions, allowed methods and content types — globally and per
//! site (matched on the Host header in phase 1, as CRS documents).
//!
//! The generated rules are inserted before the last `[waf] rules` entry (the
//! CRS rule files), so they run after crs-setup and WaFi's own tuning and
//! before CRS initialisation reads the values.

use std::fmt::Write;

use anyhow::{bail, ensure};

use super::policy::{CrsTuning, Exclusion, WafTuning};
use crate::config::Config;
#[cfg(test)]
use crate::config::SiteKind;

/// CRS defaults, restored for reverse-proxy sites (WaFi's base tuning
/// narrows them to what the LLM API uses).
/// Pipe-delimited as CRS 4.31+ requires (earlier releases match by
/// substring and accept it too).
const CRS_METHODS: &str = "|GET| |HEAD| |POST| |OPTIONS|";
/// Content types of gRPC requests (sites with `grpc`).
const GRPC_CONTENT_TYPES: &[&str] = &[
    "application/grpc",
    "application/grpc+proto",
    "application/grpc+json",
];
const CRS_CONTENT_TYPES: &str = "|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|";

const FIRST_ID: u32 = 9_000_100;

fn rule_ref(spec: &str) -> anyhow::Result<String> {
    let valid = |s: &str| !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit());
    match spec.split_once('-') {
        Some((a, b)) if valid(a) && valid(b) => {
            ensure!(
                a.parse::<u64>()? <= b.parse::<u64>()?,
                "rule range {spec} is reversed"
            );
            Ok(spec.to_string())
        }
        None if valid(spec) => Ok(spec.to_string()),
        _ => bail!("{spec:?} is not a rule ID or ID range"),
    }
}

fn single_id(spec: &str) -> anyhow::Result<&str> {
    ensure!(
        !spec.is_empty() && spec.len() <= 9 && spec.bytes().all(|b| b.is_ascii_digit()),
        "exclusion rule {spec:?} must be a single rule ID (use tags or disable_rules for ranges)"
    );
    Ok(spec)
}

fn tag(spec: &str) -> anyhow::Result<&str> {
    ensure!(
        !spec.is_empty()
            && spec
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_/.".contains(c)),
        "{spec:?} is not a valid rule tag"
    );
    Ok(spec)
}

/// `ctl` actions removing an exclusion's target from its rules and tags.
fn exclusion_ctls(e: &Exclusion) -> anyhow::Result<Vec<String>> {
    ensure!(
        !e.rules.is_empty() || !e.tags.is_empty(),
        "an exclusion needs rules or tags"
    );
    let target = target(&e.target)?;
    let mut out = Vec::new();
    for rule in &e.rules {
        out.push(format!(
            "ctl:ruleRemoveTargetById={};{target}",
            single_id(rule)?
        ));
    }
    for t in &e.tags {
        out.push(format!("ctl:ruleRemoveTargetByTag={};{target}", tag(t)?));
    }
    Ok(out)
}

fn target(spec: &str) -> anyhow::Result<&str> {
    ensure!(
        !spec.is_empty()
            && spec
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_:.-[]/*'".contains(c)),
        "{spec:?} is not a valid exclusion target"
    );
    Ok(spec)
}

fn token_list(values: &[String], what: &str) -> anyhow::Result<()> {
    for v in values {
        ensure!(
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "/+.-_".contains(c)),
            "{what} entry {v:?} is invalid"
        );
    }
    Ok(())
}

fn host_regex(hosts: &[String]) -> String {
    let alternatives: Vec<String> = hosts.iter().map(|h| regex::escape(h)).collect();
    format!("^(?:{})(?::[0-9]+)?$", alternatives.join("|"))
}

/// The site a tuning key names: all hostnames of that site.
fn site_hosts<'a>(config: &'a Config, key: &str) -> anyhow::Result<&'a [String]> {
    config
        .sites
        .iter()
        .find(|s| s.hosts.iter().any(|h| h == key))
        .map(|s| s.hosts.as_slice())
        .ok_or_else(|| {
            anyhow::anyhow!("waf.sites.\"{key}\" is not a hostname of a configured site")
        })
}

struct Gen {
    id: u32,
    before: String,
}

impl Gen {
    fn next(&mut self) -> u32 {
        self.id += 1;
        self.id - 1
    }

    /// Actions that apply a tuning (setvar and ctl), or none.
    fn actions(tuning: &CrsTuning, proxy_defaults: bool) -> anyhow::Result<Vec<String>> {
        let mut actions = Vec::new();
        if let Some(p) = tuning.paranoia {
            actions.push(format!("setvar:tx.blocking_paranoia_level={p}"));
            actions.push(format!("setvar:tx.detection_paranoia_level={p}"));
        }
        if let Some(t) = tuning.anomaly_threshold {
            actions.push(format!("setvar:tx.inbound_anomaly_score_threshold={t}"));
        }
        match &tuning.allowed_methods {
            Some(methods) => {
                token_list(methods, "allowed_methods")?;
                let list: Vec<String> = methods
                    .iter()
                    .map(|m| format!("|{}|", m.to_ascii_uppercase()))
                    .collect();
                actions.push(format!("setvar:'tx.allowed_methods={}'", list.join(" ")));
            }
            None if proxy_defaults => {
                actions.push(format!("setvar:'tx.allowed_methods={CRS_METHODS}'"))
            }
            None => {}
        }
        match &tuning.allowed_content_types {
            Some(types) => {
                token_list(types, "allowed_content_types")?;
                let list: Vec<String> = types
                    .iter()
                    .map(|t| format!("|{}|", t.to_ascii_lowercase()))
                    .collect();
                actions.push(format!(
                    "setvar:'tx.allowed_request_content_type={}'",
                    list.join(" ")
                ));
            }
            None if proxy_defaults => actions.push(format!(
                "setvar:'tx.allowed_request_content_type={CRS_CONTENT_TYPES}'"
            )),
            None => {}
        }
        for spec in &tuning.disable_rules {
            actions.push(format!("ctl:ruleRemoveById={}", rule_ref(spec)?));
        }
        for exclusion in tuning.exclusions.iter().filter(|e| e.path.is_none()) {
            actions.extend(exclusion_ctls(exclusion)?);
        }
        Ok(actions)
    }

    /// Emit `tuning`, scoped to `hosts` (None: every request; Some with
    /// `negate`: every host except these).
    fn emit(
        &mut self,
        tuning: &CrsTuning,
        hosts: Option<(&[String], bool)>,
        proxy_defaults: bool,
    ) -> anyhow::Result<()> {
        let actions = Self::actions(tuning, proxy_defaults)?;
        let scope = |id: u32, extra: &str| match hosts {
            None => format!("SecAction \"id:{id},phase:1,pass,nolog,t:none{extra}"),
            Some((hosts, negate)) => format!(
                "SecRule REQUEST_HEADERS:Host \"{}@rx {}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase{extra}",
                if negate { "!" } else { "" },
                host_regex(hosts)
            ),
        };
        if !actions.is_empty() {
            let id = self.next();
            let _ = writeln!(self.before, "{},{}\"", scope(id, ""), actions.join(","));
        }
        for exclusion in tuning.exclusions.iter() {
            let Some(path) = &exclusion.path else {
                continue;
            };
            ensure!(
                path.starts_with('/') && !path.contains(['"', '\\', ' ', ';', '\r', '\n', '\0']),
                "exclusion path {path:?} is invalid"
            );
            let trimmed = path.trim_end_matches('/');
            let pat = if trimmed.is_empty() {
                "^/".to_string()
            } else {
                format!("^{}(?:/|$)", regex::escape(trimmed))
            };
            let ctls = exclusion_ctls(exclusion)?;
            let id = self.next();
            match hosts {
                None => {
                    // `REQUEST_FILENAME` is already single-decoded by
                    // `wafi-modsec`'s `RequestData::set_uri`; do NOT run
                    // `t:urlDecodeUni` a second time, which would turn double-
                    // encoded `%252e%252e` or IIS `%u002e%u002e` into `..`
                    // and match the exclusion while upstream routes elsewhere.
                    let _ = writeln!(
                        self.before,
                        "SecRule REQUEST_FILENAME \"!@contains ;\" \"id:{id},phase:1,pass,nolog,t:none,chain,{}\"",
                        ctls.join(",")
                    );
                    let _ = writeln!(
                        self.before,
                        "  SecRule REQUEST_FILENAME \"@rx {pat}\" \"t:none,t:normalizePathWin\""
                    );
                }
                Some(_) => {
                    let _ = writeln!(self.before, "{},chain,{}\"", scope(id, ""), ctls.join(","));
                    let _ = writeln!(
                        self.before,
                        "  SecRule REQUEST_FILENAME \"!@contains ;\" \"t:none,chain\""
                    );
                    let _ = writeln!(
                        self.before,
                        "  SecRule REQUEST_FILENAME \"@rx {pat}\" \"t:none,t:normalizePathWin\""
                    );
                }
            }
        }
        Ok(())
    }
}

/// Engine settings for response inspection, when any site asks for it.
/// Only those sites' responses are ever given to the engine.
pub fn response_directives(policy: &super::policy::Policy) -> String {
    let inspecting: Vec<_> = policy
        .sites
        .values()
        .filter(|s| s.inspect_responses)
        .collect();
    if inspecting.is_empty() {
        return String::new();
    }
    let limit = inspecting
        .iter()
        .map(|s| s.response_limit_bytes)
        .max()
        .unwrap_or(0);
    let mut types: Vec<String> = inspecting
        .iter()
        .flat_map(|s| s.response_types.iter().map(|t| t.to_ascii_lowercase()))
        .filter(|t| {
            t.chars()
                .all(|c| c.is_ascii_alphanumeric() || "/+.-".contains(c))
        })
        .collect();
    types.sort();
    types.dedup();
    format!(
        "SecResponseBodyAccess On\nSecResponseBodyMimeType {}\nSecResponseBodyLimit {limit}\nSecResponseBodyLimitAction ProcessPartial\n",
        types.join(" ")
    )
}

/// SecLang implementing `tuning` for the sites in `config`.
pub fn generate(config: &Config, tuning: &WafTuning) -> anyhow::Result<String> {
    let mut g = Gen {
        id: FIRST_ID,
        before: String::from("# Generated by wafi-gateway from the security policy.\n"),
    };
    g.emit(&tuning.global, None, false)?;

    // Proxy sites get the CRS defaults for methods and content types (the
    // base tuning narrows both to the LLM API's needs) unless tuned.
    let llm_hosts: Vec<String> = config
        .sites
        .iter()
        .filter(|s| !s.kind.is_web())
        .flat_map(|s| s.hosts.clone())
        .collect();
    for site in &config.sites {
        if !site.kind.is_web() {
            continue;
        }
        let defaults = if site.grpc {
            // The CRS content types and gRPC's.
            CrsTuning {
                allowed_content_types: Some(
                    CRS_CONTENT_TYPES
                        .split_whitespace()
                        .map(|t| t.trim_matches('|').to_string())
                        .chain(GRPC_CONTENT_TYPES.iter().map(|t| t.to_string()))
                        .collect(),
                ),
                ..CrsTuning::default()
            }
        } else {
            CrsTuning::default()
        };
        if site.hosts.is_empty() {
            // The catch-all proxy site serves every host but the LLM sites'.
            if llm_hosts.is_empty() {
                g.emit(&defaults, None, true)?;
            } else {
                g.emit(&defaults, Some((&llm_hosts, true)), true)?;
            }
        } else {
            g.emit(&defaults, Some((&site.hosts, false)), true)?;
        }
    }

    let mut seen = std::collections::HashSet::new();
    for (key, site_tuning) in &tuning.sites {
        let hosts = site_hosts(config, key)?;
        ensure!(
            seen.insert(hosts.as_ptr()),
            "waf.sites names the same site twice ({key})"
        );
        g.emit(site_tuning, Some((hosts, false)), false)?;
    }
    Ok(g.before)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Site;
    use crate::waf::{RequestHead, Waf, WafConfig, WafMode};
    use http::HeaderMap;
    use std::path::PathBuf;

    fn site(hosts: &[&str], kind: SiteKind) -> Site {
        Site {
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            kind,
            upstreams: vec!["http://127.0.0.1:1".into()],
            routes: vec![],
            waf: None,
            max_body_bytes: None,
            ..Default::default()
        }
    }

    fn config() -> Config {
        Config {
            sites: vec![
                site(&["llm.example.com"], SiteKind::new("llm")),
                site(&["app.example.com", "www.example.com"], SiteKind::proxy()),
                site(&["strict.example.com"], SiteKind::proxy()),
            ],
            ..Config::default()
        }
    }

    fn waf_with(text: &str) -> Waf {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        Waf::load_with(
            &WafConfig {
                mode: WafMode::Block,
                rules: vec![
                    root.join("deploy/gateway/waf/wafi-engine.conf"),
                    root.join("third_party/coreruleset/crs-setup.conf.example"),
                    root.join("deploy/gateway/waf/wafi-before-crs.conf"),
                    root.join("third_party/coreruleset/rules/*.conf"),
                ],
            },
            text,
        )
        .unwrap()
        .unwrap()
    }

    fn check(
        waf: &Waf,
        host: &str,
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert("host", host.parse().unwrap());
        headers.insert("accept", "*/*".parse().unwrap());
        headers.insert("user-agent", "Mozilla/5.0".parse().unwrap());
        if let Some(ct) = content_type {
            headers.insert("content-type", ct.parse().unwrap());
            headers.insert("content-length", body.len().into());
        }
        let head = RequestHead {
            method,
            uri,
            version: "HTTP/1.1",
            headers: &headers,
            authority: None,
            peer: "203.0.113.7:5000".parse().unwrap(),
        };
        waf.check_body(&head, body).is_some()
    }

    #[test]
    fn site_tuning_applies_only_to_its_hosts() {
        let tuning: WafTuning = toml::from_str(
            r#"
            [sites."app.example.com"]
            disable_rules = ["942100-942999"]
            exclusions = [{ tags = ["attack-xss"], target = "ARGS:html", path = "/editor" }]

            [sites."strict.example.com"]
            paranoia = 2
            allowed_methods = ["GET"]
            "#,
        )
        .unwrap();
        let text = generate(&config(), &tuning).unwrap();
        let waf = waf_with(&text);
        let form = Some("application/x-www-form-urlencoded");
        let sqli = b"q=1' UNION SELECT password FROM users--";
        let xss = b"html=<script>alert(1)</script>";

        // Proxy sites accept forms (CRS defaults restored); the LLM site does not.
        assert!(!check(
            &waf,
            "www.example.com",
            "POST",
            "/search",
            form,
            b"q=hello"
        ));
        assert!(check(
            &waf,
            "llm.example.com",
            "POST",
            "/search",
            form,
            b"q=hello"
        ));
        // SQLi rules are off for app/www only.
        assert!(!check(
            &waf,
            "app.example.com",
            "POST",
            "/search",
            form,
            sqli
        ));
        assert!(!check(
            &waf,
            "WWW.example.com:443",
            "POST",
            "/search",
            form,
            sqli
        ));
        assert!(check(
            &waf,
            "strict.example.com",
            "GET",
            "/?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
            None,
            b""
        ));
        // The XSS exclusion is scoped to /editor on app — exact segment
        // boundary, normalized paths, and semicolon-free only.
        assert!(!check(
            &waf,
            "app.example.com",
            "POST",
            "/editor",
            form,
            xss
        ));
        assert!(!check(
            &waf,
            "app.example.com",
            "POST",
            "/editor/save",
            form,
            xss
        ));
        // Sibling prefix, dot-segment traversal, encoded traversal, backslash
        // traversal, and path parameters (`;` / `%3b`) must NOT inherit /editor exclusion!
        for bypass_path in [
            "/editor2",
            "/editor-admin/save",
            "/editor/../admin",
            "/editor/%2e%2e/admin",
            "/editor/..%2fadmin",
            "/editor/..%5cadmin",
            "/editor;v=1/admin",
            "/editor%3bv=1/admin",
            "/api/%252e%252e/editor",
            "/api/%u002e%u002e/editor",
        ] {
            assert!(
                check(&waf, "app.example.com", "POST", bypass_path, form, xss),
                "path exclusion for /editor must NOT apply to {bypass_path}"
            );
        }
        assert!(check(
            &waf,
            "app.example.com",
            "POST",
            "/comments",
            form,
            xss
        ));
        // Method restriction for strict only.
        assert!(check(&waf, "strict.example.com", "POST", "/", form, b"a=b"));
        assert!(!check(&waf, "app.example.com", "OPTIONS", "/", None, b""));
    }

    #[test]
    fn global_tuning_and_validation() {
        let tuning = WafTuning {
            global: CrsTuning {
                anomaly_threshold: Some(1000),
                ..Default::default()
            },
            ..Default::default()
        };
        let waf = waf_with(&generate(&config(), &tuning).unwrap());
        assert!(!check(
            &waf,
            "llm.example.com",
            "GET",
            "/v1/models?id=1%27%20OR%20%271%27=%271",
            None,
            b""
        ));

        let bad = |t: WafTuning| generate(&config(), &t).unwrap_err().to_string();
        let mut t = WafTuning::default();
        t.sites
            .insert("nope.example.com".into(), CrsTuning::default());
        assert!(bad(t).contains("not a hostname"));
        let mut t = WafTuning::default();
        t.global.disable_rules = vec!["942100\" \"id:1".into()];
        assert!(bad(t).contains("not a rule ID"));
        let mut t = WafTuning::default();
        t.global.exclusions = vec![Exclusion {
            rules: vec!["942100".into()],
            tags: vec![],
            target: "ARGS:x\",deny".into(),
            path: None,
        }];
        assert!(bad(t).contains("exclusion target"));
        let mut t = WafTuning::default();
        t.global.exclusions = vec![Exclusion {
            rules: vec!["942100-942200".into()],
            tags: vec![],
            target: "ARGS:x".into(),
            path: None,
        }];
        assert!(bad(t).contains("single rule ID"));
        let mut t = WafTuning::default();
        t.sites
            .insert("app.example.com".into(), CrsTuning::default());
        t.sites
            .insert("www.example.com".into(), CrsTuning::default());
        assert!(bad(t).contains("twice"));
    }
}
