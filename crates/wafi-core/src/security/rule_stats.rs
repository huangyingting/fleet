//! Rule hit statistics and WAF exclusion suggestions: the loop that turns
//! false positives into tuning. Every WAF rule and policy rule that matches
//! is counted (blocked or only detected), with the sites, paths and — for
//! CRS rules — the variables it matched, and a few request IDs to look up.
//! Hits grouped by rule, site, path and variable become exclusions to paste
//! into the policy (`[[waf.sites."host".exclusions]]`).

use std::collections::{BTreeMap, VecDeque};

use dashmap::DashMap;
use serde_json::{Value, json};

const KEEP: usize = 20;
const SAMPLES: usize = 5;

#[derive(Default)]
struct Entry {
    hits: u64,
    blocked: u64,
    detected: u64,
    last: u64,
    sites: BTreeMap<String, u64>,
    paths: BTreeMap<String, u64>,
    variables: BTreeMap<String, u64>,
    /// (site, path, variable) for suggestions.
    places: BTreeMap<(String, String, String), u64>,
    samples: VecDeque<String>,
}

fn count(map: &mut BTreeMap<String, u64>, key: &str) {
    if let Some(n) = map.get_mut(key) {
        *n += 1;
    } else if map.len() < KEEP {
        map.insert(key.to_string(), 1);
    }
}

fn top(map: &BTreeMap<String, u64>) -> Value {
    let mut list: Vec<(&String, &u64)> = map.iter().collect();
    list.sort_by(|a, b| b.1.cmp(a.1));
    json!(
        list.into_iter()
            .take(10)
            .map(|(k, n)| json!({"value": k, "hits": n}))
            .collect::<Vec<_>>()
    )
}

/// One hit.
pub struct Hit<'a> {
    pub site: &'a str,
    pub path: &'a str,
    pub blocked: bool,
    pub request_id: &'a str,
    /// Variables matched (CRS rules).
    pub variables: &'a [&'a str],
}

#[derive(Default)]
pub struct RuleStats {
    rules: DashMap<(String, String), Entry>,
}

impl RuleStats {
    /// Count a hit of a rule (`kind`: waf, rule).
    pub fn record(&self, kind: &str, rule: &str, hit: &Hit<'_>) {
        let mut e = self
            .rules
            .entry((kind.to_string(), rule.to_string()))
            .or_default();
        e.hits += 1;
        if hit.blocked {
            e.blocked += 1;
        } else {
            e.detected += 1;
        }
        e.last = wafi_common::util::unix_now() as u64;
        count(&mut e.sites, hit.site);
        count(&mut e.paths, hit.path);
        for variable in hit.variables {
            count(&mut e.variables, variable);
            let place = (
                hit.site.to_string(),
                hit.path.to_string(),
                variable.to_string(),
            );
            if let Some(n) = e.places.get_mut(&place) {
                *n += 1;
            } else if e.places.len() < KEEP * 4 {
                e.places.insert(place, 1);
            }
        }
        if !hit.request_id.is_empty() {
            if e.samples.len() == SAMPLES {
                e.samples.pop_front();
            }
            e.samples.push_back(hit.request_id.to_string());
        }
    }

    /// Every rule that matched, most hits first.
    pub fn list(&self) -> Value {
        let mut all: Vec<Value> = self
            .rules
            .iter()
            .map(|e| {
                let ((kind, rule), v) = (e.key(), e.value());
                json!({
                    "kind": kind,
                    "rule": rule,
                    "hits": v.hits,
                    "blocked": v.blocked,
                    "detected": v.detected,
                    "last": v.last,
                    "sites": top(&v.sites),
                    "paths": top(&v.paths),
                    "variables": top(&v.variables),
                    "samples": v.samples,
                })
            })
            .collect();
        all.sort_by(|a, b| b["hits"].as_u64().cmp(&a["hits"].as_u64()));
        json!({"rules": all})
    }

    /// Exclusions for WAF hits (on a site, if given), most hits first: what
    /// to paste into the policy if those hits are false positives.
    pub fn suggestions(&self, site: Option<&str>) -> Vec<Value> {
        // (site, path, variable) -> (rules, hits)
        let mut groups: BTreeMap<(String, String, String), (Vec<String>, u64)> = BTreeMap::new();
        for e in self.rules.iter() {
            let ((kind, rule), v) = (e.key(), e.value());
            if kind != "waf" {
                continue;
            }
            for ((s, path, variable), n) in &v.places {
                if site.is_some_and(|wanted| wanted != s) {
                    continue;
                }
                let group = groups
                    .entry((s.clone(), path.clone(), variable.clone()))
                    .or_default();
                if !group.0.contains(rule) {
                    group.0.push(rule.clone());
                }
                group.1 += n;
            }
        }
        let mut out: Vec<Value> = groups
            .into_iter()
            .map(|((site, path, variable), (mut rules, hits))| {
                rules.sort();
                let quoted: Vec<String> = rules.iter().map(|r| format!("\"{r}\"")).collect();
                let toml = format!(
                    "[[waf.sites.\"{site}\".exclusions]]\nrules = [{}]\ntarget = \"{variable}\"\npath = \"{path}\"\n",
                    quoted.join(", ")
                );
                json!({
                    "site": site,
                    "path": path,
                    "variable": variable,
                    "rules": rules,
                    "hits": hits,
                    "toml": toml,
                })
            })
            .collect();
        out.sort_by(|a, b| b["hits"].as_u64().cmp(&a["hits"].as_u64()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hits_are_counted_and_grouped() {
        let stats = RuleStats::default();
        for i in 0..3 {
            stats.record(
                "waf",
                "942100",
                &Hit {
                    site: "app.test",
                    path: "/search",
                    blocked: i == 0,
                    request_id: &format!("req_{i}"),
                    variables: &["ARGS:q"],
                },
            );
        }
        stats.record(
            "waf",
            "942200",
            &Hit {
                site: "app.test",
                path: "/search",
                blocked: false,
                request_id: "req_9",
                variables: &["ARGS:q"],
            },
        );
        stats.record(
            "rule",
            "no-admin",
            &Hit {
                site: "app.test",
                path: "/admin",
                blocked: true,
                request_id: "",
                variables: &[],
            },
        );
        let list = stats.list();
        let first = &list["rules"][0];
        assert_eq!(first["rule"], "942100");
        assert_eq!(first["hits"], 3);
        assert_eq!(first["blocked"], 1);
        assert_eq!(first["detected"], 2);
        assert_eq!(first["variables"][0]["value"], "ARGS:q");
        assert_eq!(first["samples"].as_array().unwrap().len(), 3);
        let suggestions = stats.suggestions(Some("app.test"));
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0]["rules"], json!(["942100", "942200"]));
        assert_eq!(suggestions[0]["hits"], 4);
        assert_eq!(
            suggestions[0]["toml"],
            "[[waf.sites.\"app.test\".exclusions]]\nrules = [\"942100\", \"942200\"]\ntarget = \"ARGS:q\"\npath = \"/search\"\n"
        );
        assert!(stats.suggestions(Some("other")).is_empty());
    }
}
