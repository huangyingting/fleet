//! Virtual patches: rules pushed in an emergency, before an application is
//! fixed, to every instance at once.
//!
//! - `when` patches use the policy's request conditions (paths, methods,
//!   headers, query, user agent...) and apply at once.
//! - `seclang` patches are ModSecurity rules (they can inspect bodies); the
//!   WAF is reloaded with them, after a check that it loads.
//!
//! A patch starts in `detect` (matches are audited, nothing is refused) or
//! `block`, is promoted from one to the other, may expire, and is audited
//! with source `patch`. Shared through Redis; kept in the state directory
//! otherwise.

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::sync::Arc;

use anyhow::{bail, ensure};
use serde::{Deserialize, Serialize};

use super::policy::{ActionKind, Conditions, Policy, PolicyFile, Rule, RuleConfig};

/// Reserved ModSecurity rule-ID range for runtime virtual patches, disjoint
/// from ModSecurity recommended rules (`200_000..=299_999`), OWASP CRS
/// (`900_000..=999_999`), and WaFi's bundled `wafi-*.conf` (`9_000_000..=9_099_999`).
pub const VIRTUAL_PATCH_RULE_ID_RANGE: RangeInclusive<u64> = 9_100_000..=9_999_999;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchMode {
    #[default]
    Detect,
    Block,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Patch {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub mode: PatchMode,
    /// Response status when blocking (`when` patches).
    #[serde(default = "default_status")]
    pub status: u16,
    /// Request conditions (as a policy rule's `when`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Conditions>,
    /// A ModSecurity rule (with its `id:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seclang: Option<String>,
    #[serde(default)]
    pub created: u64,
    /// Unix seconds it lapses at (none: until removed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    #[serde(default)]
    pub author: String,
}

fn default_status() -> u16 {
    403
}

impl Patch {
    pub fn live(&self, now: u64) -> bool {
        self.until.is_none_or(|u| u > now)
    }

    fn validate_seclang(&self, text: &str) -> anyhow::Result<u64> {
        // One directive, one line: reject ASCII/Unicode line terminators,
        // control characters, and line continuations so nothing else
        // (`SecRuleEngine Off`, `Include`) rides along.
        let trimmed = text.trim();
        let has_forbidden_char = trimmed.chars().any(|c| {
            matches!(
                c,
                '\n' | '\r' | '\0' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
            ) || (c.is_control() && c != '\t')
        });
        ensure!(
            trimmed.starts_with("SecRule ") && !has_forbidden_char && !trimmed.ends_with('\\'),
            "patch {}: seclang must be one SecRule, on one line",
            self.id
        );
        // Parse and validate via wafi-modsec with filesystem access disabled so
        // `@ipMatchFromFile`, `@pmFromFile`, `Include`, chained rules, unknown
        // transformations, or missing/duplicate action-level `id:` are rejected
        // and the authoritative rule ID comes from the parsed AST.
        let rule_id = wafi_modsec::validate_inline_secrule(trimmed)
            .map_err(|e| anyhow::anyhow!("patch {}: invalid or forbidden SecRule: {e}", self.id))?;
        ensure!(
            VIRTUAL_PATCH_RULE_ID_RANGE.contains(&rule_id),
            "patch {}: virtual patch rule id {} must be within {}..={} (disjoint from CRS/built-in rules)",
            self.id,
            rule_id,
            VIRTUAL_PATCH_RULE_ID_RANGE.start(),
            VIRTUAL_PATCH_RULE_ID_RANGE.end(),
        );
        Ok(rule_id)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 64
                && self
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "a patch id of letters, digits, - and _ (got {:?})",
            self.id
        );
        ensure!(
            (400..=599).contains(&self.status),
            "patch {}: status must be 400-599",
            self.id
        );
        match (&self.when, &self.seclang) {
            (Some(when), None) => {
                ensure!(
                    when.ip_set.is_empty()
                        && when.country.is_empty()
                        && when.asn.is_empty()
                        && when.bot.is_empty()
                        && when.dnsbl.is_empty()
                        && when.verified_bot.is_none(),
                    "patch {}: conditions on the request only (no ip_set, country, asn, bot, dnsbl)",
                    self.id
                );
            }
            (None, Some(text)) => {
                self.validate_seclang(text)?;
            }
            _ => bail!("patch {}: one of when or seclang", self.id),
        }
        Ok(())
    }
}

/// The patches in force, compiled.
#[derive(Default)]
pub struct PatchSet {
    pub patches: Vec<Patch>,
    /// `when` patches as rules (detect: a dry run).
    pub rules: Vec<(Patch, Rule)>,
    /// `seclang` patches, for the WAF (detect: their action updated to
    /// `pass`).
    pub seclang: String,
}

impl PatchSet {
    pub fn compile(
        patches: Vec<Patch>,
        config: &crate::config::Config,
        now: u64,
    ) -> anyhow::Result<Self> {
        let patches: Vec<Patch> = patches.into_iter().filter(|p| p.live(now)).collect();
        let mut rule_configs = Vec::new();
        let mut seclang = String::new();
        let mut seen_rule_ids = HashSet::new();
        for patch in &patches {
            patch.validate()?;
            if let Some(when) = &patch.when {
                rule_configs.push(RuleConfig {
                    name: patch.id.clone(),
                    action: ActionKind::Block,
                    when: when.clone(),
                    unless: None,
                    status: Some(patch.status),
                    limit: None,
                    ban_secs: None,
                    dry_run: patch.mode == PatchMode::Detect,
                });
            }
            if let Some(text) = &patch.seclang {
                let rule_id = patch.validate_seclang(text)?;
                ensure!(
                    seen_rule_ids.insert(rule_id),
                    "patch {}: duplicate virtual patch SecRule id {}",
                    patch.id,
                    rule_id
                );
                seclang.push_str(&format!("# virtual patch {}\n{}\n", patch.id, text.trim()));
                if patch.mode == PatchMode::Detect {
                    seclang.push_str(&format!("SecRuleUpdateActionById {rule_id} \"pass\"\n"));
                }
            }
        }
        let rules = if rule_configs.is_empty() {
            Vec::new()
        } else {
            let file = PolicyFile {
                rules: rule_configs,
                ..Default::default()
            };
            Policy::compile(file, &super::feeds::Feeds::new(None), config)?.rules
        };
        let rules = rules
            .into_iter()
            .map(|rule| {
                let patch = patches
                    .iter()
                    .find(|p| p.id == rule.name)
                    .cloned()
                    .expect("compiled from these patches");
                (patch, rule)
            })
            .collect();
        Ok(Self {
            patches,
            rules,
            seclang,
        })
    }
}

/// Where patches are kept.
pub enum PatchStore {
    Local(Option<std::path::PathBuf>),
    Redis(Arc<super::shared::Shared>),
}

impl PatchStore {
    pub async fn load(&self) -> anyhow::Result<Vec<Patch>> {
        match self {
            PatchStore::Local(path) => Ok(path
                .as_ref()
                .and_then(|p| std::fs::read(p).ok())
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default()),
            PatchStore::Redis(shared) => {
                let conn = shared.conn().await?;
                let all = conn.hgetall(&shared.key_for("patches")).await?;
                let mut patches: Vec<Patch> = all
                    .values()
                    .filter_map(|v| serde_json::from_str(v).ok())
                    .collect();
                patches.sort_by_key(|p| p.created);
                Ok(patches)
            }
        }
    }

    /// Store one (replacing a patch of its id) and tell the others.
    pub async fn put(&self, patch: &Patch) -> anyhow::Result<()> {
        match self {
            PatchStore::Local(path) => {
                let mut all = self.load().await?;
                all.retain(|p| p.id != patch.id);
                all.push(patch.clone());
                self.save(path.as_deref(), &all)
            }
            PatchStore::Redis(shared) => {
                let conn = shared.conn().await?;
                conn.hset(
                    &shared.key_for("patches"),
                    &patch.id,
                    &serde_json::to_string(patch)?,
                )
                .await?;
                shared.announce(&super::shared::Message::Patches).await
            }
        }
    }

    /// Whether it was there.
    pub async fn remove(&self, id: &str) -> anyhow::Result<bool> {
        match self {
            PatchStore::Local(path) => {
                let mut all = self.load().await?;
                let before = all.len();
                all.retain(|p| p.id != id);
                self.save(path.as_deref(), &all)?;
                Ok(all.len() != before)
            }
            PatchStore::Redis(shared) => {
                let conn = shared.conn().await?;
                let removed = conn.hdel(&shared.key_for("patches"), &[id]).await?;
                shared.announce(&super::shared::Message::Patches).await?;
                Ok(removed > 0)
            }
        }
    }

    fn save(&self, path: Option<&std::path::Path>, all: &[Patch]) -> anyhow::Result<()> {
        if let Some(path) = path {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            wafi_common::util::atomic_write(path, &serde_json::to_vec_pretty(all)?, 0o640)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patch(json: serde_json::Value) -> Patch {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn patches_are_checked() {
        let ok = patch(serde_json::json!({"id": "cve-2026-1", "when": {"path": ["/api/upload"]}}));
        assert!(ok.validate().is_ok());
        assert_eq!(ok.mode, PatchMode::Detect);
        assert_eq!(ok.status, 403);
        assert!(
            patch(serde_json::json!({"id": "x y", "when": {}}))
                .validate()
                .is_err()
        );
        assert!(patch(serde_json::json!({"id": "x"})).validate().is_err());
        assert!(
            patch(serde_json::json!({"id": "x", "when": {"ip_set": ["a"]}}))
                .validate()
                .is_err()
        );
        assert!(
            patch(
                serde_json::json!({"id": "x", "seclang": "SecRule ARGS \"@rx x\" \"phase:2,deny\""})
            )
            .validate()
            .is_err(),
            "no id"
        );
        let rule = "SecRule ARGS \"@rx evil\" \"id:9100001,phase:2,deny,status:403,log,msg:'x'\"";
        let s = patch(serde_json::json!({"id": "y", "seclang": rule}));
        assert!(s.validate().is_ok());
        assert_eq!(
            wafi_modsec::parser::validate_inline_secrule(rule).unwrap(),
            9100001
        );
        // Fake `id:` inside a message string, duplicate id, unknown transformation,
        // unclosed quotes, forbidden control/flow/data/allow actions, and out-of-range
        // CRS/built-in rule IDs must all fail.
        for bad_rule in [
            "SecRule ARGS \"@rx evil\" \"phase:2,deny,msg:'id:9100001'\"",
            "SecRule ARGS \"@rx evil\" \"id:9100001,id:9100002,phase:2,deny\"",
            "SecRule ARGS \"@rx evil\" \"id:9100003,phase:2,deny,t:nonexistentTransform\"",
            // Wave 8B: unclosed outer quote & unclosed inner single-quoted action value
            "SecRule ARGS \"@rx evil\" 'id:9100004,phase:2,deny,msg:unclosed",
            "SecRule ARGS \"@rx evil\" \"id:9100004,phase:2,deny,msg:'unclosed\"",
            "SecRule ARGS \"@rx evil\" \"id:9100004,phase:2,deny\" 'trailing",
            // Wave 8B: control/flow/disruptive/state-mutating bypass actions
            "SecRule ARGS \"@rx evil\" \"id:9100005,phase:1,pass,ctl:ruleEngine=Off\"",
            "SecRule ARGS \"@rx evil\" \"id:9100006,phase:1,pass,ctl:requestBodyAccess=Off\"",
            "SecRule ARGS \"@rx evil\" \"id:9100007,phase:1,pass,skip:999\"",
            "SecRule ARGS \"@rx evil\" \"id:9100008,phase:1,pass,skipAfter:END\"",
            "SecRule ARGS \"@rx evil\" \"id:9100009,phase:1,allow\"",
            "SecRule ARGS \"@rx evil\" \"id:9100010,phase:1,pass,setvar:tx.inbound_anomaly_score_threshold=99999\"",
            // Wave 8B: CRS & WaFi built-in rule ID ranges must be rejected
            "SecRule ARGS \"@rx evil\" \"id:949110,phase:2,deny\"",
            "SecRule ARGS \"@rx evil\" \"id:200002,phase:2,deny\"",
            "SecRule ARGS \"@rx evil\" \"id:9000001,phase:2,deny\"",
        ] {
            assert!(
                patch(serde_json::json!({"id": "bad", "seclang": bad_rule}))
                    .validate()
                    .is_err(),
                "must reject malformed/forbidden patch seclang: {bad_rule}"
            );
        }
        let smuggled = format!("{rule}\nSecRuleEngine Off");
        assert!(
            patch(serde_json::json!({"id": "z", "seclang": smuggled}))
                .validate()
                .is_err()
        );
        assert!(
            patch(serde_json::json!({"id": "z", "seclang": "SecRuleEngine Off"}))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn compiled_with_modes_and_expiry() {
        let config = crate::config::Config::default();
        let set = PatchSet::compile(
            vec![
                patch(serde_json::json!({"id": "a", "mode": "block", "when": {"path": ["/a"]}})),
                patch(serde_json::json!({"id": "b", "when": {"path": ["/b"]}})),
                patch(serde_json::json!({"id": "old", "when": {"path": ["/c"]}, "until": 5})),
                patch(serde_json::json!({"id": "s", "seclang": "SecRule ARGS \"@rx evil\" \"id:9100002,phase:2,deny,log\""})),
            ],
            &config,
            100,
        )
        .unwrap();
        assert_eq!(set.patches.len(), 3, "the expired one is gone");
        assert_eq!(set.rules.len(), 2);
        assert!(!set.rules[0].1.dry_run);
        assert!(set.rules[1].1.dry_run, "detect: a dry run");
        assert!(set.seclang.contains("id:9100002"));
        assert!(
            set.seclang
                .contains("SecRuleUpdateActionById 9100002 \"pass\"")
        );

        // Wave 8B: duplicate virtual patch rule IDs across two live patches must fail.
        let dup = PatchSet::compile(
            vec![
                patch(
                    serde_json::json!({"id": "p1", "mode": "block", "seclang": "SecRule ARGS \"@rx a\" \"id:9100050,phase:2,deny\""}),
                ),
                patch(
                    serde_json::json!({"id": "p2", "mode": "detect", "seclang": "SecRule ARGS \"@rx b\" \"id:9100050,phase:2,deny\""}),
                ),
            ],
            &config,
            100,
        );
        assert!(
            dup.is_err(),
            "duplicate virtual patch SecRule IDs must be rejected"
        );
    }

    #[test]
    fn pass6_alert14_patch_seclang_rejects_unicode_newlines_continuations_and_fs_operators() {
        let base = "SecRule ARGS \"@rx evil\" \"id:9100010,phase:2,deny,log\"";
        // Unicode line terminators and control chars rejected.
        for bad in [
            format!("{base}\u{0085}SecRuleEngine Off"),
            format!("{base}\u{2028}SecRuleEngine Off"),
            format!("{base}\u{2029}SecRuleEngine Off"),
            format!("{base}\x0bSecRuleEngine Off"),
            format!("{base}\x0cSecRuleEngine Off"),
            format!("{base} \\"),
            // Filesystem / external-oracle operators rejected.
            "SecRule REMOTE_ADDR \"@ipMatchFromFile /etc/passwd\" \"id:9100011,phase:1,deny\""
                .to_string(),
            "SecRule ARGS \"@pmFromFile /etc/passwd\" \"id:9100012,phase:2,deny\"".to_string(),
            "SecRule ARGS \"@pmf /etc/passwd\" \"id:9100013,phase:2,deny\"".to_string(),
            "SecRule FILES_TMPNAMES \"@inspectFile /bin/sh\" \"id:9100014,phase:2,deny\""
                .to_string(),
            "SecRule REMOTE_ADDR \"@geoLookup\" \"id:9100015,phase:1,pass\"".to_string(),
            // Chaining rejected on single-rule patches.
            "SecRule ARGS \"@rx a\" \"id:9100016,phase:2,deny,chain\"".to_string(),
        ] {
            assert!(
                patch(serde_json::json!({"id": "p", "seclang": bad}))
                    .validate()
                    .is_err(),
                "patch seclang must reject: {bad:?}"
            );
        }
    }
}
