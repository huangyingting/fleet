//! What ships in the repository loads with the full product: the example
//! configuration and the security policies (their `[llm]` sections belong
//! to the LLM module).

use std::path::PathBuf;

use fleet_core::config::Config;
use fleet_core::security::feeds::Feeds;
use fleet_core::security::policy::Policy;

fn compile(text: &str) -> anyhow::Result<Policy> {
    Policy::compile(Policy::parse(text)?, &Feeds::new(None), &Config::default())
}

#[test]
fn shipped_example_is_valid() {
    fleet_gateway::install();
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/standalone/gateway.example.toml");
    let text = std::fs::read_to_string(path).unwrap();
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    assert!(config.security.policy_file.is_some());
    assert!(
        config.ext.contains("keys_file"),
        "the auth module's settings"
    );
}

#[test]
fn shipped_policies_compile() {
    fleet_gateway::install();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for file in [
        "deploy/gateway/security.toml",
        "deploy/standalone/security.example.toml",
    ] {
        let mut text = std::fs::read_to_string(root.join(file)).unwrap();
        // The model the Fleet policy names exists only on gateways: use
        // the test model, or leave the section out.
        let deployed = "/var/lib/fleet/models/prompt-injection";
        match std::env::var("FLEET_TEST_GUARD_MODEL") {
            Ok(model) => {
                text = text.replace(
                    &format!("model_dir = \"{deployed}\""),
                    &format!("model_dir = \"{model}\""),
                )
            }
            Err(_) => {
                if let Some(at) = text.find("\n[llm.injection_model]") {
                    let end = text[at + 1..]
                        .find("\n[")
                        .map_or(text.len(), |e| at + 1 + e);
                    text.replace_range(at..end, "");
                }
            }
        }
        let policy = compile(&text).unwrap_or_else(|e| panic!("{file}: {e:#}"));
        assert!(
            policy.auto_ban.is_some() && !policy.rules.is_empty(),
            "{file}"
        );
        assert_eq!(policy.feed_urls.len(), 2, "{file}");
    }
}
