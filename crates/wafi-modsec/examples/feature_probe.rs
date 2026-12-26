//! What this engine makes of each SecLang name: reads `kind<TAB>name` lines
//! (kind: directive, operator, action, ctl, transformation, variable) and
//! prints `kind<TAB>name<TAB>status<TAB>detail`, status one of
//! `supported` (it loads and does something), `accepted` (it loads and is
//! ignored), `unimplemented` (a known name with no values), `refused`
//! (known, but this probe's argument is refused), `unknown`.
//! scripts/waf-feature-inventory.py feeds it the names ModSecurity v3 and
//! Coraza know.

use std::io::BufRead;

use wafi_modsec::engine::CtlDirective;
use wafi_modsec::parser::{ControlAction, Directive, Parser, VariableName};
use wafi_modsec::ModSecurity;

fn rule_status(rule: &str, unknown: &str) -> (&'static str, String) {
    match ModSecurity::from_string(rule) {
        Ok(_) => ("supported", String::new()),
        Err(e) => {
            let text = e.to_string();
            if text.to_lowercase().contains(unknown) {
                ("unknown", text)
            } else {
                ("refused", text)
            }
        }
    }
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let Some((kind, name)) = line.split_once('\t') else {
            continue;
        };
        let (status, detail) = match kind {
            "directive" => {
                // Try a few argument shapes; known if any is taken.
                let mut seen = ("unknown", String::new());
                for arg in ["On", "1", "/tmp/x", "\"x\"", ""] {
                    let mut parser = Parser::new();
                    match parser.parse(&format!("{name} {arg}\n")) {
                        Ok(()) => {
                            seen = match parser.directives().first() {
                                Some(Directive::Unknown(_)) | None => ("accepted", String::new()),
                                Some(_) => ("supported", String::new()),
                            };
                            if seen.0 == "supported" {
                                break;
                            }
                        }
                        Err(e) => {
                            if seen.0 == "unknown" {
                                seen = ("refused", e.to_string());
                            }
                        }
                    }
                }
                seen
            }
            "operator" => rule_status(
                &format!("SecRule ARGS \"@{name} 1\" \"id:1,phase:2,pass\""),
                "unknown operator",
            ),
            "action" => {
                let with = rule_status(
                    &format!("SecRule ARGS \"@rx a\" \"id:1,phase:2,pass,{name}:1\""),
                    "unknown action",
                );
                if with.0 == "supported" {
                    with
                } else {
                    let without = rule_status(
                        &format!("SecRule ARGS \"@rx a\" \"id:1,phase:2,pass,{name}\""),
                        "unknown action",
                    );
                    if without.0 == "supported" {
                        without
                    } else {
                        with
                    }
                }
            }
            // Any ctl loads; one this engine does not implement is a no-op.
            "ctl" => {
                // A value each option takes, so only the name is judged.
                let value = match name.to_ascii_lowercase().as_str() {
                    "auditlogparts" => "+E",
                    "ruleremovebyid" | "requestbodylimit" | "responsebodylimit"
                    | "debugloglevel" => "1",
                    "ruleremovebytag" | "ruleremovebymsg" => "x",
                    "ruleremovetargetbyid" => "1;ARGS:x",
                    "ruleremovetargetbytag" | "ruleremovetargetbymsg" => "x;ARGS:x",
                    "requestbodyprocessor" | "responsebodyprocessor" => "JSON",
                    _ => "On",
                };
                let action = ControlAction {
                    directive: name.to_string(),
                    value: value.to_string(),
                };
                match CtlDirective::parse(&action) {
                    CtlDirective::Unsupported { .. } => ("accepted", String::new()),
                    _ => ("supported", String::new()),
                }
            }
            "transformation" => rule_status(
                &format!("SecRule ARGS \"@rx a\" \"id:1,phase:2,pass,t:{name}\""),
                "unknown transformation",
            ),
            "variable" => match VariableName::from_str(&name.to_ascii_uppercase()) {
                None => ("unknown", String::new()),
                Some(v) if !v.is_implemented() => ("unimplemented", String::new()),
                Some(_) => ("supported", String::new()),
            },
            _ => continue,
        };
        println!(
            "{kind}\t{name}\t{status}\t{}",
            detail.replace(['\n', '\t'], " ")
        );
    }
}
