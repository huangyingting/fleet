//! `wafi_common::form` against serde_urlencoded 0.7.1 (which it
//! replaced): random pairs and structs written by both; random query
//! strings (with escapes, `+`, invalid UTF-8, repeated and unknown keys)
//! read by both into a struct with every field kind the gateway reads, and
//! into a map.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wafi_compare::{Rng, each, same};

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Canary,
    All,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Query {
    name: Option<String>,
    n: Option<u8>,
    #[serde(default)]
    top: usize,
    #[serde(default)]
    flag: bool,
    score: Option<f64>,
    stage: Option<Stage>,
    #[serde(rename = "return", default)]
    back: String,
}

const KEYS: &[&str] = &[
    "name", "n", "top", "flag", "score", "stage", "return", "other", "é", "",
];
const VALUES: &[&str] = &[
    "", "a", "a+b", "a%20b", "%2B", "%", "%zz", "%FF", "%C3%A9", "300", "7", "-1", "true", "false",
    "1.5", "nan", "canary", "all", "x&y", "=", "/path?q", "😀",
];

fn query(rng: &mut Rng) -> String {
    (0..rng.usize(0..6))
        .map(|_| {
            let k = KEYS[rng.usize(..KEYS.len())];
            let v = VALUES[rng.usize(..VALUES.len())];
            match rng.u8(..6) {
                0 => k.to_string(),
                _ => format!("{k}={v}"),
            }
        })
        .collect::<Vec<_>>()
        .join(if rng.u8(..8) == 0 { "&&" } else { "&" })
}

#[test]
fn reading_agrees() {
    each(
        "form reads",
        200_000,
        |rng: &mut Rng, _| query(rng),
        |q: &String| {
            let ours = wafi_common::form::from_str::<Query>(q).map_err(|_| ());
            let theirs = serde_urlencoded::from_str::<Query>(q).map_err(|_| ());
            match (&ours, &theirs) {
                // NaN is not equal to itself.
                (Ok(a), Ok(b)) if a.score.is_some_and(f64::is_nan) => {
                    same("nan", b.score.is_some_and(f64::is_nan), true)
                }
                _ => same("struct", ours, theirs),
            }?;
            same(
                "map",
                wafi_common::form::from_str::<BTreeMap<String, String>>(q).map_err(|_| ()),
                serde_urlencoded::from_str::<BTreeMap<String, String>>(q).map_err(|_| ()),
            )?;
            same(
                "pairs",
                wafi_common::form::from_str::<Vec<(String, String)>>(q).map_err(|_| ()),
                serde_urlencoded::from_str::<Vec<(String, String)>>(q).map_err(|_| ()),
            )
        },
    );
}

#[test]
fn writing_agrees() {
    each(
        "form writes",
        100_000,
        |rng: &mut Rng, _| {
            let pairs: Vec<(String, String)> = (0..rng.usize(0..5))
                .map(|_| {
                    let (n, m) = (rng.usize(0..8), rng.usize(0..8));
                    (wafi_compare::text(rng, n), wafi_compare::text(rng, m))
                })
                .collect();
            let q = Query {
                name: rng.bool().then(|| wafi_compare::text(rng, 5)),
                n: rng.bool().then(|| rng.u8(..)),
                top: rng.usize(..1000),
                flag: rng.bool(),
                score: rng.bool().then(|| rng.f64() * 100.0),
                stage: rng.bool().then_some(Stage::All),
                back: wafi_compare::text(rng, 3),
            };
            (pairs, q)
        },
        |(pairs, q): &(Vec<(String, String)>, Query)| {
            same(
                "pairs",
                wafi_common::form::to_string(pairs).ok(),
                serde_urlencoded::to_string(pairs).ok(),
            )?;
            same(
                "struct",
                wafi_common::form::to_string(q).ok(),
                serde_urlencoded::to_string(q).ok(),
            )
        },
    );
}
