//! The JSON request body processor: flattens a body into `ARGS_POST` while it
//! is parsed.
//!
//! Every scalar becomes one argument named by its path, prefixed with `json.`
//! and joined with `.`, with array indices as path segments, the naming
//! libmodsecurity uses, so CRS exclusions written as `ARGS:json.user.name`
//! keep working:
//!
//! ```text
//! {"user": {"name": "bob"}, "tags": ["a", "b"]}
//!   -> json.user.name = bob
//!      json.tags.0    = a
//!      json.tags.1    = b
//! ```
//!
//! **Arguments are added as they are parsed.** libmodsecurity v3 parses with
//! yajl's callbacks and adds each scalar as yajl reaches it
//! (`src/request_body_processor/json.cc`), so a body that turns out to be
//! malformed keeps every complete key and value before the error, and
//! `REQBODY_ERROR` is still set. A body cut short by
//! `SecRequestBodyLimitAction ProcessPartial` or by a proxy's inspection
//! limit is the common case: parsing the whole document first and flattening
//! it afterwards left `ARGS_POST` empty for it, and every `ARGS` rule had
//! nothing to inspect. A string cut off at the end is not added, as in v3.
//!
//! **Duplicate keys are all kept.** `serde_json::Value` stores objects in a
//! map, so `{"a":"<payload>","a":"safe"}` would collapse to `a = safe`, while
//! an origin application whose parser keeps the first occurrence receives the
//! payload. Keys arrive here as a stream, so every value sent is inspected,
//! in document order.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use super::budget::ArgumentBudget;
use super::collection::HashMapCollection;

/// Deepest JSON nesting the processor descends.
///
/// `serde_json` refuses to parse beyond its own recursion limit (128); this
/// lower limit is reported as a processing limit.
pub(super) const MAX_JSON_DEPTH: usize = 64;

/// Flatten the JSON document `body` into `args`.
///
/// Returns the reason the body could not be processed in full. The arguments
/// added before that point stay in `args`.
/// At most `room` arguments are added (SecArgumentsLimit); one more stops
/// the parse, an error, as in v3.
pub(super) fn flatten_json_body(
    body: &[u8],
    args: &mut HashMapCollection,
    v2_names: bool,
    room: usize,
    max_depth: Option<usize>,
) -> Result<(), String> {
    // The arguments a body may build are bounded by bytes, as in v3.0.19
    // (super::budget), not by count: an embedding request's token ids are
    // thousands of short values, and a short body with a long parent key
    // builds huge names from few values. Going over is a body processor
    // error rather than a silent cut, since a partially inspected body is
    // not a safe body.
    let mut flattener = Flattener {
        path: String::from("json"),
        args,
        budget: ArgumentBudget::new(body.len()),
        room,
        over_room: false,
        max_depth: max_depth.unwrap_or(MAX_JSON_DEPTH),
        depth_hit: false,
        v2: v2_names.then(V2Names::default),
    };
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let parsed = Node {
        flattener: &mut flattener,
        depth: 0,
    }
    .deserialize(&mut deserializer)
    .and_then(|()| deserializer.end());

    match parsed {
        Ok(()) => Ok(()),
        Err(_) if flattener.over_room => {
            Err("JSON parsing error: SecArgumentsLimit exceeded".into())
        }
        Err(_) if flattener.budget.exceeded() => Err(format!(
            "JSON parsing error: {}",
            flattener.budget.message()
        )),
        // v3's message ends so (`json_depth_limit_exceeded_msg`)
        Err(_) if flattener.depth_hit => Err(format!(
            "JSON parsing error: more than {} nested arrays and objects. Parsing depth \
             limit exceeded",
            flattener.max_depth
        )),
        Err(e) => Err(format!("JSON parsing error: {e}")),
    }
}

/// What is shared while one body is flattened.
struct Flattener<'a> {
    /// The path of the value being parsed. Restored after each value, so one
    /// buffer serves the whole document.
    path: String,
    args: &'a mut HashMapCollection,
    budget: ArgumentBudget,
    /// How many more arguments SecArgumentsLimit allows
    room: usize,
    /// Whether parsing stopped there
    over_room: bool,
    /// Most nested arrays and objects: `SecRequestBodyJsonDepthLimit`, or
    /// [`MAX_JSON_DEPTH`]
    max_depth: usize,
    /// Whether parsing stopped there.
    depth_hit: bool,
    /// ModSecurity v2 naming (`SecJsonArgNames V2`), when selected.
    v2: Option<V2Names>,
}

/// ModSecurity v2's argument names (`apache2/msc_json.c`): no `json.`
/// prefix; a nested hash or an array pushes its key, and an array's values
/// reuse the array's key, so `{"a":{"b":1},"r":["x"],}` gives `a.b` and
/// `r.r`; a top-level array is labelled `array`.
#[derive(Default)]
struct V2Names {
    /// Keys of the open containers (the top-level hash is not one).
    stack: Vec<String>,
    current: Option<String>,
}

impl V2Names {
    fn name(&self) -> String {
        let key = self.current.as_deref().unwrap_or("");
        if self.stack.is_empty() {
            key.to_string()
        } else {
            format!("{}.{key}", self.stack.join("."))
        }
    }

    /// A hash opens; returns whether it was pushed (top-level ones are not).
    fn start_map(&mut self) -> bool {
        match self.current.clone() {
            Some(key) => {
                self.stack.push(key);
                true
            }
            None => false,
        }
    }

    fn start_array(&mut self) {
        let key = self
            .current
            .get_or_insert_with(|| "array".to_string())
            .clone();
        self.stack.push(key);
    }

    /// A container closes: back to its key.
    fn end(&mut self) {
        if let Some(key) = self.stack.pop() {
            self.current = Some(key);
        }
    }
}

impl Flattener<'_> {
    /// Add the scalar at the current path. `null` adds an empty value rather
    /// than nothing, so a rule testing for the presence of a key still sees it.
    fn push<E: de::Error>(&mut self, value: String) -> Result<(), E> {
        let name = match &self.v2 {
            Some(v2) => v2.name(),
            None => self.path.clone(),
        };
        if self.room == 0 {
            self.over_room = true;
            return Err(E::custom("SecArgumentsLimit exceeded"));
        }
        if !self.budget.charge(name.len(), value.len()) {
            return Err(E::custom("JSON argument budget exceeded"));
        }
        self.room -= 1;
        self.args.add(name, value);
        Ok(())
    }

    fn limit<E: de::Error>(&mut self) -> E {
        self.depth_hit = true;
        E::custom("JSON depth limit reached")
    }
}

/// One value of the document, at `depth` (the document itself is at 0).
struct Node<'f, 'a> {
    flattener: &'f mut Flattener<'a>,
    depth: usize,
}

impl<'a> Node<'_, 'a> {
    /// The node for a child of this one, whose path segment has been pushed.
    fn child(&mut self) -> Node<'_, 'a> {
        Node {
            flattener: &mut *self.flattener,
            depth: self.depth + 1,
        }
    }

    fn scalar<E: de::Error>(self, value: String) -> Result<(), E> {
        self.flattener.push(value)
    }

    /// An array or object opens here: it is the `depth + 1`th nested one,
    /// over the limit as v3 counts (`m_current_depth > m_max_depth`).
    fn open<E: de::Error>(&mut self) -> Result<(), E> {
        if self.depth + 1 > self.flattener.max_depth {
            return Err(self.flattener.limit());
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.scalar(String::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.scalar(String::new())
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    // Numbers keep their exact value: integers do not go through f64.
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    // The request's own text (crate::bytes), before the budget counts it
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        self.scalar(crate::bytes::text_str(v).into_owned())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<(), E> {
        self.scalar(crate::bytes::text_string(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        self.open()?;
        if let Some(v2) = self.flattener.v2.as_mut() {
            v2.start_array();
        }
        let mut index = 0usize;
        loop {
            let restore = self.flattener.path.len();
            self.flattener.path.push('.');
            self.flattener.path.push_str(&index.to_string());
            let next = seq.next_element_seed(self.child());
            self.flattener.path.truncate(restore);
            if next?.is_none() {
                if let Some(v2) = self.flattener.v2.as_mut() {
                    v2.end();
                }
                return Ok(());
            }
            index += 1;
        }
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        self.open()?;
        let pushed = self.flattener.v2.as_mut().is_some_and(V2Names::start_map);
        // Each key arrives on its own, so a duplicated key adds every value
        // under the same name.
        while let Some(key) = map.next_key::<String>()? {
            let key = crate::bytes::text_string(key);
            if let Some(v2) = self.flattener.v2.as_mut() {
                v2.current = Some(key.clone());
            }
            let restore = self.flattener.path.len();
            self.flattener.path.push('.');
            self.flattener.path.push_str(&key);
            let value = map.next_value_seed(self.child());
            self.flattener.path.truncate(restore);
            value?;
        }
        if pushed {
            if let Some(v2) = self.flattener.v2.as_mut() {
                v2.end();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The arguments `body` gives, in order, and whether it was processed in
    /// full.
    fn flatten(body: &str) -> (Vec<(String, String)>, Result<(), String>) {
        let mut args = HashMapCollection::new();
        let result = flatten_json_body(body.as_bytes(), &mut args, false, usize::MAX, None);
        let args = args
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        (args, result)
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_document_is_flattened_by_path() {
        let (args, result) =
            flatten(r#"{"user":{"name":"bob"},"tags":["a","b"],"n":null,"t":true}"#);
        assert_eq!(result, Ok(()));
        assert_eq!(
            args,
            pairs(&[
                ("json.user.name", "bob"),
                ("json.tags.0", "a"),
                ("json.tags.1", "b"),
                ("json.n", ""),
                ("json.t", "true"),
            ])
        );
    }

    #[test]
    fn duplicate_keys_are_all_kept_in_order() {
        let (args, result) = flatten(r#"{"a":"first","a":"second"}"#);
        assert_eq!(result, Ok(()));
        assert_eq!(args, pairs(&[("json.a", "first"), ("json.a", "second")]));
    }

    #[test]
    fn numbers_keep_their_value() {
        let (args, _) = flatten(r#"{"big":9007199254740993,"neg":-7,"f":1.5}"#);
        assert_eq!(
            args,
            pairs(&[
                ("json.big", "9007199254740993"),
                ("json.neg", "-7"),
                ("json.f", "1.5"),
            ])
        );
    }

    #[test]
    fn a_scalar_document_is_one_argument() {
        assert_eq!(flatten(r#""x""#).0, pairs(&[("json", "x")]));
    }

    /// The case of zentinelproxy/zentinel-modsec#188: a body cut short keeps
    /// what was complete before the cut, and is still an error.
    #[test]
    fn a_truncated_body_keeps_the_values_before_the_cut() {
        let (args, result) = flatten(r#"{"payload":"' OR '1'='1","nested":{"a":[1,2"#);
        assert!(result.unwrap_err().starts_with("JSON parsing error"));
        assert_eq!(
            args,
            pairs(&[
                ("json.payload", "' OR '1'='1"),
                ("json.nested.a.0", "1"),
                ("json.nested.a.1", "2"),
            ]),
            "a number at the end of the input is complete, as \
             `yajl_complete_parse` flushes it in v3"
        );
    }

    #[test]
    fn a_string_cut_off_at_the_end_is_not_added() {
        let (args, result) = flatten(r#"{"q":"' OR '1'='1","pad":"aaaa"#);
        assert!(result.is_err());
        assert_eq!(args, pairs(&[("json.q", "' OR '1'='1")]));
    }

    #[test]
    fn trailing_garbage_keeps_the_document_and_is_an_error() {
        let (args, result) = flatten(r#"{"q":"x"} junk"#);
        assert!(result.unwrap_err().starts_with("JSON parsing error"));
        assert_eq!(args, pairs(&[("json.q", "x")]));
    }

    #[test]
    fn the_argument_budget_keeps_the_first_arguments() {
        // A long parent key repeated in every name
        let body = format!(
            "{{\"{}\":{{{}}}}}",
            "k".repeat(1000),
            vec![r#""a":1"#; 100].join(",")
        );
        let (args, result) = flatten(&body);
        assert_eq!(
            result.unwrap_err(),
            format!(
                "JSON parsing error: Argument names and values exceed the limit of 65536 \
                 bytes for a {} byte request body",
                body.len()
            )
        );
        // `json.` + key + `.a`, and the value: 1008 bytes each
        assert_eq!(args.len(), 65536 / 1008);
    }

    #[test]
    fn many_short_values_are_not_capped_by_count() {
        // Token ids, as embedding clients send them
        let ids: Vec<String> = (0..20_000)
            .map(|i| (i * 7919 % 100_000).to_string())
            .collect();
        let body = format!(r#"{{"input":[[{}]]}}"#, ids.join(","));
        let (args, result) = flatten(&body);
        assert_eq!(result, Ok(()));
        assert_eq!(args.len(), 20_000);
    }

    #[test]
    fn the_depth_limit_is_a_processing_limit() {
        let at_limit = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert_eq!(flatten(&at_limit).1, Ok(()));

        let over = format!(
            "[\"x\",{}1{}]",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        let (args, result) = flatten(&over);
        assert!(result
            .unwrap_err()
            .ends_with("Parsing depth limit exceeded"));
        assert_eq!(args, pairs(&[("json.0", "x")]));
    }
}
