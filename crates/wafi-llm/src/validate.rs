//! Positive validation of completion requests. Only the shape the API
//! documents is accepted; cost-driving parameters are bounded. Unknown
//! sampling parameters pass through to the backend unchanged.

use serde_json::{Map, Value};

use crate::config::RequestLimits;
use crate::guard::MAX_CONTENT_PARTS_PER_MESSAGE;

#[derive(Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Chat,
    Completion,
}

fn fail<T>(message: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(message.into()))
}

fn optional_uint(
    body: &Map<String, Value>,
    field: &str,
    min: u64,
    max: u64,
) -> Result<(), Invalid> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(v) if (min..=max).contains(&v) => Ok(()),
            _ => fail(format!(
                "'{field}' must be an integer between {min} and {max}"
            )),
        },
        Some(_) => fail(format!("'{field}' must be an integer")),
    }
}

fn optional_number(
    body: &Map<String, Value>,
    field: &str,
    min: f64,
    max: f64,
) -> Result<(), Invalid> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Number(n)) => match n.as_f64() {
            Some(v) if v.is_finite() && (min..=max).contains(&v) => Ok(()),
            _ => fail(format!("'{field}' must be between {min} and {max}")),
        },
        Some(_) => fail(format!("'{field}' must be a number")),
    }
}

fn optional_bool(body: &Map<String, Value>, field: &str) -> Result<(), Invalid> {
    match body.get(field) {
        None | Some(Value::Null) | Some(Value::Bool(_)) => Ok(()),
        Some(_) => fail(format!("'{field}' must be a boolean")),
    }
}

fn validate_messages(messages: Option<&Value>, limits: &RequestLimits) -> Result<(), Invalid> {
    let Some(Value::Array(messages)) = messages else {
        return fail("'messages' must be an array");
    };
    if messages.is_empty() {
        return fail("'messages' must not be empty");
    }
    if messages.len() > limits.max_messages {
        return fail(format!(
            "at most {} messages are allowed",
            limits.max_messages
        ));
    }
    for (i, message) in messages.iter().enumerate() {
        let Value::Object(message) = message else {
            return fail(format!("messages[{i}] must be an object"));
        };
        match message.get("role").and_then(Value::as_str) {
            Some("system" | "developer" | "user" | "assistant" | "tool") => {}
            _ => return fail(format!("messages[{i}].role is invalid")),
        }
        match message.get("content") {
            None | Some(Value::Null) | Some(Value::String(_)) => {}
            Some(Value::Array(parts)) => {
                if parts.len() > MAX_CONTENT_PARTS_PER_MESSAGE {
                    return fail(format!(
                        "messages[{i}].content allows at most {MAX_CONTENT_PARTS_PER_MESSAGE} parts"
                    ));
                }
                for (j, part) in parts.iter().enumerate() {
                    if !part.is_object() {
                        return fail(format!("messages[{i}].content[{j}] must be an object"));
                    }
                }
            }
            Some(_) => {
                return fail(format!(
                    "messages[{i}].content must be a string or an array"
                ));
            }
        }
    }
    Ok(())
}

fn validate_prompt(prompt: Option<&Value>) -> Result<(), Invalid> {
    match prompt {
        Some(Value::String(_)) => Ok(()),
        Some(Value::Array(items)) if !items.is_empty() => {
            // A list of strings, or token IDs, but not mixed objects.
            if items.iter().all(|v| v.is_string()) || items.iter().all(|v| v.is_u64()) {
                Ok(())
            } else {
                fail("'prompt' must be a string, a list of strings, or a list of token IDs")
            }
        }
        _ => fail("'prompt' must be a non-empty string or array"),
    }
}

pub fn validate(
    endpoint: Endpoint,
    body: &Map<String, Value>,
    limits: &RequestLimits,
) -> Result<(), Invalid> {
    match body.get("model") {
        Some(Value::String(m)) if !m.is_empty() && m.len() <= 256 => {}
        _ => return fail("'model' must be a non-empty string"),
    }
    match endpoint {
        Endpoint::Chat => validate_messages(body.get("messages"), limits)?,
        Endpoint::Completion => validate_prompt(body.get("prompt"))?,
    }
    optional_bool(body, "stream")?;
    if let Some(options) = body.get("stream_options")
        && !(options.is_object() || options.is_null())
    {
        return fail("'stream_options' must be an object");
    }
    optional_uint(body, "max_tokens", 1, limits.max_output_tokens)?;
    optional_uint(body, "max_completion_tokens", 1, limits.max_output_tokens)?;
    optional_uint(body, "n", 1, limits.max_n)?;
    optional_uint(body, "best_of", 1, limits.max_n)?;
    optional_uint(body, "top_logprobs", 0, limits.max_logprobs)?;
    optional_uint(body, "prompt_logprobs", 0, limits.max_logprobs)?;
    if endpoint == Endpoint::Completion {
        optional_uint(body, "logprobs", 0, limits.max_logprobs)?;
    } else {
        optional_bool(body, "logprobs")?;
    }
    optional_number(body, "temperature", 0.0, 2.0)?;
    optional_number(body, "top_p", 0.0, 1.0)?;
    optional_number(body, "presence_penalty", -2.0, 2.0)?;
    optional_number(body, "frequency_penalty", -2.0, 2.0)?;
    match body.get("stop") {
        None | Some(Value::Null) | Some(Value::String(_)) => {}
        Some(Value::Array(stops))
            if stops.len() <= limits.max_stop_sequences && stops.iter().all(Value::is_string) => {}
        Some(_) => {
            return fail(format!(
                "'stop' must be a string or at most {} strings",
                limits.max_stop_sequences
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn check(endpoint: Endpoint, v: Value) -> Result<(), Invalid> {
        validate(endpoint, v.as_object().unwrap(), &RequestLimits::default())
    }

    #[test]
    fn accepts_typical_requests() {
        assert!(check(Endpoint::Chat, json!({
            "model": "m", "messages": [{"role": "user", "content": "SELECT * FROM t; <script>x</script>"}],
            "stream": true, "max_tokens": 100, "temperature": 0.7, "stop": ["\n"], "seed": 1
        })).is_ok());
        assert!(
            check(
                Endpoint::Completion,
                json!({"model": "m", "prompt": ["a", "b"], "logprobs": 5})
            )
            .is_ok()
        );
        assert!(
            check(
                Endpoint::Completion,
                json!({"model": "m", "prompt": [1, 2, 3]})
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_malformed_and_costly_requests() {
        let bad = [
            (Endpoint::Chat, json!({"model": "m"})),
            (Endpoint::Chat, json!({"model": "m", "messages": []})),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "root", "content": "x"}]}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user", "content": 5}]}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "", "messages": [{"role": "user"}]}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user"}], "max_tokens": 1_000_000}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user"}], "max_tokens": -1}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user"}], "n": 64}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user"}], "stream": "yes"}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user"}], "temperature": 9}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user"}], "stop": vec!["a"; 20]}),
            ),
            (
                Endpoint::Completion,
                json!({"model": "m", "prompt": [{"x": 1}]}),
            ),
            (
                Endpoint::Completion,
                json!({"model": "m", "prompt": "x", "logprobs": 100}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user", "content": ["not-an-object"]}]}),
            ),
            (
                Endpoint::Chat,
                json!({"model": "m", "messages": [{"role": "user", "content": vec![json!({"type": "text", "text": "x"}); MAX_CONTENT_PARTS_PER_MESSAGE + 1]}]}),
            ),
        ];
        for (endpoint, body) in bad {
            assert!(check(endpoint, body.clone()).is_err(), "accepted {body}");
        }
    }
}
