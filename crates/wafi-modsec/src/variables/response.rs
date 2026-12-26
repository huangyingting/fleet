//! Response data for variable resolution.

use super::collection::HashMapCollection;

/// Response data container.
#[derive(Debug, Clone, Default)]
pub struct ResponseData {
    /// HTTP status code.
    pub status: u16,
    /// Response protocol.
    pub protocol: String,
    /// Response headers.
    pub headers: HashMapCollection,
    /// Response body.
    pub body: Vec<u8>,
    /// Whether acquisition exceeded the configured body limit.
    pub outbound_data_error: bool,
    /// The Content-Type's media type, without parameters or surrounding
    /// blanks (`RESPONSE_CONTENT_TYPE`).
    pub content_type: String,
    /// All observed `Content-Type` header values (preserving duplicates).
    pub content_types: Vec<String>,
    /// Whether any `Content-Type` header contained non-UTF-8 bytes.
    pub has_invalid_content_type: bool,
    /// The inspected body's length, from phase 4 on, when the body is
    /// inspected (`RESPONSE_CONTENT_LENGTH`).
    pub inspected_length: Option<usize>,
}

impl ResponseData {
    /// Create new response data.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the status code.
    pub fn set_status(&mut self, status: u16) {
        self.status = status;
    }

    /// Set the protocol.
    pub fn set_protocol(&mut self, protocol: &str) {
        self.protocol = protocol.to_string();
    }

    /// Add a response header.
    pub fn add_header(&mut self, name: &str, value: &str) {
        self.add_header_raw(name, value, false);
    }

    /// Add a response header, recording whether the raw wire value was invalid UTF-8.
    pub fn add_header_raw(&mut self, name: &str, value: &str, invalid_utf8: bool) {
        self.headers.add(name.to_lowercase(), value.to_string());

        // RESPONSE_CONTENT_TYPE is the media type alone, without its
        // parameters or the spaces and tabs around it, as v3.0.19 sets it.
        // Every raw value is kept too, so duplicate or non-UTF-8
        // Content-Type headers cannot mask an inspectable MIME type.
        if name.eq_ignore_ascii_case("content-type") {
            let media = value.split(';').next().unwrap_or("");
            self.content_type = media.trim_matches([' ', '\t']).to_string();
            self.content_types.push(value.to_string());
            if invalid_utf8 {
                self.has_invalid_content_type = true;
            }
        }
    }

    /// Append to response body.
    pub fn append_body(&mut self, data: &[u8]) {
        self.body.extend_from_slice(data);
    }

    /// Get body as string.
    pub fn body_str(&self) -> String {
        crate::bytes::text(&self.body)
    }

    /// Get body length.
    pub fn body_length(&self) -> usize {
        self.body.len()
    }
}
