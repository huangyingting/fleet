//! RFC 9113 HTTP/2 binary frame codec and strict §6 validation.
//!
//! Security & performance properties:
//! - `#![forbid(unsafe_code)]`, zero external HTTP/2 framing dependencies.
//! - Zero-copy payload slicing (`Bytes::slice`) on decode; zero-allocation
//!   direct append into `&mut Vec<u8>` on encode.
//! - Distinguishes RFC 9113 §5.4.1 connection errors from §5.4.2 stream errors
//!   via [`FrameError`].

#![forbid(unsafe_code)]

use std::fmt;

use bytes::Bytes;

/// HTTP/2 client connection preface (RFC 9113 §3.4).
pub const CONNECTION_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Fixed 9-octet HTTP/2 frame header size (RFC 9113 §4.1).
pub const FRAME_HEADER_LEN: usize = 9;

/// Default maximum frame payload size (`SETTINGS_MAX_FRAME_SIZE`, RFC 9113 §6.5.2).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;

/// Maximum permitted `SETTINGS_MAX_FRAME_SIZE` (2^24 - 1, RFC 9113 §6.5.2).
pub const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;

/// Default initial flow-control window size (`SETTINGS_INITIAL_WINDOW_SIZE`, RFC 9113 §6.5.2).
pub const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;

/// Maximum flow-control window size (2^31 - 1, RFC 9113 §6.9.1).
pub const MAX_WINDOW_SIZE: u32 = 0x7fff_ffff;

/// Mask to strip the reserved MSB from 31-bit stream identifiers and window increments.
const STREAM_ID_MASK: u32 = 0x7fff_ffff;

/// RFC 9113 §6 frame type identifiers.
pub mod frame_type {
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const PRIORITY: u8 = 0x2;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const PUSH_PROMISE: u8 = 0x5;
    pub const PING: u8 = 0x6;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
    pub const CONTINUATION: u8 = 0x9;
}

/// RFC 9113 §6 frame flag bitmasks.
pub mod flags {
    pub const END_STREAM: u8 = 0x01;
    pub const ACK: u8 = 0x01;
    pub const END_HEADERS: u8 = 0x04;
    pub const PADDED: u8 = 0x08;
    pub const PRIORITY: u8 = 0x20;
}

/// RFC 9113 §6.5.2 `SETTINGS` parameter identifiers.
pub mod setting_id {
    pub const HEADER_TABLE_SIZE: u16 = 0x1;
    pub const ENABLE_PUSH: u16 = 0x2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub const MAX_FRAME_SIZE: u16 = 0x5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 0x6;
}

/// RFC 9113 §7 HTTP/2 error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ErrorCode {
    NoError = 0x0,
    ProtocolError = 0x1,
    InternalError = 0x2,
    FlowControlError = 0x3,
    SettingsTimeout = 0x4,
    StreamClosed = 0x5,
    FrameSizeError = 0x6,
    RefusedStream = 0x7,
    Cancel = 0x8,
    CompressionError = 0x9,
    ConnectError = 0xa,
    EnhanceYourCalm = 0xb,
    InadequateSecurity = 0xc,
    Http11Required = 0xd,
}

impl ErrorCode {
    /// Converts a 32-bit wire error code to [`ErrorCode`].
    /// Per RFC 9113 §7, unknown error codes are treated as [`ErrorCode::InternalError`].
    #[inline]
    pub const fn from_u32(code: u32) -> Self {
        match code {
            0x0 => Self::NoError,
            0x1 => Self::ProtocolError,
            0x2 => Self::InternalError,
            0x3 => Self::FlowControlError,
            0x4 => Self::SettingsTimeout,
            0x5 => Self::StreamClosed,
            0x6 => Self::FrameSizeError,
            0x7 => Self::RefusedStream,
            0x8 => Self::Cancel,
            0x9 => Self::CompressionError,
            0xa => Self::ConnectError,
            0xb => Self::EnhanceYourCalm,
            0xc => Self::InadequateSecurity,
            0xd => Self::Http11Required,
            _ => Self::InternalError,
        }
    }

    /// Returns `Some(ErrorCode)` only for standardized RFC 9113 §7 codes (`0x0..=0xd`).
    #[inline]
    pub const fn try_from_u32(code: u32) -> Option<Self> {
        match code {
            0x0 => Some(Self::NoError),
            0x1 => Some(Self::ProtocolError),
            0x2 => Some(Self::InternalError),
            0x3 => Some(Self::FlowControlError),
            0x4 => Some(Self::SettingsTimeout),
            0x5 => Some(Self::StreamClosed),
            0x6 => Some(Self::FrameSizeError),
            0x7 => Some(Self::RefusedStream),
            0x8 => Some(Self::Cancel),
            0x9 => Some(Self::CompressionError),
            0xa => Some(Self::ConnectError),
            0xb => Some(Self::EnhanceYourCalm),
            0xc => Some(Self::InadequateSecurity),
            0xd => Some(Self::Http11Required),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::NoError => "NO_ERROR",
            Self::ProtocolError => "PROTOCOL_ERROR",
            Self::InternalError => "INTERNAL_ERROR",
            Self::FlowControlError => "FLOW_CONTROL_ERROR",
            Self::SettingsTimeout => "SETTINGS_TIMEOUT",
            Self::StreamClosed => "STREAM_CLOSED",
            Self::FrameSizeError => "FRAME_SIZE_ERROR",
            Self::RefusedStream => "REFUSED_STREAM",
            Self::Cancel => "CANCEL",
            Self::CompressionError => "COMPRESSION_ERROR",
            Self::ConnectError => "CONNECT_ERROR",
            Self::EnhanceYourCalm => "ENHANCE_YOUR_CALM",
            Self::InadequateSecurity => "INADEQUATE_SECURITY",
            Self::Http11Required => "HTTP_1_1_REQUIRED",
        };
        f.write_str(name)
    }
}

/// Frame parse/validation error distinguishing RFC 9113 §5.4.1 connection errors
/// from §5.4.2 stream errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Connection error (RFC 9113 §5.4.1): send `GOAWAY` and terminate the connection.
    Connection(ErrorCode),
    /// Stream error (RFC 9113 §5.4.2): send `RST_STREAM` for `stream_id`.
    Stream { stream_id: u32, code: ErrorCode },
}

impl FrameError {
    #[inline]
    pub const fn connection(code: ErrorCode) -> Self {
        Self::Connection(code)
    }

    #[inline]
    pub const fn stream(stream_id: u32, code: ErrorCode) -> Self {
        Self::Stream { stream_id, code }
    }

    #[inline]
    pub const fn error_code(self) -> ErrorCode {
        match self {
            Self::Connection(code) | Self::Stream { code, .. } => code,
        }
    }

    #[inline]
    pub const fn stream_id(self) -> Option<u32> {
        match self {
            Self::Connection(_) => None,
            Self::Stream { stream_id, .. } => Some(stream_id),
        }
    }

    #[inline]
    pub const fn is_connection_error(self) -> bool {
        matches!(self, Self::Connection(_))
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(code) => write!(f, "HTTP/2 connection error: {code}"),
            Self::Stream { stream_id, code } => {
                write!(f, "HTTP/2 stream {stream_id} error: {code}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Decoded 9-octet HTTP/2 frame header (RFC 9113 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub length: u32,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
}

impl FrameHeader {
    /// Parses a 9-byte frame header, masking the reserved bit on `stream_id`.
    #[inline]
    pub fn parse(buf: &[u8; FRAME_HEADER_LEN]) -> Self {
        let length = ((buf[0] as u32) << 16) | ((buf[1] as u32) << 8) | (buf[2] as u32);
        let frame_type = buf[3];
        let flags = buf[4];
        let stream_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & STREAM_ID_MASK;
        Self {
            length,
            frame_type,
            flags,
            stream_id,
        }
    }

    /// Parses a frame header from the first 9 bytes of `buf`, returning `None` if too short.
    #[inline]
    pub fn parse_slice(buf: &[u8]) -> Option<Self> {
        let arr: &[u8; FRAME_HEADER_LEN] = buf.get(..FRAME_HEADER_LEN)?.try_into().ok()?;
        Some(Self::parse(arr))
    }

    /// Appends the 9-byte wire encoding of this frame header directly into `dst`.
    #[inline]
    pub fn write(&self, dst: &mut Vec<u8>) {
        debug_assert!(self.length <= MAX_MAX_FRAME_SIZE);
        debug_assert!(self.stream_id <= STREAM_ID_MASK);
        let len = self.length & MAX_MAX_FRAME_SIZE;
        let sid = self.stream_id & STREAM_ID_MASK;
        dst.extend_from_slice(&[
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
            self.frame_type,
            self.flags,
            (sid >> 24) as u8,
            (sid >> 16) as u8,
            (sid >> 8) as u8,
            sid as u8,
        ]);
    }
}

/// Optional stream priority specification carried in `HEADERS` or `PRIORITY` frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrioritySpec {
    pub exclusive: bool,
    pub dependency: u32,
    /// Wire weight octet (`0..=255`, corresponding to logical weight `1..=256`).
    pub weight: u8,
}

/// Validated RFC 9113 §6.5.2 `SETTINGS` parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    HeaderTableSize(u32),
    EnablePush(bool),
    MaxConcurrentStreams(u32),
    InitialWindowSize(u32),
    MaxFrameSize(u32),
    MaxHeaderListSize(u32),
}

impl Setting {
    #[inline]
    pub const fn id(self) -> u16 {
        match self {
            Self::HeaderTableSize(_) => setting_id::HEADER_TABLE_SIZE,
            Self::EnablePush(_) => setting_id::ENABLE_PUSH,
            Self::MaxConcurrentStreams(_) => setting_id::MAX_CONCURRENT_STREAMS,
            Self::InitialWindowSize(_) => setting_id::INITIAL_WINDOW_SIZE,
            Self::MaxFrameSize(_) => setting_id::MAX_FRAME_SIZE,
            Self::MaxHeaderListSize(_) => setting_id::MAX_HEADER_LIST_SIZE,
        }
    }

    #[inline]
    pub const fn value(self) -> u32 {
        match self {
            Self::HeaderTableSize(v)
            | Self::MaxConcurrentStreams(v)
            | Self::InitialWindowSize(v)
            | Self::MaxFrameSize(v)
            | Self::MaxHeaderListSize(v) => v,
            Self::EnablePush(v) => v as u32,
        }
    }
}

/// Parsed HTTP/2 frame (RFC 9113 §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Data {
        stream_id: u32,
        end_stream: bool,
        /// Unpadded application data payload.
        data: Bytes,
        /// Total wire payload length (including pad length byte and padding)
        /// for RFC 9113 §6.9.1 flow-control accounting.
        flow_controlled_len: u32,
    },
    Headers {
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        priority: Option<PrioritySpec>,
        /// Unpadded HPACK field block fragment.
        header_block: Bytes,
    },
    Priority {
        stream_id: u32,
        priority: PrioritySpec,
    },
    RstStream {
        stream_id: u32,
        error_code: ErrorCode,
    },
    Settings {
        ack: bool,
        settings: Vec<Setting>,
    },
    PushPromise {
        stream_id: u32,
        promised_stream_id: u32,
        end_headers: bool,
        /// Unpadded HPACK field block fragment.
        header_block: Bytes,
    },
    Ping {
        ack: bool,
        opaque_data: [u8; 8],
    },
    GoAway {
        last_stream_id: u32,
        error_code: ErrorCode,
        debug_data: Bytes,
    },
    WindowUpdate {
        stream_id: u32,
        increment: u32,
    },
    Continuation {
        stream_id: u32,
        end_headers: bool,
        header_block: Bytes,
    },
    /// Unknown extension frame (RFC 9113 §4.1: ignored outside CONTINUATION sequences).
    Unknown {
        frame_type: u8,
        flags: u8,
        stream_id: u32,
        length: u32,
    },
}

/// Parses and validates an HTTP/2 frame against all RFC 9113 §6 framing rules.
pub fn parse_frame(
    hdr: FrameHeader,
    payload: Bytes,
    max_frame_size: u32,
) -> Result<Frame, FrameError> {
    if hdr.length > max_frame_size || payload.len() != hdr.length as usize {
        return Err(FrameError::connection(ErrorCode::FrameSizeError));
    }

    match hdr.frame_type {
        frame_type::DATA => parse_data(hdr, payload),
        frame_type::HEADERS => parse_headers(hdr, payload),
        frame_type::PRIORITY => parse_priority(hdr, &payload),
        frame_type::RST_STREAM => parse_rst_stream(hdr, &payload),
        frame_type::SETTINGS => parse_settings(hdr, &payload),
        frame_type::PUSH_PROMISE => parse_push_promise(hdr, payload),
        frame_type::PING => parse_ping(hdr, &payload),
        frame_type::GOAWAY => parse_goaway(hdr, payload),
        frame_type::WINDOW_UPDATE => parse_window_update(hdr, &payload),
        frame_type::CONTINUATION => parse_continuation(hdr, payload),
        _ => Ok(Frame::Unknown {
            frame_type: hdr.frame_type,
            flags: hdr.flags,
            stream_id: hdr.stream_id,
            length: hdr.length,
        }),
    }
}

fn parse_data(hdr: FrameHeader, payload: Bytes) -> Result<Frame, FrameError> {
    if hdr.stream_id == 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    let end_stream = (hdr.flags & flags::END_STREAM) != 0;
    let padded = (hdr.flags & flags::PADDED) != 0;

    let data = if padded {
        if payload.is_empty() {
            return Err(FrameError::connection(ErrorCode::ProtocolError));
        }
        let pad_len = payload[0] as usize;
        if pad_len >= payload.len() {
            return Err(FrameError::connection(ErrorCode::ProtocolError));
        }
        payload.slice(1..payload.len() - pad_len)
    } else {
        payload
    };

    Ok(Frame::Data {
        stream_id: hdr.stream_id,
        end_stream,
        data,
        flow_controlled_len: hdr.length,
    })
}

fn parse_headers(hdr: FrameHeader, payload: Bytes) -> Result<Frame, FrameError> {
    if hdr.stream_id == 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    let end_stream = (hdr.flags & flags::END_STREAM) != 0;
    let end_headers = (hdr.flags & flags::END_HEADERS) != 0;
    let padded = (hdr.flags & flags::PADDED) != 0;
    let has_priority = (hdr.flags & flags::PRIORITY) != 0;

    let mut offset = 0usize;
    let pad_len = if padded {
        if payload.is_empty() {
            return Err(FrameError::connection(ErrorCode::ProtocolError));
        }
        offset = 1;
        payload[0] as usize
    } else {
        0
    };

    let priority = if has_priority {
        if payload.len().saturating_sub(offset) < 5 {
            return Err(FrameError::connection(ErrorCode::FrameSizeError));
        }
        let raw_dep = u32::from_be_bytes([
            payload[offset],
            payload[offset + 1],
            payload[offset + 2],
            payload[offset + 3],
        ]);
        let exclusive = (raw_dep & 0x8000_0000) != 0;
        let dependency = raw_dep & STREAM_ID_MASK;
        let weight = payload[offset + 4];
        offset += 5;

        // Self-dependency on HEADERS: reject as connection error because the
        // carried HPACK block is not decoded, preventing compression desync.
        if dependency == hdr.stream_id {
            return Err(FrameError::connection(ErrorCode::ProtocolError));
        }
        Some(PrioritySpec {
            exclusive,
            dependency,
            weight,
        })
    } else {
        None
    };

    let remaining = payload.len().saturating_sub(offset);
    if pad_len > remaining {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }

    let header_block = payload.slice(offset..payload.len() - pad_len);
    Ok(Frame::Headers {
        stream_id: hdr.stream_id,
        end_stream,
        end_headers,
        priority,
        header_block,
    })
}

fn parse_priority(hdr: FrameHeader, payload: &[u8]) -> Result<Frame, FrameError> {
    if hdr.stream_id == 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    if payload.len() != 5 {
        // RFC 9113 §6.3: PRIORITY with length != 5 is a stream error of type FRAME_SIZE_ERROR.
        return Err(FrameError::stream(hdr.stream_id, ErrorCode::FrameSizeError));
    }
    let raw_dep = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let exclusive = (raw_dep & 0x8000_0000) != 0;
    let dependency = raw_dep & STREAM_ID_MASK;
    let weight = payload[4];

    if dependency == hdr.stream_id {
        // RFC 9113 §5.3.1: self-dependency is a stream error of type PROTOCOL_ERROR.
        return Err(FrameError::stream(hdr.stream_id, ErrorCode::ProtocolError));
    }

    Ok(Frame::Priority {
        stream_id: hdr.stream_id,
        priority: PrioritySpec {
            exclusive,
            dependency,
            weight,
        },
    })
}

fn parse_rst_stream(hdr: FrameHeader, payload: &[u8]) -> Result<Frame, FrameError> {
    if hdr.stream_id == 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    if payload.len() != 4 {
        return Err(FrameError::connection(ErrorCode::FrameSizeError));
    }
    let raw_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    Ok(Frame::RstStream {
        stream_id: hdr.stream_id,
        error_code: ErrorCode::from_u32(raw_code),
    })
}

/// Maximum number of 6-byte parameter entries accepted in a single `SETTINGS`
/// frame (RFC 9113 defines 6 standard identifiers). Rejecting oversized frames
/// prevents `O(entries * streams)` CPU amplification via repeated
/// `SETTINGS_INITIAL_WINDOW_SIZE` updates.
pub const MAX_SETTINGS_ENTRIES: usize = 64;

fn parse_settings(hdr: FrameHeader, payload: &[u8]) -> Result<Frame, FrameError> {
    if hdr.stream_id != 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    let ack = (hdr.flags & flags::ACK) != 0;
    if ack {
        if !payload.is_empty() {
            return Err(FrameError::connection(ErrorCode::FrameSizeError));
        }
        return Ok(Frame::Settings {
            ack: true,
            settings: Vec::new(),
        });
    }
    if !payload.len().is_multiple_of(6) {
        return Err(FrameError::connection(ErrorCode::FrameSizeError));
    }
    let entry_count = payload.len() / 6;
    if entry_count > MAX_SETTINGS_ENTRIES {
        return Err(FrameError::connection(ErrorCode::EnhanceYourCalm));
    }

    let mut settings = Vec::with_capacity(entry_count);
    for chunk in payload.as_chunks::<6>().0 {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
        match id {
            setting_id::HEADER_TABLE_SIZE => settings.push(Setting::HeaderTableSize(val)),
            setting_id::ENABLE_PUSH => {
                if val > 1 {
                    return Err(FrameError::connection(ErrorCode::ProtocolError));
                }
                settings.push(Setting::EnablePush(val == 1));
            }
            setting_id::MAX_CONCURRENT_STREAMS => {
                settings.push(Setting::MaxConcurrentStreams(val));
            }
            setting_id::INITIAL_WINDOW_SIZE => {
                if val > MAX_WINDOW_SIZE {
                    return Err(FrameError::connection(ErrorCode::FlowControlError));
                }
                settings.push(Setting::InitialWindowSize(val));
            }
            setting_id::MAX_FRAME_SIZE => {
                if !(DEFAULT_MAX_FRAME_SIZE..=MAX_MAX_FRAME_SIZE).contains(&val) {
                    return Err(FrameError::connection(ErrorCode::ProtocolError));
                }
                settings.push(Setting::MaxFrameSize(val));
            }
            setting_id::MAX_HEADER_LIST_SIZE => settings.push(Setting::MaxHeaderListSize(val)),
            // RFC 9113 §6.5.2: unknown setting identifiers MUST be ignored.
            _ => {}
        }
    }

    Ok(Frame::Settings {
        ack: false,
        settings,
    })
}

fn parse_push_promise(hdr: FrameHeader, payload: Bytes) -> Result<Frame, FrameError> {
    if hdr.stream_id == 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    let end_headers = (hdr.flags & flags::END_HEADERS) != 0;
    let padded = (hdr.flags & flags::PADDED) != 0;

    let mut offset = 0usize;
    let pad_len = if padded {
        if payload.is_empty() {
            return Err(FrameError::connection(ErrorCode::ProtocolError));
        }
        offset = 1;
        payload[0] as usize
    } else {
        0
    };

    if payload.len().saturating_sub(offset) < 4 {
        return Err(FrameError::connection(ErrorCode::FrameSizeError));
    }
    let promised_stream_id = u32::from_be_bytes([
        payload[offset],
        payload[offset + 1],
        payload[offset + 2],
        payload[offset + 3],
    ]) & STREAM_ID_MASK;
    offset += 4;

    if promised_stream_id == 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }

    let remaining = payload.len().saturating_sub(offset);
    if pad_len > remaining {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }

    let header_block = payload.slice(offset..payload.len() - pad_len);
    Ok(Frame::PushPromise {
        stream_id: hdr.stream_id,
        promised_stream_id,
        end_headers,
        header_block,
    })
}

fn parse_ping(hdr: FrameHeader, payload: &[u8]) -> Result<Frame, FrameError> {
    if hdr.stream_id != 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    if payload.len() != 8 {
        return Err(FrameError::connection(ErrorCode::FrameSizeError));
    }
    let mut opaque_data = [0u8; 8];
    opaque_data.copy_from_slice(payload);
    Ok(Frame::Ping {
        ack: (hdr.flags & flags::ACK) != 0,
        opaque_data,
    })
}

fn parse_goaway(hdr: FrameHeader, payload: Bytes) -> Result<Frame, FrameError> {
    if hdr.stream_id != 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    if payload.len() < 8 {
        return Err(FrameError::connection(ErrorCode::FrameSizeError));
    }
    let last_stream_id =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & STREAM_ID_MASK;
    let raw_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let debug_data = payload.slice(8..);
    Ok(Frame::GoAway {
        last_stream_id,
        error_code: ErrorCode::from_u32(raw_code),
        debug_data,
    })
}

fn parse_window_update(hdr: FrameHeader, payload: &[u8]) -> Result<Frame, FrameError> {
    if payload.len() != 4 {
        return Err(FrameError::connection(ErrorCode::FrameSizeError));
    }
    let increment =
        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & STREAM_ID_MASK;
    if increment == 0 {
        // RFC 9113 §6.9: zero increment on stream 0 is a connection error;
        // on a non-zero stream it is a stream error.
        return if hdr.stream_id == 0 {
            Err(FrameError::connection(ErrorCode::ProtocolError))
        } else {
            Err(FrameError::stream(hdr.stream_id, ErrorCode::ProtocolError))
        };
    }
    Ok(Frame::WindowUpdate {
        stream_id: hdr.stream_id,
        increment,
    })
}

fn parse_continuation(hdr: FrameHeader, payload: Bytes) -> Result<Frame, FrameError> {
    if hdr.stream_id == 0 {
        return Err(FrameError::connection(ErrorCode::ProtocolError));
    }
    Ok(Frame::Continuation {
        stream_id: hdr.stream_id,
        end_headers: (hdr.flags & flags::END_HEADERS) != 0,
        header_block: payload,
    })
}

// ---------------------------------------------------------------------------
// Zero-Alloc Direct Frame Writers
// ---------------------------------------------------------------------------

/// Writes a 9-byte `DATA` frame header directly into `dst`.
/// Caller appends `payload_len` bytes of body data immediately after.
#[inline]
pub fn write_data_header(dst: &mut Vec<u8>, stream_id: u32, payload_len: u32, end_stream: bool) {
    debug_assert!(stream_id != 0 && stream_id <= STREAM_ID_MASK);
    debug_assert!(payload_len <= MAX_MAX_FRAME_SIZE);
    FrameHeader {
        length: payload_len,
        frame_type: frame_type::DATA,
        flags: if end_stream { flags::END_STREAM } else { 0 },
        stream_id,
    }
    .write(dst);
}

/// Writes a complete `DATA` frame (header + payload) directly into `dst`.
#[inline]
pub fn write_data_frame(dst: &mut Vec<u8>, stream_id: u32, data: &[u8], end_stream: bool) {
    debug_assert!(data.len() <= MAX_MAX_FRAME_SIZE as usize);
    dst.reserve(FRAME_HEADER_LEN + data.len());
    write_data_header(dst, stream_id, data.len() as u32, end_stream);
    dst.extend_from_slice(data);
}

/// Writes a `HEADERS` frame (without padding/priority) directly into `dst`.
#[inline]
pub fn write_headers_frame(
    dst: &mut Vec<u8>,
    stream_id: u32,
    header_block: &[u8],
    end_stream: bool,
    end_headers: bool,
) {
    debug_assert!(stream_id != 0 && stream_id <= STREAM_ID_MASK);
    debug_assert!(header_block.len() <= MAX_MAX_FRAME_SIZE as usize);
    let mut f = 0u8;
    if end_stream {
        f |= flags::END_STREAM;
    }
    if end_headers {
        f |= flags::END_HEADERS;
    }
    dst.reserve(FRAME_HEADER_LEN + header_block.len());
    FrameHeader {
        length: header_block.len() as u32,
        frame_type: frame_type::HEADERS,
        flags: f,
        stream_id,
    }
    .write(dst);
    dst.extend_from_slice(header_block);
}

/// Writes a `CONTINUATION` frame directly into `dst`.
#[inline]
pub fn write_continuation_frame(
    dst: &mut Vec<u8>,
    stream_id: u32,
    header_block: &[u8],
    end_headers: bool,
) {
    debug_assert!(stream_id != 0 && stream_id <= STREAM_ID_MASK);
    debug_assert!(header_block.len() <= MAX_MAX_FRAME_SIZE as usize);
    dst.reserve(FRAME_HEADER_LEN + header_block.len());
    FrameHeader {
        length: header_block.len() as u32,
        frame_type: frame_type::CONTINUATION,
        flags: if end_headers { flags::END_HEADERS } else { 0 },
        stream_id,
    }
    .write(dst);
    dst.extend_from_slice(header_block);
}

/// Writes a `HEADERS` frame followed by zero or more `CONTINUATION` frames when
/// `header_block` exceeds `max_frame_size`.
pub fn write_headers_sequence(
    dst: &mut Vec<u8>,
    stream_id: u32,
    header_block: &[u8],
    end_stream: bool,
    max_frame_size: u32,
) {
    let chunk_size = (max_frame_size as usize).max(1);
    if header_block.len() <= chunk_size {
        write_headers_frame(dst, stream_id, header_block, end_stream, true);
        return;
    }
    let (first, mut rest) = header_block.split_at(chunk_size);
    write_headers_frame(dst, stream_id, first, end_stream, false);
    while !rest.is_empty() {
        let take = rest.len().min(chunk_size);
        let (chunk, next) = rest.split_at(take);
        rest = next;
        write_continuation_frame(dst, stream_id, chunk, rest.is_empty());
    }
}

/// Writes a non-ACK `SETTINGS` frame directly into `dst`.
pub fn write_settings(dst: &mut Vec<u8>, settings: &[Setting]) {
    let payload_len = settings.len() * 6;
    debug_assert!(payload_len <= MAX_MAX_FRAME_SIZE as usize);
    dst.reserve(FRAME_HEADER_LEN + payload_len);
    FrameHeader {
        length: payload_len as u32,
        frame_type: frame_type::SETTINGS,
        flags: 0,
        stream_id: 0,
    }
    .write(dst);
    for &s in settings {
        let id = s.id().to_be_bytes();
        let val = s.value().to_be_bytes();
        dst.extend_from_slice(&[id[0], id[1], val[0], val[1], val[2], val[3]]);
    }
}

/// Writes a `SETTINGS` ACK frame (9 bytes) directly into `dst`.
#[inline]
pub fn write_settings_ack(dst: &mut Vec<u8>) {
    FrameHeader {
        length: 0,
        frame_type: frame_type::SETTINGS,
        flags: flags::ACK,
        stream_id: 0,
    }
    .write(dst);
}

/// Writes a `PING` (or `PING` ACK) frame (17 bytes) directly into `dst`.
#[inline]
pub fn write_ping(dst: &mut Vec<u8>, opaque_data: [u8; 8], ack: bool) {
    dst.reserve(FRAME_HEADER_LEN + 8);
    FrameHeader {
        length: 8,
        frame_type: frame_type::PING,
        flags: if ack { flags::ACK } else { 0 },
        stream_id: 0,
    }
    .write(dst);
    dst.extend_from_slice(&opaque_data);
}

/// Writes a `WINDOW_UPDATE` frame (13 bytes) directly into `dst`.
#[inline]
pub fn write_window_update(dst: &mut Vec<u8>, stream_id: u32, increment: u32) {
    debug_assert!(stream_id <= STREAM_ID_MASK);
    debug_assert!(increment > 0 && increment <= MAX_WINDOW_SIZE);
    dst.reserve(FRAME_HEADER_LEN + 4);
    FrameHeader {
        length: 4,
        frame_type: frame_type::WINDOW_UPDATE,
        flags: 0,
        stream_id,
    }
    .write(dst);
    dst.extend_from_slice(&(increment & STREAM_ID_MASK).to_be_bytes());
}

/// Writes a `RST_STREAM` frame (13 bytes) directly into `dst`.
#[inline]
pub fn write_rst_stream(dst: &mut Vec<u8>, stream_id: u32, error_code: ErrorCode) {
    debug_assert!(stream_id != 0 && stream_id <= STREAM_ID_MASK);
    dst.reserve(FRAME_HEADER_LEN + 4);
    FrameHeader {
        length: 4,
        frame_type: frame_type::RST_STREAM,
        flags: 0,
        stream_id,
    }
    .write(dst);
    dst.extend_from_slice(&error_code.as_u32().to_be_bytes());
}

/// Writes a `GOAWAY` frame directly into `dst`.
#[inline]
pub fn write_goaway(
    dst: &mut Vec<u8>,
    last_stream_id: u32,
    error_code: ErrorCode,
    debug_data: &[u8],
) {
    debug_assert!(last_stream_id <= STREAM_ID_MASK);
    let payload_len = 8 + debug_data.len();
    debug_assert!(payload_len <= MAX_MAX_FRAME_SIZE as usize);
    dst.reserve(FRAME_HEADER_LEN + payload_len);
    FrameHeader {
        length: payload_len as u32,
        frame_type: frame_type::GOAWAY,
        flags: 0,
        stream_id: 0,
    }
    .write(dst);
    dst.extend_from_slice(&(last_stream_id & STREAM_ID_MASK).to_be_bytes());
    dst.extend_from_slice(&error_code.as_u32().to_be_bytes());
    dst.extend_from_slice(debug_data);
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_single(wire: &[u8], max_frame_size: u32) -> Result<Frame, FrameError> {
        let hdr = FrameHeader::parse_slice(wire).expect("wire shorter than 9 bytes");
        let payload = Bytes::copy_from_slice(&wire[FRAME_HEADER_LEN..]);
        parse_frame(hdr, payload, max_frame_size)
    }

    #[test]
    fn error_code_conversions() {
        for raw in 0u32..=0xd {
            let code = ErrorCode::from_u32(raw);
            assert_eq!(code.as_u32(), raw);
            assert_eq!(ErrorCode::try_from_u32(raw), Some(code));
        }
        assert_eq!(ErrorCode::from_u32(0xdead_beef), ErrorCode::InternalError);
        assert_eq!(ErrorCode::try_from_u32(0xe), None);
    }

    #[test]
    fn frame_header_masks_reserved_bit() {
        let raw = [
            0x00,
            0x00,
            0x10,
            frame_type::DATA,
            flags::END_STREAM,
            0x80,
            0x00,
            0x00,
            0x05,
        ];
        let hdr = FrameHeader::parse(&raw);
        assert_eq!(hdr.length, 16);
        assert_eq!(hdr.frame_type, frame_type::DATA);
        assert_eq!(hdr.flags, flags::END_STREAM);
        assert_eq!(hdr.stream_id, 5);

        let mut out = Vec::new();
        hdr.write(&mut out);
        // Reserved bit must be cleared on write.
        assert_eq!(
            out,
            [
                0x00,
                0x00,
                0x10,
                frame_type::DATA,
                flags::END_STREAM,
                0x00,
                0x00,
                0x00,
                0x05
            ]
        );
    }

    #[test]
    fn oversize_frame_rejected() {
        let hdr = FrameHeader {
            length: DEFAULT_MAX_FRAME_SIZE + 1,
            frame_type: frame_type::DATA,
            flags: 0,
            stream_id: 1,
        };
        let payload = Bytes::from(vec![0u8; hdr.length as usize]);
        assert_eq!(
            parse_frame(hdr, payload, DEFAULT_MAX_FRAME_SIZE),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );
    }

    #[test]
    fn data_frame_rules_and_padding() {
        // Round-trip unpadded DATA.
        let mut wire = Vec::new();
        write_data_header(&mut wire, 3, 5, true);
        wire.extend_from_slice(b"hello");
        assert_eq!(
            decode_single(&wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Data {
                stream_id: 3,
                end_stream: true,
                data: Bytes::from_static(b"hello"),
                flow_controlled_len: 5,
            })
        );

        // Stream 0 -> ProtocolError.
        let hdr0 = FrameHeader {
            length: 2,
            frame_type: frame_type::DATA,
            flags: 0,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(hdr0, Bytes::from_static(b"hi"), DEFAULT_MAX_FRAME_SIZE),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Valid padded DATA: pad_len=3, data="hi", padding=3 zeros (total len=6).
        let hdr_pad = FrameHeader {
            length: 6,
            frame_type: frame_type::DATA,
            flags: flags::PADDED,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(
                hdr_pad,
                Bytes::from_static(&[3, b'h', b'i', 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Ok(Frame::Data {
                stream_id: 1,
                end_stream: false,
                data: Bytes::from_static(b"hi"),
                flow_controlled_len: 6,
            })
        );

        // Valid padded DATA with pad_len=0 and empty body (len=1).
        let hdr_pad0 = FrameHeader {
            length: 1,
            frame_type: frame_type::DATA,
            flags: flags::PADDED,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(hdr_pad0, Bytes::from_static(&[0]), DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Data {
                stream_id: 1,
                end_stream: false,
                data: Bytes::new(),
                flow_controlled_len: 1,
            })
        );

        // Invalid padding: pad_len == payload.len() -> ProtocolError.
        let hdr_bad_pad = FrameHeader {
            length: 4,
            frame_type: frame_type::DATA,
            flags: flags::PADDED,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(
                hdr_bad_pad,
                Bytes::from_static(&[4, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Empty payload with PADDED flag -> ProtocolError.
        let hdr_empty_pad = FrameHeader {
            length: 0,
            frame_type: frame_type::DATA,
            flags: flags::PADDED,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(hdr_empty_pad, Bytes::new(), DEFAULT_MAX_FRAME_SIZE),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );
    }

    #[test]
    fn headers_frame_rules_priority_and_padding() {
        // Round-trip plain HEADERS.
        let mut wire = Vec::new();
        write_headers_frame(&mut wire, 7, &[0x82, 0x86], false, true);
        assert_eq!(
            decode_single(&wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Headers {
                stream_id: 7,
                end_stream: false,
                end_headers: true,
                priority: None,
                header_block: Bytes::from_static(&[0x82, 0x86]),
            })
        );

        // Stream 0 -> ProtocolError.
        let hdr0 = FrameHeader {
            length: 1,
            frame_type: frame_type::HEADERS,
            flags: flags::END_HEADERS,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(hdr0, Bytes::from_static(&[0x82]), DEFAULT_MAX_FRAME_SIZE),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Valid PADDED + PRIORITY HEADERS: pad_len=2, exclusive=1 dep=1, weight=15, block=[0x82], pad=[0,0].
        let hdr_pp = FrameHeader {
            length: 9,
            frame_type: frame_type::HEADERS,
            flags: flags::PADDED | flags::PRIORITY | flags::END_HEADERS,
            stream_id: 3,
        };
        let payload = Bytes::from_static(&[2, 0x80, 0x00, 0x00, 0x01, 15, 0x82, 0, 0]);
        assert_eq!(
            parse_frame(hdr_pp, payload, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Headers {
                stream_id: 3,
                end_stream: false,
                end_headers: true,
                priority: Some(PrioritySpec {
                    exclusive: true,
                    dependency: 1,
                    weight: 15,
                }),
                header_block: Bytes::from_static(&[0x82]),
            })
        );

        // Self-dependency (dep == stream_id == 3) -> ProtocolError.
        let hdr_self = FrameHeader {
            length: 6,
            frame_type: frame_type::HEADERS,
            flags: flags::PRIORITY | flags::END_HEADERS,
            stream_id: 3,
        };
        assert_eq!(
            parse_frame(
                hdr_self,
                Bytes::from_static(&[0, 0, 0, 3, 16, 0x82]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Padding overflow after PRIORITY -> ProtocolError.
        let hdr_pad_ovf = FrameHeader {
            length: 6,
            frame_type: frame_type::HEADERS,
            flags: flags::PADDED | flags::PRIORITY,
            stream_id: 3,
        };
        assert_eq!(
            parse_frame(
                hdr_pad_ovf,
                Bytes::from_static(&[1, 0, 0, 0, 1, 16]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Truncated PRIORITY inside HEADERS -> FrameSizeError.
        let hdr_short_prio = FrameHeader {
            length: 4,
            frame_type: frame_type::HEADERS,
            flags: flags::PRIORITY,
            stream_id: 3,
        };
        assert_eq!(
            parse_frame(
                hdr_short_prio,
                Bytes::from_static(&[0, 0, 0, 1]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );
    }

    #[test]
    fn priority_frame_rules() {
        // Valid PRIORITY.
        let hdr = FrameHeader {
            length: 5,
            frame_type: frame_type::PRIORITY,
            flags: 0,
            stream_id: 5,
        };
        assert_eq!(
            parse_frame(
                hdr,
                Bytes::from_static(&[0x80, 0, 0, 3, 42]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Ok(Frame::Priority {
                stream_id: 5,
                priority: PrioritySpec {
                    exclusive: true,
                    dependency: 3,
                    weight: 42,
                },
            })
        );

        // Stream 0 -> Connection ProtocolError.
        let hdr0 = FrameHeader {
            length: 5,
            frame_type: frame_type::PRIORITY,
            flags: 0,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(
                hdr0,
                Bytes::from_static(&[0, 0, 0, 1, 10]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Length != 5 -> Stream FrameSizeError.
        let hdr_len = FrameHeader {
            length: 4,
            frame_type: frame_type::PRIORITY,
            flags: 0,
            stream_id: 5,
        };
        assert_eq!(
            parse_frame(
                hdr_len,
                Bytes::from_static(&[0, 0, 0, 1]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::stream(5, ErrorCode::FrameSizeError))
        );

        // Self-dependency -> Stream ProtocolError.
        assert_eq!(
            parse_frame(
                hdr,
                Bytes::from_static(&[0, 0, 0, 5, 10]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::stream(5, ErrorCode::ProtocolError))
        );
    }

    #[test]
    fn rst_stream_rules() {
        let mut wire = Vec::new();
        write_rst_stream(&mut wire, 9, ErrorCode::Cancel);
        assert_eq!(
            decode_single(&wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::RstStream {
                stream_id: 9,
                error_code: ErrorCode::Cancel,
            })
        );

        // Stream 0 -> ProtocolError.
        let hdr0 = FrameHeader {
            length: 4,
            frame_type: frame_type::RST_STREAM,
            flags: 0,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(
                hdr0,
                Bytes::from_static(&[0, 0, 0, 8]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Wrong length -> FrameSizeError.
        let hdr_bad = FrameHeader {
            length: 3,
            frame_type: frame_type::RST_STREAM,
            flags: 0,
            stream_id: 9,
        };
        assert_eq!(
            parse_frame(
                hdr_bad,
                Bytes::from_static(&[0, 0, 8]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );
    }

    #[test]
    fn settings_frame_rules_and_validation() {
        // Round-trip settings + unknown ID ignored.
        let settings = [
            Setting::HeaderTableSize(4096),
            Setting::EnablePush(false),
            Setting::MaxConcurrentStreams(128),
            Setting::InitialWindowSize(65_535),
            Setting::MaxFrameSize(32_768),
            Setting::MaxHeaderListSize(16_384),
        ];
        let mut wire = Vec::new();
        write_settings(&mut wire, &settings);
        assert_eq!(
            decode_single(&wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Settings {
                ack: false,
                settings: settings.to_vec(),
            })
        );

        // Unknown setting ID (0x9999) ignored cleanly.
        let hdr_unk = FrameHeader {
            length: 6,
            frame_type: frame_type::SETTINGS,
            flags: 0,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(
                hdr_unk,
                Bytes::from_static(&[0x99, 0x99, 0, 0, 0, 1]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Ok(Frame::Settings {
                ack: false,
                settings: Vec::new(),
            })
        );

        // SETTINGS ACK round-trip.
        let mut ack_wire = Vec::new();
        write_settings_ack(&mut ack_wire);
        assert_eq!(
            decode_single(&ack_wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Settings {
                ack: true,
                settings: Vec::new(),
            })
        );

        // Non-zero stream ID -> ProtocolError.
        let hdr_sid = FrameHeader {
            length: 0,
            frame_type: frame_type::SETTINGS,
            flags: 0,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(hdr_sid, Bytes::new(), DEFAULT_MAX_FRAME_SIZE),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // ACK with non-empty payload -> FrameSizeError.
        let hdr_ack_bad = FrameHeader {
            length: 6,
            frame_type: frame_type::SETTINGS,
            flags: flags::ACK,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(
                hdr_ack_bad,
                Bytes::from_static(&[0, 1, 0, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );

        // Payload length not multiple of 6 -> FrameSizeError.
        let hdr_mod = FrameHeader {
            length: 5,
            frame_type: frame_type::SETTINGS,
            flags: 0,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(
                hdr_mod,
                Bytes::from_static(&[0, 1, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );

        // Invalid ENABLE_PUSH = 2 -> ProtocolError.
        let hdr6 = FrameHeader {
            length: 6,
            frame_type: frame_type::SETTINGS,
            flags: 0,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(
                hdr6,
                Bytes::from_static(&[0, 2, 0, 0, 0, 2]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Invalid INITIAL_WINDOW_SIZE = 0x8000_0000 -> FlowControlError.
        assert_eq!(
            parse_frame(
                hdr6,
                Bytes::from_static(&[0, 4, 0x80, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::FlowControlError))
        );

        // Invalid MAX_FRAME_SIZE < 16384 -> ProtocolError.
        assert_eq!(
            parse_frame(
                hdr6,
                Bytes::from_static(&[0, 5, 0, 0, 0x3f, 0xff]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Invalid MAX_FRAME_SIZE > 16777215 -> ProtocolError.
        assert_eq!(
            parse_frame(
                hdr6,
                Bytes::from_static(&[0, 5, 0x01, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Boundary values: INITIAL_WINDOW_SIZE == MAX_WINDOW_SIZE and MAX_FRAME_SIZE min/max accepted.
        let boundary = [
            Setting::InitialWindowSize(MAX_WINDOW_SIZE),
            Setting::MaxFrameSize(DEFAULT_MAX_FRAME_SIZE),
            Setting::MaxFrameSize(MAX_MAX_FRAME_SIZE),
        ];
        let mut bwire = Vec::new();
        write_settings(&mut bwire, &boundary);
        assert_eq!(
            decode_single(&bwire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Settings {
                ack: false,
                settings: boundary.to_vec(),
            })
        );
    }

    #[test]
    fn push_promise_rules() {
        // Valid padded PUSH_PROMISE.
        let hdr = FrameHeader {
            length: 8,
            frame_type: frame_type::PUSH_PROMISE,
            flags: flags::PADDED | flags::END_HEADERS,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(
                hdr,
                Bytes::from_static(&[2, 0x80, 0, 0, 2, 0x82, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Ok(Frame::PushPromise {
                stream_id: 1,
                promised_stream_id: 2,
                end_headers: true,
                header_block: Bytes::from_static(&[0x82]),
            })
        );

        // Stream 0 -> ProtocolError.
        let hdr0 = FrameHeader {
            length: 4,
            frame_type: frame_type::PUSH_PROMISE,
            flags: flags::END_HEADERS,
            stream_id: 0,
        };
        assert_eq!(
            parse_frame(
                hdr0,
                Bytes::from_static(&[0, 0, 0, 2]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Promised stream ID 0 -> ProtocolError.
        let hdr_p0 = FrameHeader {
            length: 4,
            frame_type: frame_type::PUSH_PROMISE,
            flags: flags::END_HEADERS,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(
                hdr_p0,
                Bytes::from_static(&[0, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Padding overflow -> ProtocolError.
        let hdr_pad = FrameHeader {
            length: 5,
            frame_type: frame_type::PUSH_PROMISE,
            flags: flags::PADDED,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(
                hdr_pad,
                Bytes::from_static(&[1, 0, 0, 0, 2]),
                DEFAULT_MAX_FRAME_SIZE
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );
    }

    #[test]
    fn ping_goaway_window_update_continuation_and_unknown_rules() {
        // PING round-trip + invalid stream/length.
        let mut ping_wire = Vec::new();
        write_ping(&mut ping_wire, *b"12345678", true);
        assert_eq!(
            decode_single(&ping_wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Ping {
                ack: true,
                opaque_data: *b"12345678",
            })
        );
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 8,
                    frame_type: frame_type::PING,
                    flags: 0,
                    stream_id: 1,
                },
                Bytes::from_static(b"12345678"),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 7,
                    frame_type: frame_type::PING,
                    flags: 0,
                    stream_id: 0,
                },
                Bytes::from_static(b"1234567"),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );

        // GOAWAY round-trip + invalid stream/length.
        let mut ga_wire = Vec::new();
        write_goaway(&mut ga_wire, 11, ErrorCode::EnhanceYourCalm, b"slow down");
        assert_eq!(
            decode_single(&ga_wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::GoAway {
                last_stream_id: 11,
                error_code: ErrorCode::EnhanceYourCalm,
                debug_data: Bytes::from_static(b"slow down"),
            })
        );
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 8,
                    frame_type: frame_type::GOAWAY,
                    flags: 0,
                    stream_id: 3,
                },
                Bytes::from_static(&[0; 8]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 7,
                    frame_type: frame_type::GOAWAY,
                    flags: 0,
                    stream_id: 0,
                },
                Bytes::from_static(&[0; 7]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );

        // WINDOW_UPDATE round-trip + stream 0 vs stream N zero-increment distinction + bad length.
        let mut wu_wire = Vec::new();
        write_window_update(&mut wu_wire, 5, 65_536);
        assert_eq!(
            decode_single(&wu_wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::WindowUpdate {
                stream_id: 5,
                increment: 65_536,
            })
        );
        // Stream 0 zero increment -> Connection ProtocolError.
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 4,
                    frame_type: frame_type::WINDOW_UPDATE,
                    flags: 0,
                    stream_id: 0,
                },
                Bytes::from_static(&[0x80, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );
        // Non-zero stream zero increment -> Stream ProtocolError.
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 4,
                    frame_type: frame_type::WINDOW_UPDATE,
                    flags: 0,
                    stream_id: 13,
                },
                Bytes::from_static(&[0, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::stream(13, ErrorCode::ProtocolError))
        );
        // Bad length -> Connection FrameSizeError.
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 3,
                    frame_type: frame_type::WINDOW_UPDATE,
                    flags: 0,
                    stream_id: 13,
                },
                Bytes::from_static(&[0, 0, 1]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::connection(ErrorCode::FrameSizeError))
        );

        // CONTINUATION round-trip + stream 0 error.
        let mut cont_wire = Vec::new();
        write_continuation_frame(&mut cont_wire, 7, &[0x84, 0x85], true);
        assert_eq!(
            decode_single(&cont_wire, DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Continuation {
                stream_id: 7,
                end_headers: true,
                header_block: Bytes::from_static(&[0x84, 0x85]),
            })
        );
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 1,
                    frame_type: frame_type::CONTINUATION,
                    flags: flags::END_HEADERS,
                    stream_id: 0,
                },
                Bytes::from_static(&[0x82]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Err(FrameError::connection(ErrorCode::ProtocolError))
        );

        // Multi-frame HEADERS + CONTINUATION sequence helper.
        let mut seq = Vec::new();
        write_headers_sequence(&mut seq, 3, b"abcdefghij", true, 4);
        let h1 = FrameHeader::parse_slice(&seq).unwrap();
        assert_eq!(h1.frame_type, frame_type::HEADERS);
        assert_eq!(h1.length, 4);
        assert_eq!(h1.flags, flags::END_STREAM);
        let off2 = FRAME_HEADER_LEN + 4;
        let h2 = FrameHeader::parse_slice(&seq[off2..]).unwrap();
        assert_eq!(h2.frame_type, frame_type::CONTINUATION);
        assert_eq!(h2.length, 4);
        assert_eq!(h2.flags, 0);
        let off3 = off2 + FRAME_HEADER_LEN + 4;
        let h3 = FrameHeader::parse_slice(&seq[off3..]).unwrap();
        assert_eq!(h3.frame_type, frame_type::CONTINUATION);
        assert_eq!(h3.length, 2);
        assert_eq!(h3.flags, flags::END_HEADERS);

        // Unknown extension frame preserved cleanly when within max_frame_size.
        let unk_hdr = FrameHeader {
            length: 3,
            frame_type: 0x0c,
            flags: 0x05,
            stream_id: 1,
        };
        assert_eq!(
            parse_frame(unk_hdr, Bytes::from_static(b"ext"), DEFAULT_MAX_FRAME_SIZE),
            Ok(Frame::Unknown {
                frame_type: 0x0c,
                flags: 0x05,
                stream_id: 1,
                length: 3,
            })
        );

        // Connection preface constant exact RFC 9113 §3.4 length.
        assert_eq!(CONNECTION_PREFACE.len(), 24);

        // Reserved MSB masked on GOAWAY last_stream_id (empty debug_data) and WINDOW_UPDATE increment.
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 8,
                    frame_type: frame_type::GOAWAY,
                    flags: 0,
                    stream_id: 0,
                },
                Bytes::from_static(&[0x80, 0, 0, 9, 0, 0, 0, 0]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Ok(Frame::GoAway {
                last_stream_id: 9,
                error_code: ErrorCode::NoError,
                debug_data: Bytes::new(),
            })
        );
        assert_eq!(
            parse_frame(
                FrameHeader {
                    length: 4,
                    frame_type: frame_type::WINDOW_UPDATE,
                    flags: 0,
                    stream_id: 1,
                },
                Bytes::from_static(&[0x80, 0, 0, 1]),
                DEFAULT_MAX_FRAME_SIZE,
            ),
            Ok(Frame::WindowUpdate {
                stream_id: 1,
                increment: 1,
            })
        );
    }
}
