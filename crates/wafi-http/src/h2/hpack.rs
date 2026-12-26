//! RFC 7541 HPACK header compression encoder and decoder for HTTP/2.
//!
//! Security & performance properties:
//! - `#![forbid(unsafe_code)]` with zero external HPACK dependencies.
//! - Compile-time 4-bit nibble state-machine Huffman decoder built directly
//!   from the RFC 7541 Appendix B canonical table; strictly rejects EOS (256),
//!   padding > 7 bits, and non-1 padding bits (RFC 7541 §5.2).
//! - Ring-buffer dynamic table (`VecDeque`) with strict RFC 7541 §4.2 size
//!   update validation (only allowed at the start of a header block, never
//!   exceeding `allowed_max_size`).
//! - Immediate HPACK-bomb rejection: tracks RFC 9113 §6.5.2 header list size
//!   (`name.len() + value.len() + 32` per header) during decoding and aborts
//!   with [`HpackError::HeaderListTooLarge`] before unbounded allocation.
//! - Overflow-proof prefix integer decoding (capped at `u32::MAX` and bounded
//!   continuation octets).
//! - Sensitive headers (`authorization`, `cookie`, `proxy-authorization`,
//!   `set-cookie`) are encoded as Never-Indexed (`0x10`) without Huffman
//!   encoding to prevent CRIME/BREACH compression side-channels.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;

use bytes::Bytes;

/// Default HPACK dynamic table maximum size (RFC 9113 §6.5.2 `SETTINGS_HEADER_TABLE_SIZE`).
pub const DEFAULT_HEADER_TABLE_SIZE: usize = 4096;

/// Overhead in octets added to each header field for dynamic table and
/// `SETTINGS_MAX_HEADER_LIST_SIZE` accounting (RFC 7541 §4.1 / RFC 9113 §6.5.2).
pub const HEADER_ENTRY_OVERHEAD: usize = 32;

/// Number of entries in the RFC 7541 Appendix A static table.
pub const STATIC_TABLE_LEN: usize = 61;

/// HPACK decoding error.
///
/// Per RFC 9113 §4.3, HPACK decoding failures are connection-level
/// `COMPRESSION_ERROR`s because the dynamic table state cannot be recovered,
/// except [`HpackError::HeaderListTooLarge`] which enforces
/// `SETTINGS_MAX_HEADER_LIST_SIZE` / HPACK bomb protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpackError {
    /// Header block ended prematurely in the middle of an integer, string, or field.
    UnexpectedEof,
    /// Prefix integer exceeded `u32::MAX` or had an overlong continuation sequence.
    IntegerOverflow,
    /// Referenced index was 0 (where prohibited) or beyond static + dynamic table bounds.
    InvalidIndex,
    /// Malformed Huffman stream (EOS symbol, padding > 7 bits, or non-1 padding bits).
    InvalidHuffman,
    /// Dynamic table size update appeared after a header field or exceeded `allowed_max_size`.
    InvalidTableSizeUpdate,
    /// Decoded header list size (`sum(name.len() + value.len() + 32)`) exceeded configured limit.
    HeaderListTooLarge,
}

impl fmt::Display for HpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of HPACK header block"),
            Self::IntegerOverflow => f.write_str("HPACK integer overflow"),
            Self::InvalidIndex => f.write_str("invalid HPACK table index"),
            Self::InvalidHuffman => f.write_str("invalid HPACK Huffman encoding"),
            Self::InvalidTableSizeUpdate => f.write_str("invalid HPACK dynamic table size update"),
            Self::HeaderListTooLarge => f.write_str("decoded header list exceeds maximum size"),
        }
    }
}

impl std::error::Error for HpackError {}

/// Owned HTTP/2 header field name/value pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderField {
    pub name: Bytes,
    pub value: Bytes,
}

impl HeaderField {
    #[inline]
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    #[inline]
    pub fn from_static(name: &'static [u8], value: &'static [u8]) -> Self {
        Self {
            name: Bytes::from_static(name),
            value: Bytes::from_static(value),
        }
    }

    /// RFC 7541 §4.1 / RFC 9113 §6.5.2 entry size in octets.
    #[inline]
    pub fn hpack_size(&self) -> usize {
        entry_size(self.name.len(), self.value.len())
    }
}

#[inline]
fn entry_size(name_len: usize, value_len: usize) -> usize {
    name_len
        .saturating_add(value_len)
        .saturating_add(HEADER_ENTRY_OVERHEAD)
}

// ---------------------------------------------------------------------------
// RFC 7541 Appendix A: Static Table (1-indexed 1..=61)
// ---------------------------------------------------------------------------

/// Complete 61-entry RFC 7541 Appendix A static table.
/// Entry at slice index `i` corresponds to HPACK index `i + 1`.
pub const STATIC_TABLE: [(&[u8], &[u8]); STATIC_TABLE_LEN] = [
    (b":authority", b""),                   // 1
    (b":method", b"GET"),                   // 2
    (b":method", b"POST"),                  // 3
    (b":path", b"/"),                       // 4
    (b":path", b"/index.html"),             // 5
    (b":scheme", b"http"),                  // 6
    (b":scheme", b"https"),                 // 7
    (b":status", b"200"),                   // 8
    (b":status", b"204"),                   // 9
    (b":status", b"206"),                   // 10
    (b":status", b"304"),                   // 11
    (b":status", b"400"),                   // 12
    (b":status", b"404"),                   // 13
    (b":status", b"500"),                   // 14
    (b"accept-charset", b""),               // 15
    (b"accept-encoding", b"gzip, deflate"), // 16
    (b"accept-language", b""),              // 17
    (b"accept-ranges", b""),                // 18
    (b"accept", b""),                       // 19
    (b"access-control-allow-origin", b""),  // 20
    (b"age", b""),                          // 21
    (b"allow", b""),                        // 22
    (b"authorization", b""),                // 23
    (b"cache-control", b""),                // 24
    (b"content-disposition", b""),          // 25
    (b"content-encoding", b""),             // 26
    (b"content-language", b""),             // 27
    (b"content-length", b""),               // 28
    (b"content-location", b""),             // 29
    (b"content-range", b""),                // 30
    (b"content-type", b""),                 // 31
    (b"cookie", b""),                       // 32
    (b"date", b""),                         // 33
    (b"etag", b""),                         // 34
    (b"expect", b""),                       // 35
    (b"expires", b""),                      // 36
    (b"from", b""),                         // 37
    (b"host", b""),                         // 38
    (b"if-match", b""),                     // 39
    (b"if-modified-since", b""),            // 40
    (b"if-none-match", b""),                // 41
    (b"if-range", b""),                     // 42
    (b"if-unmodified-since", b""),          // 43
    (b"last-modified", b""),                // 44
    (b"link", b""),                         // 45
    (b"location", b""),                     // 46
    (b"max-forwards", b""),                 // 47
    (b"proxy-authenticate", b""),           // 48
    (b"proxy-authorization", b""),          // 49
    (b"range", b""),                        // 50
    (b"referer", b""),                      // 51
    (b"refresh", b""),                      // 52
    (b"retry-after", b""),                  // 53
    (b"server", b""),                       // 54
    (b"set-cookie", b""),                   // 55
    (b"strict-transport-security", b""),    // 56
    (b"transfer-encoding", b""),            // 57
    (b"user-agent", b""),                   // 58
    (b"vary", b""),                         // 59
    (b"via", b""),                          // 60
    (b"www-authenticate", b""),             // 61
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StaticMatch {
    Exact(usize),
    NameOnly(usize),
    None,
}

/// O(1) length-dispatched static table lookup covering all 61 RFC 7541 Appendix A entries.
#[inline]
fn static_lookup(name: &[u8], value: &[u8]) -> StaticMatch {
    #[inline]
    fn empty_val_entry(idx: usize, value: &[u8]) -> StaticMatch {
        if value.is_empty() {
            StaticMatch::Exact(idx)
        } else {
            StaticMatch::NameOnly(idx)
        }
    }

    match name.len() {
        3 => {
            if name == b"age" {
                empty_val_entry(21, value)
            } else if name == b"via" {
                empty_val_entry(60, value)
            } else {
                StaticMatch::None
            }
        }
        4 => match name {
            b"date" => empty_val_entry(33, value),
            b"etag" => empty_val_entry(34, value),
            b"from" => empty_val_entry(37, value),
            b"host" => empty_val_entry(38, value),
            b"link" => empty_val_entry(45, value),
            b"vary" => empty_val_entry(59, value),
            _ => StaticMatch::None,
        },
        5 => match name {
            b":path" => match value {
                b"/" => StaticMatch::Exact(4),
                b"/index.html" => StaticMatch::Exact(5),
                _ => StaticMatch::NameOnly(4),
            },
            b"allow" => empty_val_entry(22, value),
            b"range" => empty_val_entry(50, value),
            _ => StaticMatch::None,
        },
        6 => match name {
            b"accept" => empty_val_entry(19, value),
            b"cookie" => empty_val_entry(32, value),
            b"expect" => empty_val_entry(35, value),
            b"server" => empty_val_entry(54, value),
            _ => StaticMatch::None,
        },
        7 => match name {
            b":status" => match value {
                b"200" => StaticMatch::Exact(8),
                b"204" => StaticMatch::Exact(9),
                b"206" => StaticMatch::Exact(10),
                b"304" => StaticMatch::Exact(11),
                b"400" => StaticMatch::Exact(12),
                b"404" => StaticMatch::Exact(13),
                b"500" => StaticMatch::Exact(14),
                _ => StaticMatch::NameOnly(8),
            },
            b":method" => match value {
                b"GET" => StaticMatch::Exact(2),
                b"POST" => StaticMatch::Exact(3),
                _ => StaticMatch::NameOnly(2),
            },
            b":scheme" => match value {
                b"https" => StaticMatch::Exact(7),
                b"http" => StaticMatch::Exact(6),
                _ => StaticMatch::NameOnly(6),
            },
            b"expires" => empty_val_entry(36, value),
            b"referer" => empty_val_entry(51, value),
            b"refresh" => empty_val_entry(52, value),
            _ => StaticMatch::None,
        },
        8 => match name {
            b"location" => empty_val_entry(46, value),
            b"if-match" => empty_val_entry(39, value),
            b"if-range" => empty_val_entry(42, value),
            _ => StaticMatch::None,
        },
        10 => match name {
            b":authority" => empty_val_entry(1, value),
            b"set-cookie" => empty_val_entry(55, value),
            b"user-agent" => empty_val_entry(58, value),
            _ => StaticMatch::None,
        },
        11 => {
            if name == b"retry-after" {
                empty_val_entry(53, value)
            } else {
                StaticMatch::None
            }
        }
        12 => match name {
            b"content-type" => empty_val_entry(31, value),
            b"max-forwards" => empty_val_entry(47, value),
            _ => StaticMatch::None,
        },
        13 => match name {
            b"cache-control" => empty_val_entry(24, value),
            b"authorization" => empty_val_entry(23, value),
            b"accept-ranges" => empty_val_entry(18, value),
            b"content-range" => empty_val_entry(30, value),
            b"if-none-match" => empty_val_entry(41, value),
            b"last-modified" => empty_val_entry(44, value),
            _ => StaticMatch::None,
        },
        14 => match name {
            b"content-length" => empty_val_entry(28, value),
            b"accept-charset" => empty_val_entry(15, value),
            _ => StaticMatch::None,
        },
        15 => match name {
            b"accept-encoding" => {
                if value == b"gzip, deflate" {
                    StaticMatch::Exact(16)
                } else {
                    StaticMatch::NameOnly(16)
                }
            }
            b"accept-language" => empty_val_entry(17, value),
            _ => StaticMatch::None,
        },
        16 => match name {
            b"content-encoding" => empty_val_entry(26, value),
            b"content-language" => empty_val_entry(27, value),
            b"content-location" => empty_val_entry(29, value),
            b"www-authenticate" => empty_val_entry(61, value),
            _ => StaticMatch::None,
        },
        17 => match name {
            b"if-modified-since" => empty_val_entry(40, value),
            b"transfer-encoding" => empty_val_entry(57, value),
            _ => StaticMatch::None,
        },
        18 => {
            if name == b"proxy-authenticate" {
                empty_val_entry(48, value)
            } else {
                StaticMatch::None
            }
        }
        19 => match name {
            b"content-disposition" => empty_val_entry(25, value),
            b"if-unmodified-since" => empty_val_entry(43, value),
            b"proxy-authorization" => empty_val_entry(49, value),
            _ => StaticMatch::None,
        },
        25 => {
            if name == b"strict-transport-security" {
                empty_val_entry(56, value)
            } else {
                StaticMatch::None
            }
        }
        27 => {
            if name == b"access-control-allow-origin" {
                empty_val_entry(20, value)
            } else {
                StaticMatch::None
            }
        }
        _ => StaticMatch::None,
    }
}

/// Returns true iff `name` carries credentials or session secrets that must
/// never be indexed in HPACK dynamic tables (RFC 7541 §7.1.3 CRIME/BREACH defense).
#[inline]
pub fn is_sensitive_header(name: &[u8]) -> bool {
    match name.len() {
        6 => name.eq_ignore_ascii_case(b"cookie"),
        10 => name.eq_ignore_ascii_case(b"set-cookie"),
        13 => name.eq_ignore_ascii_case(b"authorization"),
        19 => name.eq_ignore_ascii_case(b"proxy-authorization"),
        _ => false,
    }
}

/// Heuristic for headers whose values change per request/response and would
/// only cause dynamic-table churn without improving compression.
#[inline]
fn is_high_cardinality_header(name: &[u8]) -> bool {
    match name.len() {
        4 => name == b"etag" || name == b"date",
        5 => name == b":path",
        8 => name == b"location",
        10 => name == b"request-id",
        11 => name == b"traceparent",
        12 => name == b"x-request-id",
        14 => name == b"content-length",
        16 => name == b"x-correlation-id",
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// RFC 7541 Appendix B: Canonical Huffman Table & Compile-Time 4-Bit DFA
// ---------------------------------------------------------------------------

/// RFC 7541 Appendix B canonical Huffman codes `(lsb_aligned_code, bit_len)`
/// for symbols `0..=255` and EOS (`256`).
pub const HUFFMAN_ENCODE_TABLE: [(u32, u8); 257] = [
    (0x0000_1ff8, 13), // 0
    (0x007f_ffd8, 23), // 1
    (0x0fff_ffe2, 28), // 2
    (0x0fff_ffe3, 28), // 3
    (0x0fff_ffe4, 28), // 4
    (0x0fff_ffe5, 28), // 5
    (0x0fff_ffe6, 28), // 6
    (0x0fff_ffe7, 28), // 7
    (0x0fff_ffe8, 28), // 8
    (0x00ff_ffea, 24), // 9
    (0x3fff_fffc, 30), // 10
    (0x0fff_ffe9, 28), // 11
    (0x0fff_ffea, 28), // 12
    (0x3fff_fffd, 30), // 13
    (0x0fff_ffeb, 28), // 14
    (0x0fff_ffec, 28), // 15
    (0x0fff_ffed, 28), // 16
    (0x0fff_ffee, 28), // 17
    (0x0fff_ffef, 28), // 18
    (0x0fff_fff0, 28), // 19
    (0x0fff_fff1, 28), // 20
    (0x0fff_fff2, 28), // 21
    (0x3fff_fffe, 30), // 22
    (0x0fff_fff3, 28), // 23
    (0x0fff_fff4, 28), // 24
    (0x0fff_fff5, 28), // 25
    (0x0fff_fff6, 28), // 26
    (0x0fff_fff7, 28), // 27
    (0x0fff_fff8, 28), // 28
    (0x0fff_fff9, 28), // 29
    (0x0fff_fffa, 28), // 30
    (0x0fff_fffb, 28), // 31
    (0x0000_0014, 6),  // 32 ' '
    (0x0000_03f8, 10), // 33 '!'
    (0x0000_03f9, 10), // 34 '"'
    (0x0000_0ffa, 12), // 35 '#'
    (0x0000_1ff9, 13), // 36 '$'
    (0x0000_0015, 6),  // 37 '%'
    (0x0000_00f8, 8),  // 38 '&'
    (0x0000_07fa, 11), // 39 '\''
    (0x0000_03fa, 10), // 40 '('
    (0x0000_03fb, 10), // 41 ')'
    (0x0000_00f9, 8),  // 42 '*'
    (0x0000_07fb, 11), // 43 '+'
    (0x0000_00fa, 8),  // 44 ','
    (0x0000_0016, 6),  // 45 '-'
    (0x0000_0017, 6),  // 46 '.'
    (0x0000_0018, 6),  // 47 '/'
    (0x0000_0000, 5),  // 48 '0'
    (0x0000_0001, 5),  // 49 '1'
    (0x0000_0002, 5),  // 50 '2'
    (0x0000_0019, 6),  // 51 '3'
    (0x0000_001a, 6),  // 52 '4'
    (0x0000_001b, 6),  // 53 '5'
    (0x0000_001c, 6),  // 54 '6'
    (0x0000_001d, 6),  // 55 '7'
    (0x0000_001e, 6),  // 56 '8'
    (0x0000_001f, 6),  // 57 '9'
    (0x0000_005c, 7),  // 58 ':'
    (0x0000_00fb, 8),  // 59 ';'
    (0x0000_7ffc, 15), // 60 '<'
    (0x0000_0020, 6),  // 61 '='
    (0x0000_0ffb, 12), // 62 '>'
    (0x0000_03fc, 10), // 63 '?'
    (0x0000_1ffa, 13), // 64 '@'
    (0x0000_0021, 6),  // 65 'A'
    (0x0000_005d, 7),  // 66 'B'
    (0x0000_005e, 7),  // 67 'C'
    (0x0000_005f, 7),  // 68 'D'
    (0x0000_0060, 7),  // 69 'E'
    (0x0000_0061, 7),  // 70 'F'
    (0x0000_0062, 7),  // 71 'G'
    (0x0000_0063, 7),  // 72 'H'
    (0x0000_0064, 7),  // 73 'I'
    (0x0000_0065, 7),  // 74 'J'
    (0x0000_0066, 7),  // 75 'K'
    (0x0000_0067, 7),  // 76 'L'
    (0x0000_0068, 7),  // 77 'M'
    (0x0000_0069, 7),  // 78 'N'
    (0x0000_006a, 7),  // 79 'O'
    (0x0000_006b, 7),  // 80 'P'
    (0x0000_006c, 7),  // 81 'Q'
    (0x0000_006d, 7),  // 82 'R'
    (0x0000_006e, 7),  // 83 'S'
    (0x0000_006f, 7),  // 84 'T'
    (0x0000_0070, 7),  // 85 'U'
    (0x0000_0071, 7),  // 86 'V'
    (0x0000_0072, 7),  // 87 'W'
    (0x0000_00fc, 8),  // 88 'X'
    (0x0000_0073, 7),  // 89 'Y'
    (0x0000_00fd, 8),  // 90 'Z'
    (0x0000_1ffb, 13), // 91 '['
    (0x0007_fff0, 19), // 92 '\\'
    (0x0000_1ffc, 13), // 93 ']'
    (0x0000_3ffc, 14), // 94 '^'
    (0x0000_0022, 6),  // 95 '_'
    (0x0000_7ffd, 15), // 96 '`'
    (0x0000_0003, 5),  // 97 'a'
    (0x0000_0023, 6),  // 98 'b'
    (0x0000_0004, 5),  // 99 'c'
    (0x0000_0024, 6),  // 100 'd'
    (0x0000_0005, 5),  // 101 'e'
    (0x0000_0025, 6),  // 102 'f'
    (0x0000_0026, 6),  // 103 'g'
    (0x0000_0027, 6),  // 104 'h'
    (0x0000_0006, 5),  // 105 'i'
    (0x0000_0074, 7),  // 106 'j'
    (0x0000_0075, 7),  // 107 'k'
    (0x0000_0028, 6),  // 108 'l'
    (0x0000_0029, 6),  // 109 'm'
    (0x0000_002a, 6),  // 110 'n'
    (0x0000_0007, 5),  // 111 'o'
    (0x0000_002b, 6),  // 112 'p'
    (0x0000_0076, 7),  // 113 'q'
    (0x0000_002c, 6),  // 114 'r'
    (0x0000_0008, 5),  // 115 's'
    (0x0000_0009, 5),  // 116 't'
    (0x0000_002d, 6),  // 117 'u'
    (0x0000_0077, 7),  // 118 'v'
    (0x0000_0078, 7),  // 119 'w'
    (0x0000_0079, 7),  // 120 'x'
    (0x0000_007a, 7),  // 121 'y'
    (0x0000_007b, 7),  // 122 'z'
    (0x0000_7ffe, 15), // 123 '{'
    (0x0000_07fc, 11), // 124 '|'
    (0x0000_3ffd, 14), // 125 '}'
    (0x0000_1ffd, 13), // 126 '~'
    (0x0fff_fffc, 28), // 127
    (0x000f_ffe6, 20), // 128
    (0x003f_ffd2, 22), // 129
    (0x000f_ffe7, 20), // 130
    (0x000f_ffe8, 20), // 131
    (0x003f_ffd3, 22), // 132
    (0x003f_ffd4, 22), // 133
    (0x003f_ffd5, 22), // 134
    (0x007f_ffd9, 23), // 135
    (0x003f_ffd6, 22), // 136
    (0x007f_ffda, 23), // 137
    (0x007f_ffdb, 23), // 138
    (0x007f_ffdc, 23), // 139
    (0x007f_ffdd, 23), // 140
    (0x007f_ffde, 23), // 141
    (0x00ff_ffeb, 24), // 142
    (0x007f_ffdf, 23), // 143
    (0x00ff_ffec, 24), // 144
    (0x00ff_ffed, 24), // 145
    (0x003f_ffd7, 22), // 146
    (0x007f_ffe0, 23), // 147
    (0x00ff_ffee, 24), // 148
    (0x007f_ffe1, 23), // 149
    (0x007f_ffe2, 23), // 150
    (0x007f_ffe3, 23), // 151
    (0x007f_ffe4, 23), // 152
    (0x001f_ffdc, 21), // 153
    (0x003f_ffd8, 22), // 154
    (0x007f_ffe5, 23), // 155
    (0x003f_ffd9, 22), // 156
    (0x007f_ffe6, 23), // 157
    (0x007f_ffe7, 23), // 158
    (0x00ff_ffef, 24), // 159
    (0x003f_ffda, 22), // 160
    (0x001f_ffdd, 21), // 161
    (0x000f_ffe9, 20), // 162
    (0x003f_ffdb, 22), // 163
    (0x003f_ffdc, 22), // 164
    (0x007f_ffe8, 23), // 165
    (0x007f_ffe9, 23), // 166
    (0x001f_ffde, 21), // 167
    (0x007f_ffea, 23), // 168
    (0x003f_ffdd, 22), // 169
    (0x003f_ffde, 22), // 170
    (0x00ff_fff0, 24), // 171
    (0x001f_ffdf, 21), // 172
    (0x003f_ffdf, 22), // 173
    (0x007f_ffeb, 23), // 174
    (0x007f_ffec, 23), // 175
    (0x001f_ffe0, 21), // 176
    (0x001f_ffe1, 21), // 177
    (0x003f_ffe0, 22), // 178
    (0x001f_ffe2, 21), // 179
    (0x007f_ffed, 23), // 180
    (0x003f_ffe1, 22), // 181
    (0x007f_ffee, 23), // 182
    (0x007f_ffef, 23), // 183
    (0x000f_ffea, 20), // 184
    (0x003f_ffe2, 22), // 185
    (0x003f_ffe3, 22), // 186
    (0x003f_ffe4, 22), // 187
    (0x007f_fff0, 23), // 188
    (0x003f_ffe5, 22), // 189
    (0x003f_ffe6, 22), // 190
    (0x007f_fff1, 23), // 191
    (0x03ff_ffe0, 26), // 192
    (0x03ff_ffe1, 26), // 193
    (0x000f_ffeb, 20), // 194
    (0x0007_fff1, 19), // 195
    (0x003f_ffe7, 22), // 196
    (0x007f_fff2, 23), // 197
    (0x003f_ffe8, 22), // 198
    (0x01ff_ffec, 25), // 199
    (0x03ff_ffe2, 26), // 200
    (0x03ff_ffe3, 26), // 201
    (0x03ff_ffe4, 26), // 202
    (0x07ff_ffde, 27), // 203
    (0x07ff_ffdf, 27), // 204
    (0x03ff_ffe5, 26), // 205
    (0x00ff_fff1, 24), // 206
    (0x01ff_ffed, 25), // 207
    (0x0007_fff2, 19), // 208
    (0x001f_ffe3, 21), // 209
    (0x03ff_ffe6, 26), // 210
    (0x07ff_ffe0, 27), // 211
    (0x07ff_ffe1, 27), // 212
    (0x03ff_ffe7, 26), // 213
    (0x07ff_ffe2, 27), // 214
    (0x00ff_fff2, 24), // 215
    (0x001f_ffe4, 21), // 216
    (0x001f_ffe5, 21), // 217
    (0x03ff_ffe8, 26), // 218
    (0x03ff_ffe9, 26), // 219
    (0x0fff_fffd, 28), // 220
    (0x07ff_ffe3, 27), // 221
    (0x07ff_ffe4, 27), // 222
    (0x07ff_ffe5, 27), // 223
    (0x000f_ffec, 20), // 224
    (0x00ff_fff3, 24), // 225
    (0x000f_ffed, 20), // 226
    (0x001f_ffe6, 21), // 227
    (0x003f_ffe9, 22), // 228
    (0x001f_ffe7, 21), // 229
    (0x001f_ffe8, 21), // 230
    (0x007f_fff3, 23), // 231
    (0x003f_ffea, 22), // 232
    (0x003f_ffeb, 22), // 233
    (0x01ff_ffee, 25), // 234
    (0x01ff_ffef, 25), // 235
    (0x00ff_fff4, 24), // 236
    (0x00ff_fff5, 24), // 237
    (0x03ff_ffea, 26), // 238
    (0x007f_fff4, 23), // 239
    (0x03ff_ffeb, 26), // 240
    (0x07ff_ffe6, 27), // 241
    (0x03ff_ffec, 26), // 242
    (0x03ff_ffed, 26), // 243
    (0x07ff_ffe7, 27), // 244
    (0x07ff_ffe8, 27), // 245
    (0x07ff_ffe9, 27), // 246
    (0x07ff_ffea, 27), // 247
    (0x07ff_ffeb, 27), // 248
    (0x0fff_fffe, 28), // 249
    (0x07ff_ffec, 27), // 250
    (0x07ff_ffed, 27), // 251
    (0x07ff_ffee, 27), // 252
    (0x07ff_ffef, 27), // 253
    (0x07ff_fff0, 27), // 254
    (0x03ff_ffee, 26), // 255
    (0x3fff_ffff, 30), // 256 EOS
];

const FLAG_EMIT: u8 = 0x01;
const FLAG_ACCEPTED: u8 = 0x02;
const FLAG_FAIL: u8 = 0x04;

/// Packed 4-bit nibble DFA transition entry.
/// Because the shortest RFC 7541 Huffman code is 5 bits, every 4-bit nibble
/// completes at most one symbol.
#[derive(Clone, Copy)]
struct DecodeEntry {
    next_state: u8,
    sym: u8,
    flags: u8,
}

const fn build_huffman_decode_table() -> [[DecodeEntry; 16]; 256] {
    // Full binary tree with 257 leaves has exactly 256 internal nodes (0..=255).
    // Leaf values are encoded as `0x100 + sym` (0x100..=0x200; EOS = 0x200).
    let mut children = [[0u16; 2]; 256];
    let mut next_node: usize = 1;

    let mut sym: usize = 0;
    while sym < 257 {
        let (code, bit_len) = HUFFMAN_ENCODE_TABLE[sym];
        let mut cur: usize = 0;
        let mut shift = bit_len;
        while shift > 0 {
            shift -= 1;
            let bit = ((code >> shift) & 1) as usize;
            if shift == 0 {
                assert!(children[cur][bit] == 0, "duplicate Huffman prefix");
                children[cur][bit] = 0x100 + (sym as u16);
            } else {
                if children[cur][bit] == 0 {
                    assert!(next_node < 256, "unexpected internal node overflow");
                    children[cur][bit] = next_node as u16;
                    next_node += 1;
                }
                let child = children[cur][bit];
                assert!(child < 0x100, "Huffman prefix collision");
                cur = child as usize;
            }
        }
        sym += 1;
    }
    assert!(
        next_node == 256,
        "Huffman tree must have 256 internal nodes"
    );

    // Valid terminal states: root (0 padding bits) and depths 1..=7 along the
    // all-ones EOS prefix spine (RFC 7541 §5.2).
    let mut valid_terminal = [false; 256];
    valid_terminal[0] = true;
    let mut eos_node = 0usize;
    let mut depth = 0usize;
    while depth < 7 {
        let next = children[eos_node][1];
        assert!(next < 0x100, "unexpected short EOS prefix leaf");
        eos_node = next as usize;
        valid_terminal[eos_node] = true;
        depth += 1;
    }

    let empty = DecodeEntry {
        next_state: 0,
        sym: 0,
        flags: 0,
    };
    let mut table = [[empty; 16]; 256];

    let mut state = 0usize;
    while state < 256 {
        let mut nibble = 0usize;
        while nibble < 16 {
            let mut cur = state;
            let mut flags = 0u8;
            let mut emitted_sym = 0u8;

            let mut bit_pos = 4usize;
            while bit_pos > 0 {
                bit_pos -= 1;
                let bit = (nibble >> bit_pos) & 1;
                let next = children[cur][bit];
                if next >= 0x100 {
                    let leaf_sym = next - 0x100;
                    if leaf_sym == 256 {
                        flags = FLAG_FAIL;
                        cur = 0;
                        break;
                    }
                    assert!(
                        (flags & FLAG_EMIT) == 0,
                        "nibble cannot emit more than one symbol"
                    );
                    flags |= FLAG_EMIT;
                    emitted_sym = leaf_sym as u8;
                    cur = 0;
                } else {
                    cur = next as usize;
                }
            }

            if (flags & FLAG_FAIL) == 0 && valid_terminal[cur] {
                flags |= FLAG_ACCEPTED;
            }

            table[state][nibble] = DecodeEntry {
                next_state: cur as u8,
                sym: emitted_sym,
                flags,
            };
            nibble += 1;
        }
        state += 1;
    }

    table
}

const HUFFMAN_DECODE_TABLE: [[DecodeEntry; 16]; 256] = build_huffman_decode_table();

/// Returns the exact byte length of `input` when encoded with the RFC 7541
/// Appendix B Huffman code.
#[inline]
pub fn huffman_encoded_len(input: &[u8]) -> usize {
    let mut bits: usize = 0;
    for &b in input {
        bits += HUFFMAN_ENCODE_TABLE[b as usize].1 as usize;
    }
    bits.div_ceil(8)
}

/// Appends the RFC 7541 §5.2 / Appendix B Huffman encoding of `input` to `dst`.
pub fn huffman_encode(input: &[u8], dst: &mut Vec<u8>) {
    if input.is_empty() {
        return;
    }
    dst.reserve(input.len());
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;

    for &b in input {
        let (code, len) = HUFFMAN_ENCODE_TABLE[b as usize];
        let len_u32 = len as u32;
        acc = (acc << len_u32) | (code as u64);
        bits += len_u32;
        while bits >= 8 {
            bits -= 8;
            dst.push((acc >> bits) as u8);
        }
    }

    if bits > 0 {
        let pad_bits = 8 - bits;
        let pad_mask = (1u8 << pad_bits) - 1;
        dst.push(((acc as u8) << pad_bits) | pad_mask);
    }
}

/// Decodes an RFC 7541 §5.2 Huffman-encoded byte slice into `out`.
///
/// Strictly rejects:
/// - EOS symbol (`256`) anywhere in the stream
/// - Padding longer than 7 bits
/// - Any `0` bit in trailing padding
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
    huffman_decode_bounded(input, usize::MAX, out)
}

/// Bounded Huffman decode that fails immediately with [`HpackError::HeaderListTooLarge`]
/// if the decoded output would exceed `max_out_len` bytes.
fn huffman_decode_bounded(
    input: &[u8],
    max_out_len: usize,
    out: &mut Vec<u8>,
) -> Result<(), HpackError> {
    // Even in the worst case (30-bit symbols), every 4 bytes yields at least 1 byte;
    // cap pre-reservation to avoid attacker-controlled allocations.
    let est = input
        .len()
        .saturating_add(input.len() >> 1)
        .min(max_out_len)
        .min(4096);
    out.reserve(est);

    let start_len = out.len();
    let mut state: usize = 0;
    let mut accepted = true;

    for &byte in input {
        let hi = HUFFMAN_DECODE_TABLE[state][(byte >> 4) as usize];
        if (hi.flags & FLAG_FAIL) != 0 {
            return Err(HpackError::InvalidHuffman);
        }
        if (hi.flags & FLAG_EMIT) != 0 {
            if out.len() - start_len >= max_out_len {
                return Err(HpackError::HeaderListTooLarge);
            }
            out.push(hi.sym);
        }
        state = hi.next_state as usize;

        let lo = HUFFMAN_DECODE_TABLE[state][(byte & 0x0f) as usize];
        if (lo.flags & FLAG_FAIL) != 0 {
            return Err(HpackError::InvalidHuffman);
        }
        if (lo.flags & FLAG_EMIT) != 0 {
            if out.len() - start_len >= max_out_len {
                return Err(HpackError::HeaderListTooLarge);
            }
            out.push(lo.sym);
        }
        state = lo.next_state as usize;
        accepted = (lo.flags & FLAG_ACCEPTED) != 0;
    }

    if !accepted {
        return Err(HpackError::InvalidHuffman);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// RFC 7541 §5.1: Prefix Integer Codec
// ---------------------------------------------------------------------------

/// Encodes an unsigned integer with an `N`-bit prefix (`1 <= prefix_bits <= 8`)
/// OR-ed with `prefix_pattern` in the top `8 - prefix_bits` bits.
#[inline]
fn encode_int(dst: &mut Vec<u8>, prefix_bits: u8, prefix_pattern: u8, value: usize) {
    let mask = (1usize << prefix_bits) - 1;
    if value < mask {
        dst.push(prefix_pattern | (value as u8));
        return;
    }
    dst.push(prefix_pattern | (mask as u8));
    let mut rem = value - mask;
    while rem >= 128 {
        dst.push(((rem & 0x7f) as u8) | 0x80);
        rem >>= 7;
    }
    dst.push(rem as u8);
}

/// Decodes an RFC 7541 §5.1 prefix integer (`1 <= prefix_bits <= 8`), rejecting
/// truncation, overlong continuations, and overflow past `u32::MAX`.
#[inline]
fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, HpackError> {
    if *pos >= buf.len() {
        return Err(HpackError::UnexpectedEof);
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let first = buf[*pos] & mask;
    *pos += 1;
    if first < mask {
        return Ok(first as usize);
    }

    let mut val: u64 = first as u64;
    let mut shift: u32 = 0;
    loop {
        if *pos >= buf.len() {
            return Err(HpackError::UnexpectedEof);
        }
        let b = buf[*pos];
        *pos += 1;

        if shift >= 28 {
            if (b & 0x80) != 0 {
                return Err(HpackError::IntegerOverflow);
            }
            let chunk = ((b & 0x7f) as u64)
                .checked_shl(shift)
                .ok_or(HpackError::IntegerOverflow)?;
            val = val.checked_add(chunk).ok_or(HpackError::IntegerOverflow)?;
            if val > u32::MAX as u64 {
                return Err(HpackError::IntegerOverflow);
            }
            return Ok(val as usize);
        }

        let chunk = ((b & 0x7f) as u64) << shift;
        val = val.checked_add(chunk).ok_or(HpackError::IntegerOverflow)?;
        if val > u32::MAX as u64 {
            return Err(HpackError::IntegerOverflow);
        }
        if (b & 0x80) == 0 {
            return Ok(val as usize);
        }
        shift += 7;
    }
}

// ---------------------------------------------------------------------------
// RFC 7541 §4: Ring-Buffer Dynamic Table
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct DynamicTable {
    entries: VecDeque<(Bytes, Bytes)>,
    current_size: usize,
    max_size: usize,
}

impl DynamicTable {
    fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            current_size: 0,
            max_size,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn current_size(&self) -> usize {
        self.current_size
    }

    #[inline]
    fn max_size(&self) -> usize {
        self.max_size
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<&(Bytes, Bytes)> {
        self.entries.get(idx)
    }

    /// Updates effective maximum size and evicts oldest entries until within limit (RFC 7541 §4.3).
    fn set_max_size(&mut self, new_max: usize) {
        self.max_size = new_max;
        self.evict_to(new_max);
    }

    /// Inserts `(name, value)` at the front of the dynamic table per RFC 7541 §4.4.
    /// Attempting to insert an entry larger than `max_size` empties the table cleanly.
    fn insert(&mut self, name: Bytes, value: Bytes) {
        let size = entry_size(name.len(), value.len());
        if size > self.max_size {
            self.entries.clear();
            self.current_size = 0;
            return;
        }
        self.evict_to(self.max_size - size);
        self.entries.push_front((name, value));
        self.current_size += size;
    }

    #[inline]
    fn evict_to(&mut self, target_size: usize) {
        while self.current_size > target_size {
            if let Some((n, v)) = self.entries.pop_back() {
                self.current_size -= entry_size(n.len(), v.len());
            } else {
                self.current_size = 0;
                break;
            }
        }
    }

    /// Searches for an exact `(name, value)` match, or else the first name-only match.
    /// Returns `(is_exact, hpack_index)` where `hpack_index >= STATIC_TABLE_LEN + 1`.
    fn lookup(&self, name: &[u8], value: &[u8]) -> Option<(bool, usize)> {
        let mut name_match: Option<usize> = None;
        for (i, (n, v)) in self.entries.iter().enumerate() {
            if n.as_ref() == name {
                if v.as_ref() == value {
                    return Some((true, STATIC_TABLE_LEN + 1 + i));
                }
                if name_match.is_none() {
                    name_match = Some(STATIC_TABLE_LEN + 1 + i);
                }
            }
        }
        name_match.map(|idx| (false, idx))
    }
}

// ---------------------------------------------------------------------------
// HPACK Decoder
// ---------------------------------------------------------------------------

/// Stateful RFC 7541 HPACK decoder.
#[derive(Clone, Debug)]
pub struct Decoder {
    table: DynamicTable,
    allowed_max_size: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    /// Creates a decoder with the RFC 9113 default 4096-byte dynamic table limit.
    pub fn new() -> Self {
        Self::with_max_size(DEFAULT_HEADER_TABLE_SIZE)
    }

    /// Creates a decoder with a custom initial `SETTINGS_HEADER_TABLE_SIZE`.
    pub fn with_max_size(max_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_size),
            allowed_max_size: max_size,
        }
    }

    /// Updates the maximum dynamic table size allowed by local `SETTINGS_HEADER_TABLE_SIZE`.
    /// If the current effective table size exceeds `new_allowed`, it is shrunk immediately.
    pub fn set_allowed_max_size(&mut self, new_allowed: usize) {
        self.allowed_max_size = new_allowed;
        if self.table.max_size() > new_allowed {
            self.table.set_max_size(new_allowed);
        }
    }

    #[inline]
    pub fn allowed_max_size(&self) -> usize {
        self.allowed_max_size
    }

    #[inline]
    pub fn max_size(&self) -> usize {
        self.table.max_size()
    }

    #[inline]
    pub fn dynamic_table_size(&self) -> usize {
        self.table.current_size()
    }

    #[inline]
    pub fn dynamic_table_len(&self) -> usize {
        self.table.len()
    }

    /// Returns dynamic table entry at 0-based offset `idx` (0 = newest), useful for tests/diagnostics.
    #[inline]
    pub fn dynamic_entry(&self, idx: usize) -> Option<(&[u8], &[u8])> {
        self.table.get(idx).map(|(n, v)| (n.as_ref(), v.as_ref()))
    }

    /// Decodes an HPACK header block, appending `(name, value)` pairs into `out`.
    ///
    /// Enforces:
    /// - RFC 7541 §4.2 dynamic table size updates only at the start of `block`
    ///   and bounded by `allowed_max_size`.
    /// - RFC 7541 §5.1 overflow-proof integer decoding.
    /// - RFC 7541 §5.2 strict Huffman validation.
    /// - RFC 9113 §6.5.2 `max_header_list_size` accounting (`name.len() + value.len() + 32`
    ///   per header), aborting immediately with [`HpackError::HeaderListTooLarge`]
    ///   to stop HPACK bombs before unbounded allocation.
    pub fn decode(
        &mut self,
        block: &[u8],
        max_header_list_size: usize,
        out: &mut Vec<(Bytes, Bytes)>,
    ) -> Result<(), HpackError> {
        self.decode_with(block, max_header_list_size, |name, value| {
            out.push((name, value));
        })
    }

    /// Decodes an HPACK header block into [`HeaderField`] entries.
    pub fn decode_fields(
        &mut self,
        block: &[u8],
        max_header_list_size: usize,
        out: &mut Vec<HeaderField>,
    ) -> Result<(), HpackError> {
        self.decode_with(block, max_header_list_size, |name, value| {
            out.push(HeaderField { name, value });
        })
    }

    /// Core streaming HPACK decoder invoking `on_header` for each decoded field.
    pub fn decode_with<F>(
        &mut self,
        block: &[u8],
        max_header_list_size: usize,
        mut on_header: F,
    ) -> Result<(), HpackError>
    where
        F: FnMut(Bytes, Bytes),
    {
        let mut pos = 0usize;
        let mut allow_size_update = true;
        let mut header_list_size = 0usize;
        let mut huff_scratch: Vec<u8> = Vec::new();

        while pos < block.len() {
            let b = block[pos];

            if (b & 0x80) != 0 {
                // 6.1. Indexed Header Field Representation: 1xxxxxxx (7-bit prefix)
                allow_size_update = false;
                let idx = decode_int(block, &mut pos, 7)?;
                let (name, value) = self.lookup_index(idx)?;
                let sz = entry_size(name.len(), value.len());
                header_list_size = header_list_size.saturating_add(sz);
                if header_list_size > max_header_list_size {
                    return Err(HpackError::HeaderListTooLarge);
                }
                on_header(name, value);
            } else if (b & 0x40) != 0 {
                // 6.2.1. Literal Header Field with Incremental Indexing: 01xxxxxx (6-bit prefix)
                allow_size_update = false;
                let (name, value) = self.decode_literal(
                    block,
                    &mut pos,
                    6,
                    max_header_list_size,
                    &mut header_list_size,
                    &mut huff_scratch,
                )?;
                self.table.insert(name.clone(), value.clone());
                on_header(name, value);
            } else if (b & 0x20) != 0 {
                // 6.3. Dynamic Table Size Update: 001xxxxx (5-bit prefix)
                if !allow_size_update {
                    return Err(HpackError::InvalidTableSizeUpdate);
                }
                let new_size = decode_int(block, &mut pos, 5)?;
                if new_size > self.allowed_max_size {
                    return Err(HpackError::InvalidTableSizeUpdate);
                }
                self.table.set_max_size(new_size);
            } else {
                // 6.2.2. Literal without Indexing (0000xxxx) or
                // 6.2.3. Literal Never Indexed (0001xxxx) — both use 4-bit prefix.
                allow_size_update = false;
                let (name, value) = self.decode_literal(
                    block,
                    &mut pos,
                    4,
                    max_header_list_size,
                    &mut header_list_size,
                    &mut huff_scratch,
                )?;
                on_header(name, value);
            }
        }

        Ok(())
    }

    #[inline]
    fn lookup_index(&self, idx: usize) -> Result<(Bytes, Bytes), HpackError> {
        if idx == 0 {
            return Err(HpackError::InvalidIndex);
        }
        if idx <= STATIC_TABLE_LEN {
            let (n, v) = STATIC_TABLE[idx - 1];
            return Ok((Bytes::from_static(n), Bytes::from_static(v)));
        }
        let dyn_idx = idx - STATIC_TABLE_LEN - 1;
        if let Some((n, v)) = self.table.get(dyn_idx) {
            return Ok((n.clone(), v.clone()));
        }
        Err(HpackError::InvalidIndex)
    }

    #[inline]
    fn lookup_name(&self, idx: usize) -> Result<Bytes, HpackError> {
        if idx == 0 {
            return Err(HpackError::InvalidIndex);
        }
        if idx <= STATIC_TABLE_LEN {
            return Ok(Bytes::from_static(STATIC_TABLE[idx - 1].0));
        }
        let dyn_idx = idx - STATIC_TABLE_LEN - 1;
        if let Some((n, _)) = self.table.get(dyn_idx) {
            return Ok(n.clone());
        }
        Err(HpackError::InvalidIndex)
    }

    fn decode_literal(
        &self,
        block: &[u8],
        pos: &mut usize,
        prefix_bits: u8,
        max_header_list_size: usize,
        header_list_size: &mut usize,
        huff_scratch: &mut Vec<u8>,
    ) -> Result<(Bytes, Bytes), HpackError> {
        let name_idx = decode_int(block, pos, prefix_bits)?;

        // Check overhead budget upfront before allocating name/value.
        let base_size = header_list_size.saturating_add(HEADER_ENTRY_OVERHEAD);
        if base_size > max_header_list_size {
            return Err(HpackError::HeaderListTooLarge);
        }
        let max_name_len = max_header_list_size - base_size;

        let name = if name_idx == 0 {
            decode_string(block, pos, max_name_len, huff_scratch)?
        } else {
            let n = self.lookup_name(name_idx)?;
            if n.len() > max_name_len {
                return Err(HpackError::HeaderListTooLarge);
            }
            n
        };

        let after_name = base_size.saturating_add(name.len());
        let max_value_len = max_header_list_size - after_name;
        let value = decode_string(block, pos, max_value_len, huff_scratch)?;

        *header_list_size = after_name.saturating_add(value.len());
        Ok((name, value))
    }
}

/// Decodes an RFC 7541 §5.2 string literal with bounded output length.
fn decode_string(
    block: &[u8],
    pos: &mut usize,
    max_decoded_len: usize,
    huff_scratch: &mut Vec<u8>,
) -> Result<Bytes, HpackError> {
    if *pos >= block.len() {
        return Err(HpackError::UnexpectedEof);
    }
    let is_huffman = (block[*pos] & 0x80) != 0;
    let encoded_len = decode_int(block, pos, 7)?;
    let remaining = block.len().saturating_sub(*pos);
    if encoded_len > remaining {
        return Err(HpackError::UnexpectedEof);
    }
    let raw = &block[*pos..*pos + encoded_len];
    *pos += encoded_len;

    if !is_huffman {
        if encoded_len > max_decoded_len {
            return Err(HpackError::HeaderListTooLarge);
        }
        return Ok(Bytes::copy_from_slice(raw));
    }

    huff_scratch.clear();
    huffman_decode_bounded(raw, max_decoded_len, huff_scratch)?;
    Ok(Bytes::copy_from_slice(huff_scratch))
}

// ---------------------------------------------------------------------------
// HPACK Encoder
// ---------------------------------------------------------------------------

/// Stateful RFC 7541 HPACK encoder with O(1) static-table lookup, dynamic-table
/// reuse, optional Huffman encoding, and automatic CRIME/BREACH protection for
/// sensitive headers.
#[derive(Clone, Debug)]
pub struct Encoder {
    table: DynamicTable,
    use_huffman: bool,
    /// Pending RFC 7541 §4.2 table size update `(min_size, target_size)` to emit
    /// at the beginning of the next header block.
    pending_size_update: Option<(usize, usize)>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    /// Creates an encoder with the default 4096-byte dynamic table and Huffman enabled.
    pub fn new() -> Self {
        Self::with_max_size(DEFAULT_HEADER_TABLE_SIZE)
    }

    /// Creates an encoder with a custom initial dynamic table maximum size.
    pub fn with_max_size(max_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_size),
            use_huffman: true,
            pending_size_update: None,
        }
    }

    /// Enables or disables automatic Huffman coding (used only when shorter than raw).
    #[inline]
    pub fn set_use_huffman(&mut self, use_huffman: bool) {
        self.use_huffman = use_huffman;
    }

    #[inline]
    pub fn max_size(&self) -> usize {
        self.table.max_size()
    }

    #[inline]
    pub fn dynamic_table_size(&self) -> usize {
        self.table.current_size()
    }

    #[inline]
    pub fn dynamic_table_len(&self) -> usize {
        self.table.len()
    }

    /// Schedules an RFC 7541 §4.2 dynamic table size update (e.g., after receiving
    /// peer `SETTINGS_HEADER_TABLE_SIZE`). Emitted automatically at the start of
    /// the next encoded header block.
    pub fn update_max_size(&mut self, new_max: usize) {
        self.pending_size_update = Some(match self.pending_size_update {
            Some((min_s, _)) => (min_s.min(new_max), new_max),
            None => (new_max, new_max),
        });
    }

    /// Emits any pending dynamic table size update(s) at the start of a header block.
    #[inline]
    pub fn flush_table_size_updates(&mut self, dst: &mut Vec<u8>) {
        if let Some((min_s, target_s)) = self.pending_size_update.take() {
            if min_s < target_s {
                encode_int(dst, 5, 0x20, min_s);
                self.table.set_max_size(min_s);
            }
            encode_int(dst, 5, 0x20, target_s);
            self.table.set_max_size(target_s);
        }
    }

    /// Encodes a slice of [`HeaderField`]s as a complete HPACK header block.
    pub fn encode_fields(&mut self, headers: &[HeaderField], dst: &mut Vec<u8>) {
        self.flush_table_size_updates(dst);
        for h in headers {
            self.encode_header(&h.name, &h.value, dst);
        }
    }

    /// Encodes an iterator of `(name, value)` byte slices as a complete HPACK header block.
    pub fn encode<'a, I>(&mut self, headers: I, dst: &mut Vec<u8>)
    where
        I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
    {
        self.flush_table_size_updates(dst);
        for (name, value) in headers {
            self.encode_header(name, value, dst);
        }
    }

    /// Fast path for encoding an HTTP/2 `:status` pseudo-header.
    #[inline]
    pub fn encode_response_status(&mut self, status: u16, dst: &mut Vec<u8>) {
        self.flush_table_size_updates(dst);
        let static_idx = match status {
            200 => Some(8),
            204 => Some(9),
            206 => Some(10),
            304 => Some(11),
            400 => Some(12),
            404 => Some(13),
            500 => Some(14),
            _ => None,
        };
        if let Some(idx) = static_idx {
            dst.push(0x80 | (idx as u8));
            return;
        }
        let d0 = b'0' + ((status / 100) % 10) as u8;
        let d1 = b'0' + ((status / 10) % 10) as u8;
        let d2 = b'0' + (status % 10) as u8;
        let buf = [d0, d1, d2];
        // Literal without indexing, static name index 8 (`:status`).
        dst.push(0x08);
        self.encode_string(&buf, dst, self.use_huffman);
    }

    /// Encodes a single header field using the optimal safe representation:
    /// - Sensitive headers (`authorization`, `cookie`, `proxy-authorization`,
    ///   `set-cookie`) ALWAYS use Never-Indexed (`0x10`) with raw values.
    /// - Static exact match -> Indexed (`0x80`).
    /// - Dynamic exact match -> Indexed (`0x80`).
    /// - Reusable non-sensitive headers that fit in the dynamic table ->
    ///   Incremental Indexing (`0x40`).
    /// - High-cardinality headers -> Without Indexing (`0x00`).
    pub fn encode_header(&mut self, name: &[u8], value: &[u8], dst: &mut Vec<u8>) {
        self.flush_table_size_updates(dst);

        if is_sensitive_header(name) {
            self.encode_header_never_indexed_inner(name, value, dst);
            return;
        }

        let static_match = static_lookup(name, value);
        if let StaticMatch::Exact(idx) = static_match {
            encode_int(dst, 7, 0x80, idx);
            return;
        }

        let dyn_match = self.table.lookup(name, value);
        if let Some((true, idx)) = dyn_match {
            encode_int(dst, 7, 0x80, idx);
            return;
        }

        let name_idx = match static_match {
            StaticMatch::NameOnly(idx) => Some(idx),
            _ => dyn_match.map(|(_, idx)| idx),
        };

        let sz = entry_size(name.len(), value.len());
        let should_index = self.table.max_size() > 0
            && !is_high_cardinality_header(name)
            && sz <= self.table.max_size() / 2;

        if should_index {
            self.encode_literal_indexed_inner(name_idx, name, value, dst);
            self.table
                .insert(Bytes::copy_from_slice(name), Bytes::copy_from_slice(value));
        } else {
            self.encode_literal_inner(0x00, 4, name_idx, name, value, dst, self.use_huffman);
        }
    }

    /// Explicitly encodes a header using Literal Header Field Never Indexed (`0x10`)
    /// without Huffman coding on the value.
    pub fn encode_header_never_indexed(&mut self, name: &[u8], value: &[u8], dst: &mut Vec<u8>) {
        self.flush_table_size_updates(dst);
        self.encode_header_never_indexed_inner(name, value, dst);
    }

    /// Explicitly encodes a header using Literal Header Field without Indexing (`0x00`).
    pub fn encode_header_without_indexing(&mut self, name: &[u8], value: &[u8], dst: &mut Vec<u8>) {
        self.flush_table_size_updates(dst);
        let name_idx = self.find_name_index(name);
        self.encode_literal_inner(0x00, 4, name_idx, name, value, dst, self.use_huffman);
    }

    fn encode_header_never_indexed_inner(&self, name: &[u8], value: &[u8], dst: &mut Vec<u8>) {
        // Static-only name lookup avoids probing dynamic table for sensitive headers.
        let name_idx = match static_lookup(name, value) {
            StaticMatch::Exact(idx) | StaticMatch::NameOnly(idx) => Some(idx),
            StaticMatch::None => None,
        };
        // Never apply Huffman to sensitive values to avoid length-oracle leakage.
        self.encode_literal_inner(0x10, 4, name_idx, name, value, dst, false);
    }

    fn encode_literal_indexed_inner(
        &self,
        name_idx: Option<usize>,
        name: &[u8],
        value: &[u8],
        dst: &mut Vec<u8>,
    ) {
        self.encode_literal_inner(0x40, 6, name_idx, name, value, dst, self.use_huffman);
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_literal_inner(
        &self,
        prefix_pattern: u8,
        prefix_bits: u8,
        name_idx: Option<usize>,
        name: &[u8],
        value: &[u8],
        dst: &mut Vec<u8>,
        allow_huffman_val: bool,
    ) {
        if let Some(idx) = name_idx {
            encode_int(dst, prefix_bits, prefix_pattern, idx);
        } else {
            dst.push(prefix_pattern);
            self.encode_string(name, dst, self.use_huffman);
        }
        self.encode_string(value, dst, allow_huffman_val);
    }

    fn find_name_index(&self, name: &[u8]) -> Option<usize> {
        match static_lookup(name, b"") {
            StaticMatch::Exact(idx) | StaticMatch::NameOnly(idx) => Some(idx),
            StaticMatch::None => self.table.lookup(name, b"").map(|(_, idx)| idx),
        }
    }

    #[inline]
    fn encode_string(&self, s: &[u8], dst: &mut Vec<u8>, allow_huffman: bool) {
        if allow_huffman && !s.is_empty() {
            let hlen = huffman_encoded_len(s);
            if hlen < s.len() {
                encode_int(dst, 7, 0x80, hlen);
                huffman_encode(s, dst);
                return;
            }
        }
        encode_int(dst, 7, 0x00, s.len());
        dst.extend_from_slice(s);
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(bytes.len() % 2, 0, "odd hex length");
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                let hi = hex_nibble(c[0]);
                let lo = hex_nibble(c[1]);
                (hi << 4) | lo
            })
            .collect()
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex char: {}", b as char),
        }
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(Bytes, Bytes)> {
        list.iter()
            .map(|(k, v)| {
                (
                    Bytes::copy_from_slice(k.as_bytes()),
                    Bytes::copy_from_slice(v.as_bytes()),
                )
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Table mathematical invariants
    // -----------------------------------------------------------------------

    #[test]
    fn huffman_table_is_exact_complete_canonical_prefix_code() {
        // 1. Kraft inequality equals 1.0 (sum(2^(30 - len)) == 2^30).
        let kraft_sum: u64 = HUFFMAN_ENCODE_TABLE
            .iter()
            .map(|&(_, len)| 1u64 << (30 - len))
            .sum();
        assert_eq!(kraft_sum, 1u64 << 30);

        // 2. Canonical Huffman property: sorting by (len, sym) reconstructs every code exactly.
        let mut syms: Vec<(u8, usize, u32)> = HUFFMAN_ENCODE_TABLE
            .iter()
            .enumerate()
            .map(|(sym, &(code, len))| (len, sym, code))
            .collect();
        syms.sort_by_key(|&(len, sym, _)| (len, sym));

        let mut expected_code: u32 = 0;
        let mut prev_len: u8 = syms[0].0;
        for (idx, &(len, sym, actual_code)) in syms.iter().enumerate() {
            if idx > 0 {
                expected_code = (expected_code + 1) << (len - prev_len);
            }
            assert_eq!(
                actual_code, expected_code,
                "canonical mismatch at sym={sym} len={len}: got {actual_code:#x}, expected {expected_code:#x}"
            );
            prev_len = len;
        }
        // Last symbol must be EOS (256) with 30 ones.
        assert_eq!(syms.last().copied(), Some((30, 256, 0x3fff_ffff)));
    }

    #[test]
    fn static_table_lookup_matches_all_61_entries() {
        for (i, &(name, value)) in STATIC_TABLE.iter().enumerate() {
            assert_eq!(
                static_lookup(name, value),
                StaticMatch::Exact(i + 1),
                "exact mismatch at static index {}",
                i + 1
            );
            match static_lookup(name, b"__non_matching_value__") {
                StaticMatch::NameOnly(idx) => {
                    assert_eq!(STATIC_TABLE[idx - 1].0, name);
                }
                other => panic!("expected NameOnly for {}, got {:?}", i + 1, other),
            }
        }
        assert_eq!(static_lookup(b"x-unknown", b"val"), StaticMatch::None);
    }

    // -----------------------------------------------------------------------
    // Huffman round-trip and RFC 7541 §5.2 strictness
    // -----------------------------------------------------------------------

    #[test]
    fn huffman_round_trip_all_256_bytes_and_combinations() {
        // Every individual byte 0..=255.
        for b in 0u8..=255 {
            let input = [b];
            let mut enc = Vec::new();
            huffman_encode(&input, &mut enc);
            assert_eq!(enc.len(), huffman_encoded_len(&input));
            let mut dec = Vec::new();
            huffman_decode(&enc, &mut dec).unwrap_or_else(|e| panic!("byte {b} failed: {e}"));
            assert_eq!(dec, input, "mismatch for byte {b}");
        }

        // All 256 bytes concatenated.
        let all: Vec<u8> = (0u8..=255).collect();
        let mut enc = Vec::new();
        huffman_encode(&all, &mut enc);
        assert_eq!(enc.len(), huffman_encoded_len(&all));
        let mut dec = Vec::new();
        huffman_decode(&enc, &mut dec).unwrap();
        assert_eq!(dec, all);

        // Empty input.
        let mut empty_enc = Vec::new();
        huffman_encode(b"", &mut empty_enc);
        assert!(empty_enc.is_empty());
        let mut empty_dec = Vec::new();
        huffman_decode(b"", &mut empty_dec).unwrap();
        assert!(empty_dec.is_empty());

        // Pairs of bytes to test all bit-boundary alignments.
        let sample = b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 \x00\x7f\x80\xff";
        for end in 0..=sample.len() {
            let slice = &sample[..end];
            let mut e = Vec::new();
            huffman_encode(slice, &mut e);
            assert_eq!(e.len(), huffman_encoded_len(slice));
            let mut d = Vec::new();
            huffman_decode(&e, &mut d).unwrap();
            assert_eq!(d.as_slice(), slice);
        }
    }

    #[test]
    fn huffman_rejects_eos_long_padding_and_zero_padding_bits() {
        let mut out = Vec::new();

        // 1. EOS symbol (30 one-bits) padded with 00 or 11.
        assert_eq!(
            huffman_decode(&[0xff, 0xff, 0xff, 0xfc], &mut out),
            Err(HpackError::InvalidHuffman)
        );
        out.clear();
        assert_eq!(
            huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut out),
            Err(HpackError::InvalidHuffman)
        );

        // EOS after a valid symbol ('0' = 00000, followed by 30 ones, then 5 ones padding -> 5 bytes).
        // Bits: 00000_111 | 11111111 | 11111111 | 11111111 | 11111111 (5 + 35 = 40 bits; contains 30 ones!).
        out.clear();
        assert_eq!(
            huffman_decode(&[0x07, 0xff, 0xff, 0xff, 0xff], &mut out),
            Err(HpackError::InvalidHuffman)
        );

        // 2. Padding > 7 bits: single 0xff byte (8 bits of 1s).
        out.clear();
        assert_eq!(
            huffman_decode(&[0xff], &mut out),
            Err(HpackError::InvalidHuffman)
        );

        // Valid "302" (0x64, 0x02) ends on byte boundary; appending 0xff adds 8 padding bits.
        out.clear();
        assert_eq!(
            huffman_decode(&[0x64, 0x02, 0xff], &mut out),
            Err(HpackError::InvalidHuffman)
        );

        // Valid "307" (0x64, 0x0e, 0xff) has 7 padding bits; appending 0xff makes 15 padding bits.
        out.clear();
        assert_eq!(
            huffman_decode(&[0x64, 0x0e, 0xff, 0xff], &mut out),
            Err(HpackError::InvalidHuffman)
        );

        // 3. Non-1 bit in padding:
        // "307" is 0x64, 0x0e, 0xff (1 bit of '7' + 7 bits of 1s). Flipping LSB -> 0xfe.
        out.clear();
        assert_eq!(
            huffman_decode(&[0x64, 0x0e, 0xfe], &mut out),
            Err(HpackError::InvalidHuffman)
        );

        // '0' (00000) + 3 padding bits should be 0b00000_111 = 0x07.
        // Using 0b00000_110 = 0x06 or 0b00000_000 = 0x00 must be rejected.
        out.clear();
        huffman_decode(&[0x07], &mut out).unwrap();
        assert_eq!(out, b"0");

        for bad_pad in [0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06] {
            out.clear();
            assert_eq!(
                huffman_decode(&[bad_pad], &mut out),
                Err(HpackError::InvalidHuffman),
                "bad_pad {bad_pad:#x} should fail"
            );
        }
    }

    // -----------------------------------------------------------------------
    // RFC 7541 Appendix C.1: Integer encoding & decoding
    // -----------------------------------------------------------------------

    #[test]
    fn rfc7541_c1_integers() {
        let mut buf = Vec::new();
        encode_int(&mut buf, 5, 0x00, 10);
        assert_eq!(buf, [0x0a]);
        let mut pos = 0;
        assert_eq!(decode_int(&buf, &mut pos, 5), Ok(10));
        assert_eq!(pos, 1);

        buf.clear();
        encode_int(&mut buf, 5, 0x00, 1337);
        assert_eq!(buf, [0x1f, 0x9a, 0x0a]);
        pos = 0;
        assert_eq!(decode_int(&buf, &mut pos, 5), Ok(1337));
        assert_eq!(pos, 3);

        buf.clear();
        encode_int(&mut buf, 8, 0x00, 42);
        assert_eq!(buf, [0x2a]);
        pos = 0;
        assert_eq!(decode_int(&buf, &mut pos, 8), Ok(42));
        assert_eq!(pos, 1);

        // Max u32 round-trip.
        buf.clear();
        encode_int(&mut buf, 5, 0x00, u32::MAX as usize);
        pos = 0;
        assert_eq!(decode_int(&buf, &mut pos, 5), Ok(u32::MAX as usize));
    }

    #[test]
    fn integer_overflow_and_overlong_rejected() {
        // Value > u32::MAX (e.g. 0x1f followed by 5 continuation bytes with high bits set).
        let overflow = [0x1f, 0xff, 0xff, 0xff, 0xff, 0x10];
        let mut pos = 0;
        assert_eq!(
            decode_int(&overflow, &mut pos, 5),
            Err(HpackError::IntegerOverflow)
        );

        // Overlong zero continuation sequence (DoS vector).
        let overlong = [0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        pos = 0;
        assert_eq!(
            decode_int(&overlong, &mut pos, 5),
            Err(HpackError::IntegerOverflow)
        );

        // Truncated varint.
        let truncated = [0x1f, 0x9a];
        pos = 0;
        assert_eq!(
            decode_int(&truncated, &mut pos, 5),
            Err(HpackError::UnexpectedEof)
        );
    }

    // -----------------------------------------------------------------------
    // RFC 7541 Appendix C.2: Header Field Representation Examples
    // -----------------------------------------------------------------------

    #[test]
    fn rfc7541_c2_1_literal_with_indexing() {
        let mut dec = Decoder::new();
        let mut out = Vec::new();
        let data = hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
        dec.decode(&data, usize::MAX, &mut out).unwrap();
        assert_eq!(out, pairs(&[("custom-key", "custom-header")]));
        assert_eq!(dec.dynamic_table_len(), 1);
        assert_eq!(dec.dynamic_table_size(), 55);
        assert_eq!(
            dec.dynamic_entry(0),
            Some((b"custom-key".as_slice(), b"custom-header".as_slice()))
        );
    }

    #[test]
    fn rfc7541_c2_2_literal_without_indexing() {
        let mut dec = Decoder::new();
        let mut out = Vec::new();
        let data = hex("040c 2f73 616d 706c 652f 7061 7468");
        dec.decode(&data, usize::MAX, &mut out).unwrap();
        assert_eq!(out, pairs(&[(":path", "/sample/path")]));
        assert_eq!(dec.dynamic_table_len(), 0);
        assert_eq!(dec.dynamic_table_size(), 0);
    }

    #[test]
    fn rfc7541_c2_3_literal_never_indexed() {
        let mut dec = Decoder::new();
        let mut out = Vec::new();
        let data = hex("1008 7061 7373 776f 7264 0673 6563 7265 74");
        dec.decode(&data, usize::MAX, &mut out).unwrap();
        assert_eq!(out, pairs(&[("password", "secret")]));
        assert_eq!(dec.dynamic_table_len(), 0);
        assert_eq!(dec.dynamic_table_size(), 0);
    }

    #[test]
    fn rfc7541_c2_4_indexed_header_field() {
        let mut dec = Decoder::new();
        let mut out = Vec::new();
        let data = hex("82");
        dec.decode(&data, usize::MAX, &mut out).unwrap();
        assert_eq!(out, pairs(&[(":method", "GET")]));
        assert_eq!(dec.dynamic_table_len(), 0);
    }

    // -----------------------------------------------------------------------
    // RFC 7541 Appendix C.3: Request Examples without Huffman Coding
    // -----------------------------------------------------------------------

    #[test]
    fn rfc7541_c3_requests_without_huffman() {
        let mut dec = Decoder::new();
        let mut out = Vec::new();

        // C.3.1 First Request
        let b1 = hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d");
        dec.decode(&b1, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 57);
        assert_eq!(dec.dynamic_table_len(), 1);

        // C.3.2 Second Request
        out.clear();
        let b2 = hex("8286 84be 5808 6e6f 2d63 6163 6865");
        dec.decode(&b2, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 110);
        assert_eq!(dec.dynamic_table_len(), 2);

        // C.3.3 Third Request
        out.clear();
        let b3 = hex("8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65");
        dec.decode(&b3, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 164);
        assert_eq!(dec.dynamic_table_len(), 3);
        assert_eq!(
            dec.dynamic_entry(0),
            Some((b"custom-key".as_slice(), b"custom-value".as_slice()))
        );
        assert_eq!(
            dec.dynamic_entry(1),
            Some((b"cache-control".as_slice(), b"no-cache".as_slice()))
        );
        assert_eq!(
            dec.dynamic_entry(2),
            Some((b":authority".as_slice(), b"www.example.com".as_slice()))
        );
    }

    // -----------------------------------------------------------------------
    // RFC 7541 Appendix C.4: Request Examples with Huffman Coding
    // -----------------------------------------------------------------------

    #[test]
    fn rfc7541_c4_requests_with_huffman() {
        let mut dec = Decoder::new();
        let mut out = Vec::new();

        // C.4.1 First Request
        let b1 = hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
        dec.decode(&b1, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 57);

        // Verify encoder Huffman output matches C.4.1 verbatim.
        let mut h = Vec::new();
        huffman_encode(b"www.example.com", &mut h);
        assert_eq!(h, hex("f1e3 c2e5 f23a 6ba0 ab90 f4ff"));

        // C.4.2 Second Request
        out.clear();
        let b2 = hex("8286 84be 5886 a8eb 1064 9cbf");
        dec.decode(&b2, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 110);

        // C.4.3 Third Request
        out.clear();
        let b3 = hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf");
        dec.decode(&b3, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 164);
        assert_eq!(dec.dynamic_table_len(), 3);
    }

    // -----------------------------------------------------------------------
    // RFC 7541 Appendix C.5: Response Examples without Huffman Coding (max=256)
    // -----------------------------------------------------------------------

    #[test]
    fn rfc7541_c5_responses_without_huffman() {
        let mut dec = Decoder::with_max_size(256);
        let mut out = Vec::new();

        // C.5.1 First Response
        let b1 = hex("4803 3330 3258 0770 7269 7661 7465 611d \
             4d6f 6e2c 2032 3120 4f63 7420 3230 3133 \
             2032 303a 3133 3a32 3120 474d 546e 1768 \
             7474 7073 3a2f 2f77 7777 2e65 7861 6d70 \
             6c65 2e63 6f6d");
        dec.decode(&b1, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":status", "302"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 222);
        assert_eq!(dec.dynamic_table_len(), 4);

        // C.5.2 Second Response (evicts :status: 302)
        out.clear();
        let b2 = hex("4803 3330 37c1 c0bf");
        dec.decode(&b2, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":status", "307"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 222);
        assert_eq!(dec.dynamic_table_len(), 4);
        assert_eq!(
            dec.dynamic_entry(0),
            Some((b":status".as_slice(), b"307".as_slice()))
        );

        // C.5.3 Third Response (multiple evictions)
        out.clear();
        let b3 = hex("88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 \
             3230 3133 2032 303a 3133 3a32 3220 474d \
             54c0 5a04 677a 6970 7738 666f 6f3d 4153 \
             444a 4b48 514b 425a 584f 5157 454f 5049 \
             5541 5851 5745 4f49 553b 206d 6178 2d61 \
             6765 3d33 3630 303b 2076 6572 7369 6f6e \
             3d31");
        dec.decode(&b3, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":status", "200"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
                ("location", "https://www.example.com"),
                ("content-encoding", "gzip"),
                (
                    "set-cookie",
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
                ),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 215);
        assert_eq!(dec.dynamic_table_len(), 3);
        assert_eq!(
            dec.dynamic_entry(0),
            Some((
                b"set-cookie".as_slice(),
                b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1".as_slice()
            ))
        );
        assert_eq!(
            dec.dynamic_entry(1),
            Some((b"content-encoding".as_slice(), b"gzip".as_slice()))
        );
        assert_eq!(
            dec.dynamic_entry(2),
            Some((
                b"date".as_slice(),
                b"Mon, 21 Oct 2013 20:13:22 GMT".as_slice()
            ))
        );
    }

    // -----------------------------------------------------------------------
    // RFC 7541 Appendix C.6: Response Examples with Huffman Coding (max=256)
    // -----------------------------------------------------------------------

    #[test]
    fn rfc7541_c6_responses_with_huffman() {
        let mut dec = Decoder::with_max_size(256);
        let mut out = Vec::new();

        // C.6.1 First Response
        let b1 = hex("4882 6402 5885 aec3 771a 4b61 96d0 7abe \
             9410 54d4 44a8 2005 9504 0b81 66e0 82a6 \
             2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 \
             e9ae 82ae 43d3");
        dec.decode(&b1, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":status", "302"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 222);
        assert_eq!(dec.dynamic_table_len(), 4);

        // C.6.2 Second Response
        out.clear();
        let b2 = hex("4883 640e ffc1 c0bf");
        dec.decode(&b2, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":status", "307"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com"),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 222);
        assert_eq!(dec.dynamic_table_len(), 4);

        // C.6.3 Third Response
        out.clear();
        let b3 = hex("88c1 6196 d07a be94 1054 d444 a820 0595 \
             040b 8166 e084 a62d 1bff c05a 839b d9ab \
             77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b \
             3960 d5af 2708 7f36 72c1 ab27 0fb5 291f \
             9587 3160 65c0 03ed 4ee5 b106 3d50 07");
        dec.decode(&b3, usize::MAX, &mut out).unwrap();
        assert_eq!(
            out,
            pairs(&[
                (":status", "200"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
                ("location", "https://www.example.com"),
                ("content-encoding", "gzip"),
                (
                    "set-cookie",
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
                ),
            ])
        );
        assert_eq!(dec.dynamic_table_size(), 215);
        assert_eq!(dec.dynamic_table_len(), 3);
    }

    // -----------------------------------------------------------------------
    // Security & Edge-Case Tests
    // -----------------------------------------------------------------------

    #[test]
    fn hpack_bomb_rejected_immediately() {
        let mut dec = Decoder::new();
        // First, populate dynamic table entry #62 with a ~4000-byte header.
        let mut seed = Vec::new();
        seed.push(0x40); // literal with incremental indexing, new name
        encode_int(&mut seed, 7, 0x00, 1);
        seed.push(b'a');
        encode_int(&mut seed, 7, 0x00, 4000);
        seed.extend_from_slice(&vec![b'x'; 4000]);

        let mut out = Vec::new();
        dec.decode(&seed, 8192, &mut out).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(dec.dynamic_table_len(), 1);

        // Now send a tiny 100-byte bomb referencing dynamic index 62 (0xbe) 100 times -> ~403 KB!
        let bomb = vec![0xbeu8; 100];
        out.clear();
        let err = dec.decode(&bomb, 16_384, &mut out).unwrap_err();
        assert_eq!(err, HpackError::HeaderListTooLarge);
        // Must have stopped after at most 4 headers (4 * 4033 = 16132 <= 16384; 5th fails).
        assert!(
            out.len() <= 4,
            "bomb allocated too many headers: {}",
            out.len()
        );
    }

    #[test]
    fn dynamic_table_size_update_validation() {
        let mut dec = Decoder::with_max_size(4096);
        let mut out = Vec::new();

        // Valid: multiple size updates at the beginning of a header block (0 -> 256) followed by `:method: GET`.
        let mut block = Vec::new();
        encode_int(&mut block, 5, 0x20, 0);
        encode_int(&mut block, 5, 0x20, 256);
        block.push(0x82);
        dec.decode(&block, 1024, &mut out).unwrap();
        assert_eq!(dec.max_size(), 256);
        assert_eq!(out, pairs(&[(":method", "GET")]));

        // Invalid: size update AFTER a header field representation.
        out.clear();
        let mut bad_after = Vec::new();
        bad_after.push(0x82); // :method: GET
        encode_int(&mut bad_after, 5, 0x20, 128);
        assert_eq!(
            dec.decode(&bad_after, 1024, &mut out),
            Err(HpackError::InvalidTableSizeUpdate)
        );

        // Invalid: size update > allowed_max_size (4096).
        out.clear();
        let mut bad_too_large = Vec::new();
        encode_int(&mut bad_too_large, 5, 0x20, 4097);
        assert_eq!(
            dec.decode(&bad_too_large, 1024, &mut out),
            Err(HpackError::InvalidTableSizeUpdate)
        );

        // Invalid: index 0 or out-of-bounds index.
        assert_eq!(
            dec.decode(&[0x80], 1024, &mut out),
            Err(HpackError::InvalidIndex)
        );
        assert_eq!(
            dec.decode(&[0xbe], 1024, &mut out),
            Err(HpackError::InvalidIndex)
        );
    }

    #[test]
    fn oversized_dynamic_entry_empties_table_without_error() {
        let mut dec = Decoder::with_max_size(64);
        let mut out = Vec::new();
        // Insert small header (size 38 <= 64).
        let small = hex("4002 6162 0431 3233 34");
        dec.decode(&small, 1024, &mut out).unwrap();
        assert_eq!(dec.dynamic_table_len(), 1);

        // Insert 100-byte entry (> 64): must succeed, emit header, and clear table.
        out.clear();
        let mut big = vec![0x40, 1, b'k', 40];
        big.extend_from_slice(&[b'v'; 40]);
        dec.decode(&big, 1024, &mut out).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1.len(), 40);
        assert_eq!(dec.dynamic_table_len(), 0);
        assert_eq!(dec.dynamic_table_size(), 0);
    }

    #[test]
    fn dynamic_table_self_eviction_on_indexed_name() {
        // RFC 7541 §6.2.1: a new entry referencing a dynamic name that gets evicted
        // by inserting the new entry must preserve the referenced name.
        let mut dec = Decoder::with_max_size(64);
        let mut out = Vec::new();

        // Entry #62: ("my-header", "1234567890") -> size = 9 + 10 + 32 = 51 <= 64.
        let mut first = vec![0x40, 9];
        first.extend_from_slice(b"my-header");
        first.push(10);
        first.extend_from_slice(b"1234567890");
        dec.decode(&first, 1024, &mut out).unwrap();
        assert_eq!(dec.dynamic_table_len(), 1);

        // New entry referencing dynamic index 62 for name, value len 20 -> size = 9 + 20 + 32 = 61 <= 64.
        // Evicts old #62 during insertion.
        out.clear();
        let mut second = Vec::new();
        encode_int(&mut second, 6, 0x40, 62);
        second.push(20);
        second.extend_from_slice(b"abcdefghij1234567890");
        dec.decode(&second, 1024, &mut out).unwrap();

        assert_eq!(out, pairs(&[("my-header", "abcdefghij1234567890")]));
        assert_eq!(dec.dynamic_table_len(), 1);
        assert_eq!(
            dec.dynamic_entry(0),
            Some((b"my-header".as_slice(), b"abcdefghij1234567890".as_slice()))
        );
    }

    #[test]
    fn huffman_literal_bomb_rejected_immediately() {
        // A Huffman string of 0x00 bytes ('0' = 5 bits) expands 1.6x; must abort
        // with HeaderListTooLarge as soon as max_header_list_size is exceeded.
        let mut dec = Decoder::new();
        let mut block = Vec::new();
        block.push(0x04); // Literal without indexing, name idx 4 (`:path`, len 5)
        let encoded_len = 5000usize; // expands to 8000 bytes of '0'
        encode_int(&mut block, 7, 0x80, encoded_len);
        block.extend_from_slice(&vec![0x00u8; encoded_len]);

        let mut out = Vec::new();
        assert_eq!(
            dec.decode(&block, 1024, &mut out),
            Err(HpackError::HeaderListTooLarge)
        );
        assert!(out.is_empty());
    }

    #[test]
    fn encoder_status_fast_path_and_zero_table_mode() {
        let mut enc = Encoder::with_max_size(0);
        let mut dec = Decoder::with_max_size(0);

        let statuses = [200u16, 204, 206, 304, 400, 404, 500, 201, 502];
        for status in statuses {
            let mut wire = Vec::new();
            enc.encode_response_status(status, &mut wire);
            if matches!(status, 200 | 204 | 206 | 304 | 400 | 404 | 500) {
                assert_eq!(
                    wire.len(),
                    1,
                    "static status {status} must encode in 1 byte"
                );
            }
            enc.encode_header(b"content-type", b"text/plain", &mut wire);

            let mut out = Vec::new();
            dec.decode(&wire, 4096, &mut out).unwrap();
            let expected_status = status.to_string();
            assert_eq!(
                out,
                pairs(&[
                    (":status", &expected_status),
                    ("content-type", "text/plain")
                ])
            );
            assert_eq!(enc.dynamic_table_len(), 0);
            assert_eq!(dec.dynamic_table_len(), 0);
        }
    }

    #[test]
    fn encoder_round_trip_and_sensitive_header_protection() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new();

        let req_headers: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"api.wafi.dev"),
            (b":path", b"/v1/grpc.Service/Call"),
            (b"content-type", b"application/grpc"),
            (b"authorization", b"Bearer super-secret-jwt-token"),
            (b"cookie", b"session=secret-cookie-value"),
            (b"proxy-authorization", b"Basic dXNlcjpwYXNz"),
            (b"grpc-status", b"0"),
            (b"grpc-message", b"ok"),
        ];

        let mut wire = Vec::new();
        enc.encode(req_headers.iter().copied(), &mut wire);

        // Verify sensitive headers are NEVER added to encoder's dynamic table.
        for i in 0..enc.table.len() {
            let (n, _) = enc.table.get(i).unwrap();
            assert!(
                !is_sensitive_header(n),
                "sensitive header {:?} leaked into encoder dynamic table",
                String::from_utf8_lossy(n)
            );
        }

        // Verify decoder reproduces exact headers and has zero sensitive entries.
        let mut decoded = Vec::new();
        dec.decode(&wire, 65_536, &mut decoded).unwrap();
        assert_eq!(decoded.len(), req_headers.len());
        for ((en, ev), (dn, dv)) in req_headers.iter().zip(decoded.iter()) {
            assert_eq!(*en, dn.as_ref());
            assert_eq!(*ev, dv.as_ref());
        }
        for i in 0..dec.dynamic_table_len() {
            let (n, _) = dec.dynamic_entry(i).unwrap();
            assert!(!is_sensitive_header(n));
        }

        // Second request: `content-type`, `:authority`, `grpc-status`, `grpc-message`
        // should be compressed via dynamic table (much smaller wire block!).
        let mut wire2 = Vec::new();
        enc.encode(req_headers.iter().copied(), &mut wire2);
        assert!(wire2.len() < wire.len());

        decoded.clear();
        dec.decode(&wire2, 65_536, &mut decoded).unwrap();
        assert_eq!(decoded.len(), req_headers.len());

        // Verify set-cookie is encoded with Never-Indexed (0x10..0x1f first byte).
        let mut sc_wire = Vec::new();
        enc.encode_header(b"set-cookie", b"sid=12345; HttpOnly; Secure", &mut sc_wire);
        assert_eq!(sc_wire[0] & 0xf0, 0x10, "set-cookie must use Never-Indexed");
        // Value must NOT have Huffman bit set on sensitive header.
        // Static index 55 = 15 + 40 -> 2 bytes (0x1f, 0x28); value length byte is sc_wire[2].
        assert_eq!(sc_wire[0], 0x1f);
        assert_eq!(sc_wire[1], 40);
        assert_eq!(
            sc_wire[2] & 0x80,
            0,
            "sensitive value should not use Huffman"
        );
    }

    #[test]
    fn encoder_table_size_update_signaling() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new();

        // Populate dynamic table.
        let mut w1 = Vec::new();
        enc.encode([(b"x-custom".as_slice(), b"value-one".as_slice())], &mut w1);
        let mut out = Vec::new();
        dec.decode(&w1, 4096, &mut out).unwrap();
        assert_eq!(dec.dynamic_table_len(), 1);

        // Multiple size reductions followed by increase: RFC 7541 §4.2 signals min then final.
        enc.update_max_size(128);
        enc.update_max_size(0);
        enc.update_max_size(512);

        let mut w2 = Vec::new();
        enc.encode_response_status(200, &mut w2);
        enc.encode_header(b"server", b"wafi", &mut w2);

        out.clear();
        dec.decode(&w2, 4096, &mut out).unwrap();
        assert_eq!(dec.max_size(), 512);
        assert_eq!(out, pairs(&[(":status", "200"), ("server", "wafi")]));
        // Previous `x-custom` entry was evicted by intermediate 0 update; only `server: wafi` remains.
        assert_eq!(dec.dynamic_table_len(), 1);
        assert_eq!(
            dec.dynamic_entry(0),
            Some((b"server".as_slice(), b"wafi".as_slice()))
        );
    }
}
