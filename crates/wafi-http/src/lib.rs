//! High-performance, security-hardened HTTP/1.1 and HTTP/2 engine for WaFi.
//!
//! Design principles:
//! 1. **Security first**: strict RFC 9110 / 9112 / 9113 parsing and framing
//!    (anti-smuggling, anti-desync, anti-HPACK-bomb, Rapid Reset and
//!    CONTINUATION flood protection).
//! 2. **Architecture & data layout first, SIMD second**: every hot path runs
//!    on reusable unzeroed connection buffers, offset-based headers, inline
//!    upstream I/O (no per-connection dispatch tasks or channels), and
//!    connection-local HTTP/2 without per-stream spawns or locks. Optional
//!    SIMD kernels dispatch through [`wafi_common::simd`] and are tested
//!    bit-for-bit against the portable implementation (`WAFI_SIMD=portable`).

pub mod body;
pub mod buf;
pub mod client;
pub mod h1;
pub mod h2;
pub mod headers;
pub mod router;
pub mod simd;
pub mod sse;
pub mod url;
pub mod ws;

pub use body::{Body, Error};
