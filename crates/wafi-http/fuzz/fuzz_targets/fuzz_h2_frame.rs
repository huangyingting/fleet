#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use wafi_http::h2::frame::{
    DEFAULT_MAX_FRAME_SIZE, FRAME_HEADER_LEN, Frame, FrameHeader, parse_frame, write_data_frame,
    write_goaway, write_ping, write_rst_stream, write_settings, write_settings_ack,
    write_window_update,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < FRAME_HEADER_LEN || data.len() > 65_536 {
        return;
    }

    let mut off = 0usize;
    let mut frames_parsed = 0usize;
    while off + FRAME_HEADER_LEN <= data.len() && frames_parsed < 64 {
        let hdr_bytes: [u8; FRAME_HEADER_LEN] = data[off..off + FRAME_HEADER_LEN]
            .try_into()
            .unwrap();
        let hdr = FrameHeader::parse(&hdr_bytes);
        off += FRAME_HEADER_LEN;

        let len = hdr.length as usize;
        if len > data.len() - off {
            // Still feed truncated payload to verify FrameSizeError rejection without panic.
            let _ = parse_frame(hdr, Bytes::copy_from_slice(&data[off..]), DEFAULT_MAX_FRAME_SIZE);
            break;
        }
        let payload = Bytes::copy_from_slice(&data[off..off + len]);
        off += len;
        frames_parsed += 1;

        if let Ok(frame) = parse_frame(hdr, payload, DEFAULT_MAX_FRAME_SIZE) {
            // Verify round-trip frame writers produce valid re-parseable frames.
            let mut wire = Vec::new();
            match &frame {
                Frame::Data {
                    stream_id,
                    end_stream,
                    data,
                    flow_controlled_len,
                } => {
                    if *flow_controlled_len as usize == data.len()
                        && data.len() <= DEFAULT_MAX_FRAME_SIZE as usize
                    {
                        write_data_frame(&mut wire, *stream_id, data, *end_stream);
                    }
                }
                Frame::Settings { ack: true, .. } => {
                    write_settings_ack(&mut wire);
                }
                Frame::Settings { ack: false, settings } => {
                    write_settings(&mut wire, settings);
                }
                Frame::Ping { ack, opaque_data } => {
                    write_ping(&mut wire, *opaque_data, *ack);
                }
                Frame::WindowUpdate {
                    stream_id,
                    increment,
                } => {
                    write_window_update(&mut wire, *stream_id, *increment);
                }
                Frame::RstStream {
                    stream_id,
                    error_code,
                } => {
                    write_rst_stream(&mut wire, *stream_id, *error_code);
                }
                Frame::GoAway {
                    last_stream_id,
                    error_code,
                    debug_data,
                } => {
                    if debug_data.len() + 8 <= DEFAULT_MAX_FRAME_SIZE as usize {
                        write_goaway(&mut wire, *last_stream_id, *error_code, debug_data);
                    }
                }
                _ => {}
            }
            if wire.len() >= FRAME_HEADER_LEN {
                let rt_hdr = FrameHeader::parse(wire[..FRAME_HEADER_LEN].try_into().unwrap());
                let rt_payload = Bytes::copy_from_slice(&wire[FRAME_HEADER_LEN..]);
                let rt = parse_frame(rt_hdr, rt_payload, DEFAULT_MAX_FRAME_SIZE)
                    .expect("written H2 frame must re-parse cleanly");
                assert_eq!(rt, frame);
            }
        }
    }
});
