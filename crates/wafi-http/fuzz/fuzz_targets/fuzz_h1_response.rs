#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_http::h1::parse::{BodyFraming, Limits, ParseStatus, parse_response_head};
use wafi_http::headers::ParsedHeaders;

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    let limits = Limits::default();
    let mut headers = ParsedHeaders::with_capacity(32);

    for &req_is_head in &[false, true] {
        if let Ok(ParseStatus::Complete(head)) =
            parse_response_head(data, req_is_head, &mut headers, limits)
        {
            assert!(head.head_len <= data.len());
            assert!((100..=599).contains(&head.status));

            if req_is_head || (100..200).contains(&head.status) || matches!(head.status, 204 | 304)
            {
                assert_eq!(head.framing, BodyFraming::Empty);
            }

            let mut saw_cl = false;
            let mut saw_te = false;
            for h in headers.as_slice() {
                let name = h.name(data);
                let val = h.value(data);
                assert!(!name.is_empty());
                assert!(http::header::HeaderName::from_bytes(name).is_ok());
                assert!(http::header::HeaderValue::from_bytes(val).is_ok());
                for &b in val {
                    assert!(b != b'\r' && b != b'\n' && b != 0);
                }
                if name.eq_ignore_ascii_case(b"content-length") {
                    saw_cl = true;
                }
                if name.eq_ignore_ascii_case(b"transfer-encoding") {
                    saw_te = true;
                }
            }
            assert!(!(saw_cl && saw_te), "response accepted both CL and TE");

            let mut prefix_headers = ParsedHeaders::with_capacity(32);
            for &cut in &[
                1usize,
                head.head_len / 2,
                head.head_len.saturating_sub(1),
            ] {
                if cut > 0 && cut < head.head_len {
                    let res =
                        parse_response_head(&data[..cut], req_is_head, &mut prefix_headers, limits);
                    assert!(
                        matches!(res, Ok(ParseStatus::Incomplete)),
                        "strict prefix {cut}/{} of valid response did not return Incomplete: {res:?}",
                        head.head_len
                    );
                }
            }
        }
    }
});
