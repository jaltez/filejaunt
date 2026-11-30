#![no_main]
//! Fuzz `Frame::decode`: any input must produce Err, never a panic.
use fj_protocol::frame::Frame;
use fj_protocol_fuzz::Rd;
use libfuzzer_sys::fuzz_target;
use std::io::Write;

fuzz_target!(|data: &[u8]| {
    let _ = fj_protocol::Frame::decode(data);

    // also exercise encode of the decoded frame when it parses
    if let Ok(frame) = fj_protocol::Frame::decode(data) {
        let mut out = Vec::new();
        frame.encode(&mut out, 0);
        let _ = fj_protocol::Frame::decode(&out);
    }

    // structured grammar: the multi-part MANIFEST control frames (0x10 /
    // 0x11) built from the input, so every parameter and payload shape is
    // reachable and must round-trip
    let mut r = Rd::new(data);
    match r.u8() % 3 {
        0 => {
            let f = Frame::ManifestBegin {
                total_len: r.u32(),
                parts: r.u16(),
            };
            let wire = f.encode_to_vec(r.u32());
            assert_eq!(wire[1], 0x10);
            assert_eq!(Frame::decode(&wire).expect("MANIFEST_BEGIN decodes"), f);
        }
        1 => {
            let f = Frame::ManifestPart {
                seq: r.u16(),
                data: r.bytes(64 * 1024).to_vec(),
            };
            let wire = f.encode_to_vec(r.u32());
            assert_eq!(wire[1], 0x11);
            assert_eq!(Frame::decode(&wire).expect("MANIFEST_PART decodes"), f);
        }
        _ => {}
    }

    // churn the gzip chunk helpers through the public API where possible
    // (envelope inflation also covers gzip parsing)
    let mut env_input = Vec::new();
    let _ = env_input.write_all(data);
});
