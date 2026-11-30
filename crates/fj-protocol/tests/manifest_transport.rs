//! R2/W4: MANIFEST and APPEND must fit the transport. A manifest up to
//! `MANIFEST_INLINE_MAX` is one `Frame::Manifest` exactly as before; a
//! larger one travels as MANIFEST_BEGIN + ordered MANIFEST_PARTs and is
//! installed atomically, or the session fails closed.

mod common;

use common::*;
use fj_protocol::frame::{Frame, FrameType};
use fj_protocol::manifest::{FileSpec, Manifest, build_manifest};
use fj_protocol::pake::AttemptLimiter;
use fj_protocol::session::{Action, Role, Session, SessionOpts};
use fj_protocol::{
    ErrorCode, MANIFEST_INLINE_MAX, MANIFEST_MAX_BYTES, MAX_CONTROL_FRAME, MAX_FILES,
};

const CHUNK: u8 = FrameType::Chunk as u8;
const MANIFEST: u8 = FrameType::Manifest as u8;
const BEGIN: u8 = FrameType::ManifestBegin as u8;
const PART: u8 = FrameType::ManifestPart as u8;
const APPEND: u8 = FrameType::Append as u8;

fn no_fail(l: &Loop) -> bool {
    let fails: Vec<&Event> = l
        .events_ini
        .iter()
        .chain(l.events_rsp.iter())
        .filter(|e| matches!(e, Event::Fail { .. }))
        .collect();
    assert!(fails.is_empty(), "unexpected failures: {fails:?}");
    true
}

fn spec(name: &str, data: &[u8]) -> FileSpec {
    FileSpec {
        name: name.to_string(),
        path: String::new(),
        size: data.len() as u64,
        sha256: sha256_hex(data),
        gzip: false,
        supersedes: None,
    }
}

/// Entry `i` of the long set: a 252-byte name under a 1003-byte path
/// (~1.4 KiB of JSON each).
fn long_entry(i: usize) -> (String, String) {
    (
        format!("{}{i:04}.bin", "n".repeat(244)),
        (0..4)
            .map(|_| "d".repeat(250))
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn long_specs(n: usize) -> Vec<FileSpec> {
    (0..n)
        .map(|i| {
            let (name, path) = long_entry(i);
            FileSpec {
                path,
                ..spec(&name, b"")
            }
        })
        .collect()
}

fn long_files(n: usize) -> Vec<(String, String, Vec<u8>)> {
    (0..n).map(|i| triple(long_entry(i))).collect()
}

fn triple((name, path): (String, String)) -> (String, String, Vec<u8>) {
    (name, path, Vec::new())
}

/// Entry `i` of the quoted set: names/paths made of `"` (JSON-escaped to
/// two bytes each), ~2.7 KiB of JSON per entry.
fn quoted_entry(i: usize) -> (String, String) {
    (
        format!("{}{i:04}", "\"".repeat(251)),
        (0..4)
            .map(|_| "\"".repeat(255))
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn quoted_files(from: usize, n: usize) -> Vec<(String, String, Vec<u8>)> {
    (from..from + n).map(|i| triple(quoted_entry(i))).collect()
}

fn quoted_specs(from: usize, n: usize) -> Vec<FileSpec> {
    (from..from + n)
        .map(|i| {
            let (name, path) = quoted_entry(i);
            FileSpec {
                path,
                ..spec(&name, b"")
            }
        })
        .collect()
}

fn serialized_specs(specs: &[FileSpec]) -> usize {
    serde_json::to_vec(&build_manifest(&SID, 0, specs, 16384).expect("manifest"))
        .expect("json")
        .len()
}

fn manifest_json(n: usize) -> Vec<u8> {
    serde_json::to_vec(&build_manifest(&SID, 0, &long_specs(n), 16384).expect("manifest"))
        .expect("json")
}

/// The frames a sender produces for a serialized manifest above the
/// inline budget.
fn parts_for(json: &[u8]) -> Vec<Frame> {
    let mut frames = vec![Frame::ManifestBegin {
        total_len: json.len() as u32,
        parts: (json.len().div_ceil(MANIFEST_INLINE_MAX)) as u16,
    }];
    for (seq, data) in json.chunks(MANIFEST_INLINE_MAX).enumerate() {
        frames.push(Frame::ManifestPart {
            seq: seq as u16,
            data: data.to_vec(),
        });
    }
    frames
}

/// Paired sessions past HELO, before any MANIFEST reached the responder.
struct Paired {
    ini: Session,
    rsp: Session,
    helo: Vec<u8>,
}

fn paired_before_manifest() -> Paired {
    let mut limiter = AttemptLimiter::new();
    let (mut ini, pass, blob1) = Session::initiator_new(SessionOpts {
        words: 6,
        private3: false,
        chunk_size: 16384,
        channels: 1,
        sid: Some(SID),
        offer_sdp: OFFER.to_string(),
        passphrase: None,
    })
    .expect("initiator");
    let (mut rsp, blob2) =
        Session::responder_join(&blob1, &pass, ANSWER, &mut limiter).expect("join");
    ini.initiator_accept(&blob2).expect("accept");
    ini.set_files(&[spec("only.bin", b"x")]).expect("set_files");
    let helo = |s: &mut Session| -> Vec<u8> {
        s.on_channel_open()
            .into_iter()
            .find_map(|a| match a {
                Action::Send(w) => Some(w),
                _ => None,
            })
            .expect("HELO")
    };
    let helo_i = helo(&mut ini);
    let helo_r = helo(&mut rsp);
    let save_only = |a: &Vec<Action>| a.iter().all(|x| matches!(x, Action::SaveState));
    assert!(save_only(&rsp.on_frame(&helo_i).expect("responder HELO")));
    assert!(save_only(&ini.on_frame(&helo_r).expect("initiator HELO")));
    assert!(rsp.manifest().is_none());
    Paired {
        ini,
        rsp,
        helo: helo_i,
    }
}

/// Feed initiator frames to the responder, as if the initiator had sent them.
fn feed(p: &mut Paired, frames: &[Frame]) -> Vec<Action> {
    let mut out = vec![];
    for (i, f) in frames.iter().enumerate() {
        let w = craft_from_initiator(&p.ini, &SID, f, 10_000 + i as u32);
        out.extend(p.rsp.on_frame(&w).expect("frame authenticates"));
    }
    out
}

fn failed_closed(rsp: &Session, out: &[Action]) -> bool {
    rsp.is_failed()
        && out.iter().any(|a| {
            matches!(
                a,
                Action::Fail {
                    code: ErrorCode::ProtoMalformed,
                    ..
                }
            )
        })
}

#[test]
fn large_manifest_roundtrips_as_multipart() {
    let mut l = Loop::new_paths(&long_files(MAX_FILES), false, false);
    let expected: Manifest = build_manifest(&SID, 0, &long_specs(MAX_FILES), 16384).unwrap();
    let json_len = serde_json::to_vec(&expected).unwrap().len();
    let parts = json_len.div_ceil(MANIFEST_INLINE_MAX);
    assert!(parts > 100, "{json_len} bytes in {parts} parts");
    l.pump();

    assert!(no_fail(&l));
    assert_eq!(
        l.count_sent(Role::Responder, MANIFEST),
        0,
        "no inline MANIFEST"
    );
    assert_eq!(l.count_sent(Role::Responder, BEGIN), 1);
    assert_eq!(l.count_sent(Role::Responder, PART), parts);
    // every non-chunk frame fits the transport, every part the budget
    for (_, w) in l.tap.iter().filter(|(_, w)| frame_kind(w) != Some(CHUNK)) {
        assert!(
            w.len() <= MAX_CONTROL_FRAME,
            "control frame {} bytes",
            w.len()
        );
    }
    let part_lens: Vec<usize> = l
        .tap
        .iter()
        .filter(|(_, w)| frame_kind(w) == Some(PART))
        .map(|(_, w)| payload_len(w) - 2)
        .collect();
    assert!(
        part_lens
            .iter()
            .take(parts - 1)
            .all(|n| *n == MANIFEST_INLINE_MAX)
    );
    assert_eq!(part_lens.iter().sum::<usize>(), json_len);
    // the receiver installed an identical manifest and every file settled
    assert_eq!(l.rsp.manifest(), Some(&expected));
    assert_eq!(l.rsp.manifest(), l.ini.manifest());
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert_eq!(
        l.events_rsp
            .iter()
            .filter(|e| matches!(e, Event::FileDone { verified: true, .. }))
            .count(),
        MAX_FILES
    );
}

#[test]
fn small_manifest_is_one_inline_frame() {
    let mut l = Loop::new(&[("hello.bin".into(), b"hi".to_vec())], false);
    l.pump();
    assert!(no_fail(&l));
    assert_eq!(l.count_sent(Role::Responder, MANIFEST), 1);
    assert_eq!(l.count_sent(Role::Responder, BEGIN), 0);
    assert_eq!(l.count_sent(Role::Responder, PART), 0);
    // wire v1 byte for byte: one frame whose payload is exactly the
    // manifest JSON (plus the GCM tag)
    let (_, w) = l
        .tap
        .iter()
        .find(|(_, w)| frame_kind(w) == Some(MANIFEST))
        .expect("manifest frame");
    assert_eq!(
        payload_len(w),
        serde_json::to_vec(l.ini.manifest().unwrap()).unwrap().len()
    );
    assert!(l.ini.is_done() && l.rsp.is_done());
}

#[test]
fn manifest_above_48k_is_multipart_below_is_inline() {
    // the smallest long-file count whose manifest exceeds the inline budget
    let mut n = 1;
    while serialized_specs(&long_specs(n)) <= MANIFEST_INLINE_MAX {
        n += 1;
    }
    let big = serialized_specs(&long_specs(n));
    assert!(big > MANIFEST_INLINE_MAX && big <= 2 * MANIFEST_INLINE_MAX);

    let mut l = Loop::new_paths(&long_files(n - 1), false, false);
    l.pump();
    assert!(no_fail(&l));
    assert_eq!(l.count_sent(Role::Responder, MANIFEST), 1);
    assert_eq!(l.count_sent(Role::Responder, BEGIN), 0);
    assert_eq!(l.rsp.manifest(), l.ini.manifest());

    let mut l = Loop::new_paths(&long_files(n), false, false);
    l.pump();
    assert!(no_fail(&l));
    assert_eq!(l.count_sent(Role::Responder, MANIFEST), 0);
    assert_eq!(l.count_sent(Role::Responder, BEGIN), 1);
    let part_lens: Vec<usize> = l
        .tap
        .iter()
        .filter(|(_, w)| frame_kind(w) == Some(PART))
        .map(|(_, w)| payload_len(w) - 2)
        .collect();
    assert_eq!(
        part_lens,
        vec![MANIFEST_INLINE_MAX, big - MANIFEST_INLINE_MAX]
    );
    assert_eq!(l.rsp.manifest(), l.ini.manifest());
    assert!(l.ini.is_done() && l.rsp.is_done());
}

#[test]
fn multipart_manifest_fail_closed_table() {
    let json = manifest_json(80); // 3 parts
    assert!(json.len() > 2 * MANIFEST_INLINE_MAX && json.len() <= 3 * MANIFEST_INLINE_MAX);
    let good = parts_for(&json);
    let begin = good[0].clone();
    let part = |seq: usize| good[seq + 1].clone();
    let m: Manifest = serde_json::from_slice(&json).unwrap();

    // happy path: installed only when the last part is in
    let mut p = paired_before_manifest();
    let out = feed(&mut p, &good[..2]);
    assert!(out.is_empty() && p.rsp.manifest().is_none());
    let out = feed(&mut p, &good[2..]);
    assert!(matches!(out.as_slice(), [Action::SaveState]), "{out:?}");
    assert_eq!(p.rsp.manifest(), Some(&m));
    // Begin/Part once installed are ignored (another channel's copy)
    let out = feed(&mut p, &[begin.clone(), part(0), part(2)]);
    assert!(out.is_empty() && !p.rsp.is_failed());
    assert_eq!(p.rsp.manifest(), Some(&m));

    // duplicate identical parts and a duplicate Begin are tolerated
    let mut p = paired_before_manifest();
    let out = feed(
        &mut p,
        &[
            begin.clone(),
            part(0),
            part(0),
            begin.clone(),
            part(1),
            part(2),
            part(1),
        ],
    );
    assert!(matches!(out.as_slice(), [Action::SaveState]), "{out:?}");
    assert_eq!(p.rsp.manifest(), Some(&m));

    // a duplicate HELO (another channel) may interleave
    let mut p = paired_before_manifest();
    let mut out = feed(&mut p, &[begin.clone(), part(0)]);
    out.extend(p.rsp.on_frame(&p.helo).expect("duplicate HELO"));
    out.extend(feed(&mut p, &[part(1), part(2)]));
    assert_eq!(p.rsp.manifest(), Some(&m));
    assert!(!p.rsp.is_failed(), "{out:?}");

    let mut flipped = part(0);
    if let Frame::ManifestPart { data, .. } = &mut flipped {
        data[0] ^= 0xFF;
    }
    let mut short = part(0);
    if let Frame::ManifestPart { data, .. } = &mut short {
        data.pop();
    }
    let len = json.len() as u32;
    let garbage = parts_for(&vec![b'x'; 100_000]);
    let other_sid = build_manifest(&[7u8; 16], 0, &long_specs(80), 16384).unwrap();
    let wrong_sid = parts_for(&serde_json::to_vec(&other_sid).unwrap());
    let cases: Vec<(&str, Vec<Frame>)> = vec![
        ("out of order", vec![begin.clone(), part(1)]),
        ("skipped part", vec![begin.clone(), part(0), part(2)]),
        (
            "beyond parts",
            vec![
                begin.clone(),
                Frame::ManifestPart {
                    seq: 3,
                    data: vec![0; 10],
                },
            ],
        ),
        (
            "duplicate with different bytes",
            vec![begin.clone(), part(0), flipped],
        ),
        ("part length mismatch", vec![begin.clone(), short]),
        ("part without begin", vec![part(0)]),
        (
            "zero length",
            vec![Frame::ManifestBegin {
                total_len: 0,
                parts: 0,
            }],
        ),
        (
            "parts count too high",
            vec![
                Frame::ManifestBegin {
                    total_len: len,
                    parts: 4,
                },
                part(0),
            ],
        ),
        (
            "parts count too low",
            vec![
                Frame::ManifestBegin {
                    total_len: len,
                    parts: 2,
                },
                part(0),
            ],
        ),
        (
            "over MANIFEST_MAX_BYTES",
            vec![Frame::ManifestBegin {
                total_len: MANIFEST_MAX_BYTES as u32 + 1,
                parts: 171,
            }],
        ),
        (
            "begin changed while assembling",
            vec![
                begin.clone(),
                part(0),
                Frame::ManifestBegin {
                    total_len: len + 1,
                    parts: 3,
                },
            ],
        ),
        (
            "done while assembling",
            vec![begin.clone(), part(0), Frame::Done { file: 0 }],
        ),
        (
            "text while assembling",
            vec![begin.clone(), part(0), Frame::Text("hi".into())],
        ),
        (
            "inline manifest while assembling",
            vec![begin.clone(), part(0), Frame::Manifest(m.clone())],
        ),
        ("garbage json", garbage),
        ("wrong sid", wrong_sid),
    ];
    for (name, frames) in cases {
        let mut p = paired_before_manifest();
        let out = feed(&mut p, &frames);
        assert!(failed_closed(&p.rsp, &out), "{name}: {out:?}");
        assert!(p.rsp.manifest().is_none(), "{name}: nothing installed");
    }

    // the initiator must not receive a multi-part manifest either
    let mut p = paired_before_manifest();
    let w = craft_from_responder(&p.rsp, &SID, &begin, 10_000);
    let out = p.ini.on_frame(&w).expect("frame authenticates");
    assert!(failed_closed(&p.ini, &out), "{out:?}");
}

#[test]
fn oversized_manifest_rejected_at_set_files() {
    let specs = quoted_specs(0, MAX_FILES);
    let len = serialized_specs(&specs);
    assert!(len > MANIFEST_MAX_BYTES, "{len}");
    let (mut ini, _, _) = Session::initiator_new(SessionOpts {
        words: 6,
        private3: false,
        chunk_size: 16384,
        channels: 1,
        sid: Some(SID),
        offer_sdp: OFFER.to_string(),
        passphrase: None,
    })
    .expect("initiator");
    let e = ini.set_files(&specs).expect_err("over the cap");
    assert_eq!(
        (e.code(), e.msg()),
        (ErrorCode::PathRejected, "manifest too large")
    );
    assert!(ini.manifest().is_none(), "nothing installed");
    // ...while a manifest just under the cap is accepted
    let specs = quoted_specs(0, 3000);
    assert!(serialized_specs(&specs) < MANIFEST_MAX_BYTES);
    ini.set_files(&specs).expect("under the cap");
}

#[test]
fn append_crossing_the_cap_is_rejected() {
    // 3000 quoted entries (~7.7 MiB) are under the cap; 200 more cross it
    let mut l = Loop::new_paths(&quoted_files(0, 3000), false, true);
    l.pump();
    assert!(no_fail(&l));
    assert_eq!(l.rsp.manifest().unwrap().files.len(), 3000);
    let extra = quoted_specs(3000, 200);
    let e = l.ini.append_files(&extra).expect_err("over the cap");
    assert_eq!(
        (e.code(), e.msg()),
        (ErrorCode::PathRejected, "manifest too large")
    );
    assert_eq!(
        l.ini.manifest().unwrap().files.len(),
        3000,
        "nothing appended"
    );
    assert!(
        !l.ini.is_failed(),
        "a rejected append does not fail the session"
    );
    assert_eq!(l.rsp.manifest().unwrap().files.len(), 3000, "nothing sent");
}

#[test]
fn append_of_300_entries_is_split_into_several_frames() {
    let mut l = Loop::new_mode(&[("base.bin".into(), b"base".to_vec())], false, true);
    l.pump();
    assert!(no_fail(&l));
    let data = b"appended".to_vec();
    let specs: Vec<FileSpec> = (0..300)
        .map(|i| FileSpec {
            path: "p".repeat(200),
            ..spec(&format!("{}{i:04}.bin", "a".repeat(200)), &data)
        })
        .collect();
    for i in 0..300u16 {
        l.add_file_source(1 + i, data.clone());
    }
    let acts = l.ini.append_files(&specs).expect("append");
    let appends: Vec<&[u8]> = acts
        .iter()
        .filter_map(|a| match a {
            Action::Send(w) => Some(w.as_slice()),
            _ => None,
        })
        .filter(|w| frame_kind(w) == Some(APPEND))
        .collect();
    assert!(appends.len() >= 2, "{} APPEND frames", appends.len());
    for w in &appends {
        assert!(
            payload_len(w) <= MANIFEST_INLINE_MAX,
            "{} bytes",
            payload_len(w)
        );
        assert!(w.len() <= MAX_CONTROL_FRAME);
    }
    l.apply(Role::Initiator, acts);
    l.pump();

    assert!(no_fail(&l));
    let added: usize = l
        .events_rsp
        .iter()
        .filter_map(|e| match e {
            Event::FilesAdded(n) => Some(*n),
            _ => None,
        })
        .sum();
    assert_eq!(added, 300, "every frame's FilesAdded");
    assert_eq!(l.rsp.manifest().unwrap().files.len(), 301);
    assert_eq!(l.rsp.manifest(), l.ini.manifest());
    assert_eq!(
        l.events_rsp
            .iter()
            .filter(|e| matches!(e, Event::FileDone { verified: true, .. }))
            .count(),
        301
    );
    assert_eq!(l.received_file(300), data, "ids stay contiguous");
    // a live share stays open
    assert!(!l.ini.is_done() && !l.rsp.is_done());
}

#[test]
fn finding_f_fragmented_resume_bitmap_travels_in_several_frames() {
    // A saved receiver bitmap fragmented into more runs than one 64 KiB
    // control frame can carry (32768 single-chunk runs here) is announced
    // as several BITMAP frames, each within the transport limit; the
    // initiator merges them as they arrive.
    let mut limiter = AttemptLimiter::new();
    let (mut ini, pass, blob1) = Session::initiator_new(SessionOpts {
        words: 6,
        private3: false,
        chunk_size: 16384,
        channels: 1,
        sid: Some(SID),
        offer_sdp: OFFER.to_string(),
        passphrase: None,
    })
    .expect("initiator");
    let (mut rsp, blob2) =
        Session::responder_join(&blob1, &pass, ANSWER, &mut limiter).expect("join");
    ini.initiator_accept(&blob2).expect("accept");
    ini.set_files(&[FileSpec {
        size: 1 << 30, // 65536 chunks
        ..spec("huge.bin", b"")
    }])
    .expect("set_files");
    let sends = |acts: Vec<Action>| -> Vec<Vec<u8>> {
        acts.into_iter()
            .filter_map(|a| match a {
                Action::Send(w) => Some(w),
                _ => None,
            })
            .collect()
    };
    for w in sends(ini.on_channel_open()) {
        rsp.on_frame(&w).expect("initiator frames");
    }
    for w in sends(rsp.on_channel_open()) {
        ini.on_frame(&w).expect("responder frames");
    }
    assert_eq!(rsp.manifest().unwrap().files[0].chunks, 65536);

    // the crash left every other chunk on disk
    let mut snap: serde_json::Value = serde_json::from_str(&rsp.snapshot()).unwrap();
    let runs: Vec<[u64; 2]> = (0..32768u64).map(|i| [i * 2, 1]).collect();
    snap["files"][0]["have"] = serde_json::json!({"len": 65536, "runs": runs});
    let snap_r = snap.to_string();
    let snap_i = ini.snapshot();

    let mut limiter = AttemptLimiter::new();
    let mut ini = Session::restore(&snap_i).expect("restore initiator");
    let mut rsp = Session::restore(&snap_r).expect("restore responder");
    let blob1 = ini
        .resume_initiator(&pass, OFFER2)
        .expect("resume initiator");
    let blob2 = rsp
        .resume_responder(&blob1, &pass, ANSWER2, &mut limiter)
        .expect("resume responder");
    ini.initiator_accept(&blob2).expect("accept");

    let a = sends(ini.on_channel_open());
    let b = sends(rsp.on_channel_open());
    // both HELOs in: the responder's resume BITMAPs come back with the
    // actions of the initiator's HELO (our own HELO went out first)
    let mut from_rsp = b;
    for w in &a {
        for act in rsp.on_frame(w).expect("initiator frames") {
            assert!(!matches!(act, Action::Fail { .. }), "{act:?}");
            if let Action::Send(w) = act {
                from_rsp.push(w);
            }
        }
    }
    let bitmaps = from_rsp
        .iter()
        .filter(|w| frame_kind(w) == Some(FrameType::Bitmap as u8))
        .count();
    assert!(
        (16..=20).contains(&bitmaps),
        "32768 runs need ~17 BITMAP frames, got {bitmaps}"
    );
    assert!(
        from_rsp.iter().all(|w| w.len() <= MAX_CONTROL_FRAME),
        "nothing undeliverable leaves the receiver"
    );
    let mut acked = 0;
    for w in &from_rsp {
        for act in ini.on_frame(w).expect("responder frames") {
            assert!(!matches!(act, Action::Fail { .. }), "{act:?}");
            if let Action::Progress { done, .. } = act {
                acked = done;
            }
        }
    }
    assert!(!ini.is_failed() && !rsp.is_failed());
    assert_eq!(acked, 32768 * 16384, "every run merged");
    assert_eq!(
        ini.next_send_chunk(0),
        Some((1, 16384)),
        "holes first: the missing odd chunks"
    );
}
