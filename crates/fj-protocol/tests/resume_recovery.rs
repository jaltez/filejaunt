//! R1: a RECEIPT or DONE lost with the connection must be recoverable
//! through resume, whichever side's saved state is the older one.

mod common;

use common::*;
use fj_protocol::frame::FrameType;
use fj_protocol::session::Role;

/// Frames of type `kind` addressed to `to` are lost in flight.
fn loses(to: Role, kind: FrameType) -> DropFn {
    Box::new(move |role, wire| role == to && frame_kind(wire) == Some(kind as u8))
}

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

fn verified(l: &Loop, file: u16) -> bool {
    l.events_rsp.contains(&Event::FileDone {
        file,
        verified: true,
    })
}

/// Drop every persisted receipt, as a snapshot written before R1 reads.
fn strip_receipts(snapshot: &str) -> String {
    let mut v: serde_json::Value = serde_json::from_str(snapshot).expect("snapshot JSON");
    for f in v["files"].as_array_mut().expect("files") {
        f.as_object_mut().expect("file object").remove("receipt");
    }
    v.to_string()
}

#[test]
fn lost_receipt_recovers_after_resume() {
    let data = file_1mib();
    let mut l = Loop::new(&[("lost.bin".into(), data.clone())], false);
    // The receiver verifies the file and sends RECEIPT; the link dies
    // before the initiator processes it.
    l.drop_fn = Some(loses(Role::Initiator, FrameType::Receipt));
    l.pump();
    assert!(
        l.rsp.file_done(0) && l.rsp.is_done(),
        "receiver verified and settled"
    );
    assert_eq!(l.received_file(0), data);
    assert!(
        !l.ini.file_done(0) && !l.ini.is_done(),
        "initiator never saw the receipt"
    );
    assert_eq!(l.receipts.len(), 1);

    // Both sides restore their state and resume.
    l.drop_fn = None;
    l.clear_events();
    l.resume();
    l.pump();

    assert!(no_fail(&l));
    assert!(
        l.events_ini.contains(&Event::FileDone {
            file: 0,
            verified: true
        }),
        "initiator: FileDone {:?}",
        l.events_ini
    );
    assert!(l.events_ini.contains(&Event::Receipt), "initiator: Receipt");
    assert!(
        l.events_ini.contains(&Event::SessionDone),
        "initiator: SessionDone"
    );
    assert!(l.ini.file_done(0) && l.ini.is_done());
    assert!(
        l.events_rsp.contains(&Event::SessionDone) && l.rsp.is_done(),
        "responder ends Done: {:?}",
        l.events_rsp
    );
    // The receipt came back at the resume handshake: nothing was re-sent.
    assert_eq!(l.count_chunks_sent(0), 0, "no chunk re-sent");
    assert_eq!(l.count_sent(Role::Initiator, FrameType::Bitmap as u8), 0);
    // ... and it is the same attestation (same hash, size and timestamp),
    // re-stamped under the new epoch's key and the new PAKE transcript.
    assert_eq!(l.receipts.len(), 2, "receiver's + initiator's acceptance");
    let (first, again) = (&l.receipts[0], &l.receipts[1]);
    assert_eq!(
        (first.file, &first.sha256, first.bytes, first.ts),
        (again.file, &again.sha256, again.bytes, again.ts)
    );
    assert!(
        again.verify(&l.pass),
        "re-sent receipt verifies against the passphrase"
    );
}

#[test]
fn receiver_complete_but_unverified_resumes() {
    let data = file_1mib();
    let mut l = Loop::new(&[("unverified.bin".into(), data.clone())], false);
    // The receiver gets every chunk and DONE, then crashes before its
    // hash ran: its saved state has `have` complete and `file_done=false`.
    l.auto_hash = false;
    l.pump();
    assert_eq!(l.pending_hash, vec![0], "hash parked behind DONE");
    let snap_r = l.rsp.snapshot();
    assert!(!l.rsp.file_done(0));
    assert_eq!(l.received_file(0), data);
    // It comes back, verifies, and the initiator accepts the receipt...
    l.auto_hash = true;
    l.run_pending_hash();
    l.pump();
    assert!(verified(&l, 0) && l.ini.file_done(0) && l.ini.is_done());
    // ...but the receiver's saved state is still the pre-crash snapshot.
    let snap_i = l.ini.snapshot();
    l.clear_events();
    l.restore_resume(&snap_i, &snap_r);
    l.pump();

    assert!(no_fail(&l));
    // receiver: verified at the resume handshake, settled
    assert!(verified(&l, 0), "receiver re-verifies: {:?}", l.events_rsp);
    assert!(l.events_rsp.contains(&Event::SessionDone) && l.rsp.is_done());
    assert!(l.rsp.file_done(0));
    // initiator: settled without re-sending a chunk; the duplicate receipt
    // changed nothing
    assert!(
        l.events_ini.contains(&Event::SessionDone),
        "{:?}",
        l.events_ini
    );
    assert!(l.ini.is_done());
    assert!(
        !l.events_ini.contains(&Event::Receipt),
        "duplicate receipt ignored"
    );
    assert!(
        !l.events_ini
            .iter()
            .any(|e| matches!(e, Event::FileDone { .. })),
        "no second FileDone"
    );
    assert_eq!(l.count_chunks_sent(0), 0, "nothing re-sent");
    assert!(l.ini.next_send_chunk(0).is_none());
    assert_eq!(l.receipts.len(), 3, "receiver's two, initiator's one");
}

#[test]
fn duplicate_receipt_is_idempotent() {
    let data = file_1mib();
    let mut l = Loop::new(&[("dup.bin".into(), data)], false);
    l.pump();
    let receipt = l
        .tap
        .iter()
        .find(|(to, w)| *to == Role::Initiator && frame_kind(w) == Some(FrameType::Receipt as u8))
        .map(|(_, w)| w.clone())
        .expect("receipt frame");
    l.clear_events();
    let actions = l.ini.on_frame(&receipt).expect("duplicate decrypts");
    assert!(
        actions.is_empty(),
        "no second FileDone/Receipt/SaveState/SessionDone: {actions:?}"
    );
    assert!(l.ini.is_done(), "still settled, not failed");

    // The same in a live share, where the session is still open.
    let mut l = Loop::new_mode(&[("live.bin".into(), file_1mib())], false, true);
    l.pump();
    let receipt = l
        .tap
        .iter()
        .find(|(to, w)| *to == Role::Initiator && frame_kind(w) == Some(FrameType::Receipt as u8))
        .map(|(_, w)| w.clone())
        .expect("receipt frame");
    let before = l.receipts.len();
    let actions = l.ini.on_frame(&receipt).expect("duplicate decrypts");
    assert!(actions.is_empty(), "{actions:?}");
    assert_eq!(l.receipts.len(), before, "no second receipt");
    assert!(
        !l.ini.is_done() && !l.ini.is_failed(),
        "live share unaffected"
    );
    // the chat still works afterwards
    let w = l.ini.send_text("still open").unwrap();
    let acts = l.rsp.on_frame(&w).unwrap();
    assert!(
        acts.iter()
            .any(|a| matches!(a, fj_protocol::session::Action::EmitText(t) if t == "still open"))
    );
}

#[test]
fn mixed_files_settle_after_resume() {
    // id 0: 1 MiB, interrupted half way with its DONE; id 1: 200 KiB,
    // verified on the receiver, its RECEIPT lost.
    let big = file_1mib(); // 64 chunks
    let small = prand(0x51DE, 200_000); // 13 chunks
    let mut l = Loop::new(
        &[("big.bin".into(), big), ("small.bin".into(), small.clone())],
        false,
    );
    l.drop_fn = Some(loses(Role::Initiator, FrameType::Receipt));
    // round-robin: 13 rounds complete file 1, 5 more land on file 0
    l.push_n_chunks(2 * 13 + 5);
    assert!(l.rsp.file_done(1), "small file verified, receipt lost");
    assert!(!l.rsp.file_done(0));
    assert!(!l.ini.file_done(0) && !l.ini.file_done(1));
    let snap_i = l.ini.snapshot();
    let snap_r = l.rsp.snapshot();

    l.drop_fn = None;
    l.clear_events();
    l.restore_resume(&snap_i, &snap_r);
    l.pump();

    assert!(no_fail(&l));
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert!(l.events_ini.contains(&Event::SessionDone));
    assert!(l.events_rsp.contains(&Event::SessionDone));
    assert!(verified(&l, 0));
    assert_eq!(l.received_file(0), l.source[&0]);
    assert_eq!(l.count_chunks_sent(1), 0, "verified file is not re-sent");
    assert_eq!(
        l.count_chunks_sent(0),
        64 - 18,
        "only the missing chunks travel"
    );
    assert_eq!(
        l.count_sent(Role::Initiator, FrameType::Bitmap as u8),
        1,
        "bitmap for the partial file only"
    );
}

#[test]
fn complete_bitmap_makes_initiator_ask_for_receipt() {
    // Both saved states predate the receipt: the receiver never ran its
    // hash, the initiator never got one.
    let data = file_1mib();
    let mut l = Loop::new(&[("skew.bin".into(), data.clone())], false);
    l.auto_hash = false;
    l.pump();
    assert_eq!(l.pending_hash, vec![0]);
    let snap_r = l.rsp.snapshot();
    let snap_i = l.ini.snapshot();
    assert!(!l.ini.file_done(0));
    l.auto_hash = true;
    l.clear_events();
    l.restore_resume(&snap_i, &snap_r);
    l.pump();

    assert!(no_fail(&l));
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert_eq!(l.received_file(0), data);
    assert_eq!(
        l.count_chunks_sent(0),
        0,
        "complete bitmap: nothing re-sent"
    );
    // R1(b): the full BITMAP made the initiator ask with DONE...
    assert_eq!(l.count_sent(Role::Responder, FrameType::Done as u8), 1);
    // ...the receiver verified at the handshake and re-sent the receipt
    // (R1(c)). Terminal phases are absorbing, so the late DONE from the
    // initiator may find the receiver already Done and is ignored: one
    // receipt is the contract, a second is choreography.
    assert!(l.count_sent(Role::Initiator, FrameType::Receipt as u8) >= 1);
    // ...which the initiator accepted exactly once (R1(d)).
    assert_eq!(
        l.events_ini
            .iter()
            .filter(|e| matches!(e, Event::Receipt))
            .count(),
        1
    );
    assert_eq!(
        l.events_ini
            .iter()
            .filter(|e| matches!(e, Event::FileDone { .. }))
            .count(),
        1
    );
    assert_eq!(
        l.events_ini
            .iter()
            .filter(|e| matches!(e, Event::SessionDone))
            .count(),
        1
    );
}

#[test]
fn resumed_initiator_holding_every_receipt_settles_at_helo() {
    let data = file_1mib();
    let mut l = Loop::new(&[("both.bin".into(), data)], false);
    l.pump();
    assert!(l.ini.is_done() && l.rsp.is_done());
    l.clear_events();
    l.resume();
    l.pump();
    assert!(no_fail(&l));
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert!(l.events_ini.contains(&Event::SessionDone));
    assert!(l.events_rsp.contains(&Event::SessionDone));
    assert!(!l.events_ini.contains(&Event::Receipt), "duplicate ignored");
    assert_eq!(l.count_chunks_sent(0), 0);
}

#[test]
fn live_share_resume_keeps_session_open() {
    let data = file_3mib();
    let mut l = Loop::new_mode(&[("live.bin".into(), data.clone())], false, true);
    l.push_n_chunks(40);
    let snap_i = l.ini.snapshot();
    let snap_r = l.rsp.snapshot();
    l.clear_events();
    l.restore_resume(&snap_i, &snap_r);
    l.pump();
    assert!(no_fail(&l));
    assert!(verified(&l, 0));
    assert_eq!(l.received_file(0), data);
    assert_eq!(l.count_chunks_sent(0), 192 - 40, "holes only");
    // a live share stays open on both sides after the resume
    assert!(!l.ini.is_done() && !l.rsp.is_done());
    assert!(!l.events_ini.contains(&Event::SessionDone));
    assert!(!l.events_rsp.contains(&Event::SessionDone));
    let acts = l.ini.end_session().expect("still a live session");
    l.apply(Role::Initiator, acts);
    l.pump();
    assert!(l.ini.is_done() && l.rsp.is_done());
}

#[test]
fn old_snapshot_without_stored_receipt_keeps_done_a_noop() {
    let data = file_1mib();
    let mut l = Loop::new(&[("old.bin".into(), data)], false);
    l.drop_fn = Some(loses(Role::Initiator, FrameType::Receipt));
    l.pump();
    let snap_r = strip_receipts(&l.rsp.snapshot());
    assert!(!snap_r.contains("\"receipt\""));
    let snap_i = l.ini.snapshot();
    l.drop_fn = None;
    l.clear_events();
    l.restore_resume(&snap_i, &snap_r);
    l.pump();
    // Nothing can re-send the receipt. The initiator re-sends the file and
    // its DONE stays the no-op it always was: no failure, no settlement.
    assert!(no_fail(&l));
    assert!(l.rsp.is_done(), "receiver has nothing left to receive");
    assert_eq!(l.count_sent(Role::Initiator, FrameType::Receipt as u8), 0);
    assert_eq!(l.count_chunks_sent(0), 64, "whole file re-sent");
    assert_eq!(l.count_sent(Role::Responder, FrameType::Done as u8), 1);
    assert!(!l.ini.is_done());
    let done = l
        .tap
        .iter()
        .find(|(to, w)| *to == Role::Responder && frame_kind(w) == Some(FrameType::Done as u8))
        .map(|(_, w)| w.clone())
        .expect("DONE frame");
    assert!(
        l.rsp.on_frame(&done).expect("DONE accepted").is_empty(),
        "DONE for a verified file without a stored receipt is a no-op"
    );
}

#[test]
fn resume_skips_cancelled_and_retired_files() {
    // In a live share only the live file gets its receipt again; cancelled
    // and retired files are left alone and the session stays open.
    let data = file_1mib();
    let mut l = Loop::new_mode(
        &[
            ("cancelled.bin".into(), data.clone()),
            ("removed.bin".into(), data.clone()),
            ("kept.bin".into(), data),
        ],
        false,
        true,
    );
    l.pump();
    assert!(l.rsp.file_done(0) && l.rsp.file_done(1) && l.rsp.file_done(2));
    let acts = l.rsp.cancel(0);
    l.apply(Role::Responder, acts);
    let acts = l.ini.remove_file(1).expect("remove");
    l.apply(Role::Initiator, acts);
    l.pump();
    let dbg: serde_json::Value = serde_json::from_str(&l.rsp.debug_json()).expect("debug json");
    assert_eq!(dbg["cancelled"], serde_json::Value::from(vec![0u16]));
    assert_eq!(dbg["retired"], serde_json::Value::from(vec![1u16]));

    l.clear_events();
    l.resume();
    l.pump();
    assert!(no_fail(&l));
    assert_eq!(
        l.count_sent(Role::Initiator, FrameType::Receipt as u8),
        1,
        "only file 2"
    );
    assert_eq!(l.count_sent(Role::Initiator, FrameType::Bitmap as u8), 0);
    assert!(!l.events_ini.contains(&Event::SessionDone));
    assert!(!l.events_rsp.contains(&Event::SessionDone));
    assert!(
        !l.ini.is_done() && !l.rsp.is_done(),
        "live share stays open"
    );
}
