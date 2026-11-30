//! Regression tests for the 2026-11-30 security review of the core, one
//! test per finding (A–R; finding F lives in `manifest_transport.rs`, where
//! the multi-frame transport tests are).

mod common;

use common::*;
use fj_protocol::FILE_ALL;
use fj_protocol::crypto::Dir;
use fj_protocol::envelope::{Envelope1, Envelope2, Envelope3, Envelope4};
use fj_protocol::frame::{Frame, FrameType};
use fj_protocol::manifest::{FileSpec, Manifest, build_manifest, validate_name, validate_path};
use fj_protocol::pake::{AttemptLimiter, LIMITER_GLOBAL_FAILURES, LIMITER_GLOBAL_WINDOW_MS};
use fj_protocol::receipt::ReceiptMsg;
use fj_protocol::session::{Action, Role, Session, SessionOpts};
use fj_protocol::{Bitmap, ErrorCode};

/// `AttemptLimiter`'s map bound (`LIMITER_MAX_ENTRIES`, private).
const LIMITER_MAX_ENTRIES: usize = 1024;
const HELLO: u8 = FrameType::Hello as u8;
const MANIFEST: u8 = FrameType::Manifest as u8;
const BITMAP: u8 = FrameType::Bitmap as u8;

/// The error of `r`, which must be one (`Session` is not `Debug`).
fn expect_err<T>(r: Result<T, fj_protocol::Error>) -> fj_protocol::Error {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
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

fn opts(private3: bool, offer: &str) -> SessionOpts {
    SessionOpts {
        words: 6,
        private3,
        chunk_size: 16384,
        channels: 1,
        sid: Some(SID),
        offer_sdp: offer.to_string(),
        passphrase: None,
    }
}

/// The wire frames among `actions`.
fn sends(actions: Vec<Action>) -> Vec<Vec<u8>> {
    actions
        .into_iter()
        .filter_map(|a| match a {
            Action::Send(w) => Some(w),
            _ => None,
        })
        .collect()
}

fn fails(actions: &[Action]) -> Vec<(ErrorCode, String)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Fail { code, msg } => Some((code.clone(), msg.clone())),
            _ => None,
        })
        .collect()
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

fn debug(s: &Session) -> serde_json::Value {
    serde_json::from_str(&s.debug_json()).expect("debug json")
}

/// The wire frame of type `kind` delivered to `to`.
fn frame_to(l: &Loop, to: Role, kind: u8) -> Vec<u8> {
    l.tap
        .iter()
        .find(|(role, w)| *role == to && frame_kind(w) == Some(kind))
        .map(|(_, w)| w.clone())
        .unwrap_or_else(|| panic!("no frame {kind:#x} delivered to {to:?}"))
}

/// `raw` with its envelope-1 edited.
fn env1_with(raw: &str, f: impl FnOnce(&mut Envelope1)) -> String {
    with_env::<Envelope1>(raw, f)
}

fn with_env<T: serde::Serialize + serde::de::DeserializeOwned>(
    raw: &str,
    f: impl FnOnce(&mut T),
) -> String {
    let json = fj_protocol::envelope::inflate(raw).expect("envelope inflates");
    let mut e: T = serde_json::from_str(&json).expect("envelope JSON");
    f(&mut e);
    fj_protocol::envelope::serialize(&e).expect("envelope serializes")
}

fn patch_snapshot(snap: &str, f: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(snap).expect("snapshot JSON");
    f(&mut v);
    v.to_string()
}

fn slots(l: &Loop, file: u16) -> usize {
    l.written
        .get(&file)
        .map(|s| s.iter().flatten().count())
        .unwrap_or(0)
}

// -- A -----------------------------------------------------------------------

#[test]
fn finding_a_restart_to_a_fresh_receiver_completes_the_transfer() {
    let data = file_1mib();
    let mut l = Loop::new(&[("restart.bin".into(), data.clone())], false);
    l.push_n_chunks(20);
    // The sender restarts (epoch +1) with a receiver that has no saved
    // state for this session: it joins fresh, at the sender's new epoch,
    // while the manifest still carries the epoch it was built at.
    let mut ini = Session::restore(&l.ini.snapshot()).unwrap();
    let blob1 = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    let mut limiter = AttemptLimiter::new();
    let (rsp, blob2) = Session::responder_join(&blob1, &l.pass, ANSWER2, &mut limiter).unwrap();
    assert_eq!((ini.epoch(), rsp.epoch()), (1, 1));
    assert_eq!(ini.manifest().unwrap().epoch, 0);
    ini.initiator_accept(&blob2).unwrap();
    l.install(ini, rsp);
    l.written.clear();
    l.clear_events();
    l.open_channels();
    l.pump();
    assert!(no_fail(&l));
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert_eq!(l.received_file(0), data);
    assert_eq!(
        l.count_chunks_sent(0),
        64,
        "the fresh receiver gets the whole file"
    );
}

// -- B -----------------------------------------------------------------------

#[test]
fn finding_b_two_restarts_without_a_resume_stay_resumable() {
    let data = file_1mib();
    let mut l = Loop::new(&[("wedge.bin".into(), data.clone())], false);
    l.push_n_chunks(20);
    let snap_r = l.rsp.snapshot();
    // restart #1: nobody answers, and the sender's state is saved after it
    let mut ini = Session::restore(&l.ini.snapshot()).unwrap();
    let _ = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    let mut ini = Session::restore(&ini.snapshot()).unwrap();
    assert_eq!(ini.epoch(), 1);
    // restart #2 from that state (epoch 2) while the receiver is still at 0
    let blob1 = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    assert_eq!(ini.epoch(), 2);
    let mut rsp = Session::restore(&snap_r).unwrap();
    let mut limiter = AttemptLimiter::new();
    let blob2 = rsp
        .resume_responder(&blob1, &l.pass, ANSWER2, &mut limiter)
        .expect("an epoch several steps ahead is accepted");
    assert_eq!(rsp.epoch(), 2, "the receiver follows the sender's epoch");
    ini.initiator_accept(&blob2).unwrap();
    l.install(ini, rsp);
    l.clear_events();
    l.open_channels();
    l.pump();
    assert!(no_fail(&l));
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert_eq!(l.received_file(0), data);
    assert_eq!(
        l.count_chunks_sent(0),
        64 - 20,
        "only the missing chunks travel"
    );
}

#[test]
fn finding_b_resume_responder_refuses_an_epoch_that_does_not_advance() {
    let data = file_1mib();
    let mut l = Loop::new(&[("epoch.bin".into(), data)], false);
    l.push_n_chunks(5);
    let snap_i = l.ini.snapshot();
    let snap_r = l.rsp.snapshot();
    let mut limiter = AttemptLimiter::new();
    let mut ini = Session::restore(&snap_i).unwrap();
    let fresh = ini.resume_initiator(&l.pass, OFFER2).unwrap();

    // the envelope-1 of the pairing the receiver is already in (ep 0)
    let replayed = env1_with(&fresh, |e| e.ep = 0);
    let mut rsp = Session::restore(&snap_r).unwrap();
    let e = rsp
        .resume_responder(&replayed, &l.pass, ANSWER2, &mut limiter)
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    assert_eq!(rsp.epoch(), 0, "a refused resume mutates nothing");
    assert!(rsp.is_failed());

    // the genuine one is accepted; the same envelope again is not
    let mut rsp = Session::restore(&snap_r).unwrap();
    rsp.resume_responder(&fresh, &l.pass, ANSWER2, &mut limiter)
        .unwrap();
    assert_eq!(rsp.epoch(), 1);
    let e = rsp
        .resume_responder(&fresh, &l.pass, ANSWER2, &mut limiter)
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);

    // any later epoch is fine: the sender may have burned several restarts
    let later = env1_with(&fresh, |e| e.ep = 7);
    let mut rsp = Session::restore(&snap_r).unwrap();
    rsp.resume_responder(&later, &l.pass, ANSWER2, &mut limiter)
        .unwrap();
    assert_eq!(rsp.epoch(), 7);
}

// -- C -----------------------------------------------------------------------

#[test]
fn finding_c_p2_blob2_without_the_encrypted_answer_is_refused() {
    let (mut ini, pass, blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let mut limiter = AttemptLimiter::new();
    let (_rsp, blob2) = Session::responder_join(&blob1, &pass, ANSWER, &mut limiter).unwrap();
    let stripped = with_env::<Envelope2>(&blob2, |e| e.sdpe = None);
    let e = ini.initiator_accept(&stripped).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    assert!(ini.is_failed());
    assert!(ini.answer_sdp().is_empty(), "no answer was taken");
}

#[test]
fn finding_c_private_pairing_refuses_a_p2_shaped_blob2() {
    // A MITM downgrades the p3 envelope-1 to p2 with an offer of its own;
    // the honest receiver answers in p2 (its answer under K_env_a). The
    // p3 sender must not take that answer.
    let (mut ini, pass, blob1) = Session::initiator_new(opts(true, OFFER)).unwrap();
    let downgraded = env1_with(&blob1, |e| {
        e.mode = "p2".into();
        e.sdp = Some("v=0\r\no=- ATTACKER CONTROLLED SDP\r\n".into());
    });
    let mut limiter = AttemptLimiter::new();
    let (_rsp, blob2) = Session::responder_join(&downgraded, &pass, ANSWER, &mut limiter).unwrap();
    let e = ini.initiator_accept(&blob2).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    assert!(ini.is_failed());
    assert!(
        ini.answer_sdp().is_empty(),
        "the downgraded answer is never used"
    );
}

#[test]
fn finding_c_envelope_versions_are_validated_on_every_blob() {
    let mut limiter = AttemptLimiter::new();
    // envelope-1
    let (_ini, pass, blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let bad = env1_with(&blob1, |e| e.v = 2);
    let e = expect_err(Session::responder_join(&bad, &pass, ANSWER, &mut limiter));
    assert_eq!(e.code(), ErrorCode::ProtoVersion);
    // envelope-2
    let (mut ini, pass, blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let (_rsp, blob2) = Session::responder_join(&blob1, &pass, ANSWER, &mut limiter).unwrap();
    let bad = with_env::<Envelope2>(&blob2, |e| e.v = 2);
    let e = ini.initiator_accept(&bad).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoVersion);
    assert!(ini.is_failed());
    // envelope-3 / envelope-4 (p3), each on its own pairing
    let pair_p3 = |limiter: &mut AttemptLimiter| {
        let (mut ini, pass, blob1) = Session::initiator_new(opts(true, OFFER)).unwrap();
        let (rsp, blob2) = Session::responder_join(&blob1, &pass, "", limiter).unwrap();
        ini.initiator_accept(&blob2).unwrap();
        (ini, rsp)
    };
    let (mut ini, mut rsp) = pair_p3(&mut limiter);
    let blob3 = ini.initiator_private_blob3().unwrap();
    let bad = with_env::<Envelope3>(&blob3, |e| e.v = 2);
    let e = rsp.responder_private_offer(&bad, &mut limiter).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoVersion);
    assert!(rsp.is_failed());

    let (mut ini, mut rsp) = pair_p3(&mut limiter);
    let blob3 = ini.initiator_private_blob3().unwrap();
    rsp.responder_private_offer(&blob3, &mut limiter).unwrap();
    let blob4 = rsp.responder_private_blob4(ANSWER).unwrap();
    let bad = with_env::<Envelope4>(&blob4, |e| e.v = 2);
    let e = ini.initiator_private_final(&bad).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoVersion);
    assert!(ini.is_failed());
}

#[test]
fn finding_c_private_envelope1_must_not_carry_a_clear_sdp() {
    let (_ini, pass, blob1) = Session::initiator_new(opts(true, OFFER)).unwrap();
    let mut limiter = AttemptLimiter::new();
    let leaked = env1_with(&blob1, |e| {
        e.sdp = Some("v=0\r\no=- OFFER IN CLEAR\r\n".into())
    });
    let e = expect_err(Session::responder_join(
        &leaked,
        &pass,
        ANSWER,
        &mut limiter,
    ));
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);

    // the same on a resume
    let data = file_1mib();
    let mut l = Loop::new(&[("p3.bin".into(), data)], true);
    l.push_n_chunks(3);
    let snap_r = l.rsp.snapshot();
    let mut ini = Session::restore(&l.ini.snapshot()).unwrap();
    let blob1 = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    let leaked = env1_with(&blob1, |e| {
        e.sdp = Some("v=0\r\no=- OFFER IN CLEAR\r\n".into())
    });
    let mut rsp = Session::restore(&snap_r).unwrap();
    let e = rsp
        .resume_responder(&leaked, &l.pass, "", &mut limiter)
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    assert!(rsp.is_failed());
}

// -- D -----------------------------------------------------------------------

#[test]
fn finding_d_a_refused_pairing_fails_the_session_closed() {
    let data = file_1mib();
    let mut l = Loop::new(&[("d.bin".into(), data)], false);
    l.push_n_chunks(5);
    let snap_r = l.rsp.snapshot();
    let mut ini = Session::restore(&l.ini.snapshot()).unwrap();
    let blob1 = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    let mut limiter = AttemptLimiter::new();

    // a resume whose PAKE cannot complete (message of the wrong length)
    let broken = env1_with(&blob1, |e| e.pake = fj_protocol::envelope::b64(&[0u8; 16]));
    let mut rsp = Session::restore(&snap_r).unwrap();
    let e = rsp
        .resume_responder(&broken, &l.pass, ANSWER2, &mut limiter)
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::SecPakeFailed);
    assert_eq!(limiter.failures(&SID), 1, "the failed attempt is counted");
    assert!(rsp.is_failed(), "the session fails closed");
    assert!(rsp.verify_checksum().is_none(), "no key survives it");
    assert!(rsp.on_channel_open().is_empty(), "nothing goes out");
    assert!(rsp.send_text("hello").is_err());

    // a resume refused before any PAKE work fails the session all the same
    let (mut ini, _pass, _blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let e = ini.resume_initiator("any-passphrase", OFFER2).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    assert_eq!(ini.epoch(), 0, "nothing mutated");
    assert!(ini.is_failed());
    assert!(ini.on_channel_open().is_empty());

    // blob-2 that is not an envelope at all
    let (mut ini, pass, blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let (_rsp, _blob2) = Session::responder_join(&blob1, &pass, ANSWER, &mut limiter).unwrap();
    assert!(ini.initiator_accept("FJ1.bm9w").is_err());
    assert!(ini.is_failed());
    assert!(ini.on_channel_open().is_empty());

    // blob-2 from a receiver that typed another passphrase: the keys that
    // were derived for it are dropped with the session
    let (mut ini, _pass, blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let (_rsp, blob2) = Session::responder_join(
        &blob1,
        "a-completely-different-passphrase",
        ANSWER,
        &mut limiter,
    )
    .unwrap();
    assert!(ini.verify_checksum().is_none(), "no keys before accepting");
    let e = ini.initiator_accept(&blob2).unwrap_err();
    assert_eq!(e.code(), ErrorCode::SecPakeFailed);
    assert!(ini.is_failed());
    assert!(
        ini.verify_checksum().is_none(),
        "the keys of the failed pairing are dropped"
    );
    assert!(ini.send_text("x").is_err());
}

// -- E -----------------------------------------------------------------------

#[test]
fn finding_e_rotating_sids_never_reset_the_target_count() {
    let target = [0xAA; 16];
    let mut limiter = AttemptLimiter::new();
    assert!(limiter.record_failure(&target).is_ok());
    assert!(limiter.record_failure(&target).is_ok());
    assert_eq!(limiter.failures(&target), 2);
    // an attacker rotating sids past the map bound (every failure is
    // recorded even once the global window refuses them)
    for i in 0..(LIMITER_MAX_ENTRIES + 16) {
        let mut sid = [0u8; 16];
        sid[..4].copy_from_slice(&(i as u32).to_le_bytes());
        sid[15] = 0x55;
        let _ = limiter.record_failure(&sid);
    }
    assert_eq!(
        limiter.failures(&target),
        2,
        "the target's count survives the flood"
    );
    let e = limiter.record_failure(&target).unwrap_err();
    assert_eq!(e.code(), ErrorCode::SecAttemptLimit);
    assert!(limiter.check(&target).is_err());
    // and the map stays bounded
    let mut one_more = [0xEE; 16];
    one_more[0] = 0x11;
    let _ = limiter.record_failure(&one_more);
    assert_eq!(limiter.failures(&target), 3, "still refused");
}

#[test]
fn finding_e_counts_expire_with_the_window() {
    let mut limiter = AttemptLimiter::new();
    limiter.set_clock_for_test(1_000_000);
    let sid = [1u8; 16];
    assert!(limiter.record_failure(&sid).is_ok());
    assert!(limiter.record_failure(&sid).is_ok());
    assert_eq!(
        limiter.record_failure(&sid).unwrap_err().code(),
        ErrorCode::SecAttemptLimit
    );
    assert!(limiter.check(&sid).is_err());
    // an hour later the count is gone
    limiter.set_clock_for_test(1_000_000 + LIMITER_GLOBAL_WINDOW_MS);
    assert_eq!(limiter.failures(&sid), 0);
    assert!(limiter.check(&sid).is_ok());
    assert!(limiter.record_failure(&sid).is_ok());
}

#[test]
fn finding_e_global_window_bounds_sid_rotation_and_lifts() {
    let mut limiter = AttemptLimiter::new();
    limiter.set_clock_for_test(10_000);
    for i in 0..LIMITER_GLOBAL_FAILURES {
        let _ = limiter.record_failure(&[i as u8; 16]);
    }
    // a brand-new sid is refused: the instance is over its hourly budget
    let e = limiter.check(&[0xEE; 16]).unwrap_err();
    assert_eq!(e.code(), ErrorCode::SecAttemptLimit);
    // an hour later the budget is back, without any failure in between
    limiter.set_clock_for_test(10_000 + LIMITER_GLOBAL_WINDOW_MS);
    assert!(limiter.check(&[0xEE; 16]).is_ok());
    assert!(limiter.record_failure(&[0xEE; 16]).is_ok());
}

// -- G -----------------------------------------------------------------------

#[test]
fn finding_g_terminal_sessions_absorb_late_frames_and_api_calls() {
    let data = file_1mib();
    let mut l = Loop::new(&[("g.bin".into(), data.clone())], false);
    l.pump();
    assert!(l.ini.is_done() && l.rsp.is_done());
    let helo_frame = frame_to(&l, Role::Initiator, HELLO);
    // a frame that does not decrypt and a replayed HELLO: both ignored
    assert_eq!(l.ini.on_frame(&[0u8; 40]).unwrap(), vec![]);
    assert_eq!(l.ini.on_frame(&helo_frame).unwrap(), vec![]);
    assert!(l.ini.is_done(), "still Done, not Failed");
    assert!(l.rsp.is_done());
    // the local API is equally inert
    let e = l.ini.push_chunk_data(0, 0, &data[..16384]).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    assert!(
        l.ini
            .set_files_live(&[spec("late.bin", b"x")], false)
            .is_err()
    );
    assert!(l.ini.pause(0).is_empty());
    assert!(l.ini.resume(0).is_empty());
    assert!(l.ini.cancel(0).is_empty());
    assert!(l.rsp.pause(FILE_ALL).is_empty());
    assert!(l.rsp.resume(FILE_ALL).is_empty());
    assert!(l.rsp.cancel(FILE_ALL).is_empty());
    assert!(l.ini.send_manifest_if_pending().is_empty());
    assert!(l.ini.on_channel_open().is_empty());
    assert!(l.ini.is_done() && l.rsp.is_done(), "nothing moved");
}

#[test]
fn finding_g_an_unparsable_receipt_fails_the_session_closed() {
    let data = file_1mib();
    let mut l = Loop::new(&[("r.bin".into(), data)], false);
    l.push_n_chunks(1);
    // a receipt the peer authenticated (valid session MAC) whose sha256
    // is not hex at all
    let root = hex::decode(l.rsp.k_root_hex_for_test().unwrap()).unwrap();
    let root = fj_protocol::crypto::Key32::new(root.try_into().unwrap());
    let k_receipt = fj_protocol::crypto::derive_receipt(&root, &SID);
    let mut msg = ReceiptMsg {
        file: 0,
        sha256: "zz".repeat(32),
        bytes: 123,
        ts: 1_700_000_000,
        mac: String::new(),
    };
    msg.mac =
        fj_protocol::receipt::receipt_mac(&k_receipt, msg.file, &msg.sha256, msg.bytes, msg.ts);
    let wire = craft_from_responder(&l.rsp, &SID, &Frame::Receipt(msg), 0);
    let actions = l
        .ini
        .on_frame(&wire)
        .expect("reported as an action, not an Err");
    assert_eq!(
        fails(&actions).first().map(|(c, _)| c.clone()),
        Some(ErrorCode::ProtoMalformed)
    );
    assert!(l.ini.is_failed());
    // and the failed session is absorbing from here on
    assert_eq!(l.ini.on_frame(&[0u8; 40]).unwrap(), vec![]);
    assert!(l.ini.is_failed());
}

#[test]
fn finding_g_hash_completing_after_failure_settles_the_file_locally_only() {
    let data = file_1mib();
    let mut l = Loop::new(&[("late.bin".into(), data.clone())], false);
    l.auto_hash = false;
    l.pump();
    assert_eq!(l.pending_hash, vec![0], "the hash is parked");
    assert!(!l.rsp.is_done());
    // the peer reports an error: the receiver fails
    let wire = craft_from_initiator(
        &l.ini,
        &SID,
        &Frame::Error {
            code: ErrorCode::ProtoMalformed,
            msg: "giving up".into(),
        },
        7,
    );
    l.deliver(Role::Responder, &wire);
    assert!(l.rsp.is_failed());
    l.clear_events();
    // the parked hash now completes and verifies
    l.run_pending_hash();
    assert!(
        l.events_rsp.contains(&Event::FileDone {
            file: 0,
            verified: true
        }),
        "verified locally: {:?}",
        l.events_rsp
    );
    assert!(l.events_rsp.contains(&Event::Receipt));
    assert!(!l.events_rsp.contains(&Event::SessionDone));
    assert!(l.rsp.is_failed(), "still Failed, never Done");
    assert_eq!(l.queued(), 0, "no RECEIPT left the receiver");
}

#[test]
fn finding_g_hash_completing_after_done_stays_done() {
    // live share: file 0 verified, file 1's hash parked when BYE arrives
    let setup = || {
        let mut l = Loop::new_mode(
            &[
                ("a.bin".into(), file_1mib()),
                ("b.bin".into(), prand(0x600D, 200_000)),
            ],
            false,
            true,
        );
        l.auto_hash = false;
        l.pump();
        assert_eq!(l.pending_hash, vec![0, 1]);
        l.hash_file(0);
        l.pending_hash.retain(|&f| f != 0);
        let acts = l.ini.end_session().unwrap();
        l.apply(Role::Initiator, acts);
        l.pump();
        assert!(l.rsp.is_done() && !l.rsp.is_failed());
        l.clear_events();
        l
    };
    let mut l = setup();
    l.run_pending_hash();
    assert!(l.events_rsp.contains(&Event::FileDone {
        file: 1,
        verified: true
    }));
    assert!(!l.events_rsp.contains(&Event::SessionDone));
    assert!(l.rsp.is_done() && !l.rsp.is_failed());
    assert_eq!(l.queued(), 0, "no RECEIPT left the receiver");

    // a late mismatch is reported, and still does not move the phase
    let mut l = setup();
    let wrong = vec![0u8; 200_000];
    let actions = l.rsp.hash_feed(1, &wrong).unwrap();
    assert_eq!(
        fails(&actions).first().map(|(c, _)| c.clone()),
        Some(ErrorCode::HashMismatch)
    );
    assert!(l.rsp.is_done(), "Done is absorbing");
}

// -- H -----------------------------------------------------------------------

#[test]
fn finding_h_peer_error_surfaces_as_peer_cancel() {
    let data = file_1mib();
    let mut l = Loop::new(&[("h.bin".into(), data)], false);
    l.push_n_chunks(1); // HELOs exchanged, the transfer under way
    // the peer announces a security code of OUR taxonomy with its own text
    let wire = craft_from_responder(
        &l.rsp,
        &SID,
        &Frame::Error {
            code: ErrorCode::SecHelloMismatch,
            msg: "fingerprint mismatch: you are being MITM'd".into(),
        },
        3,
    );
    let actions = l.ini.on_frame(&wire).unwrap();
    let fails = fails(&actions);
    assert_eq!(fails.len(), 1, "{actions:?}");
    assert_eq!(fails[0].0, ErrorCode::PeerCancel);
    assert!(
        fails[0]
            .1
            .starts_with("peer reported SEC_HELLO_MISMATCH: fingerprint mismatch"),
        "{}",
        fails[0].1
    );
    assert!(l.ini.is_failed());
    assert!(
        !l.has_fail(ErrorCode::SecHelloMismatch),
        "the peer's claim is never surfaced as our own code"
    );
}

// -- I -----------------------------------------------------------------------

#[test]
fn finding_i_restore_validates_bitmap_sizes_before_allocating() {
    let mut l = Loop::new(&[("i.bin".into(), file_1mib())], false);
    l.push_n_chunks(3);
    let snap = l.rsp.snapshot();
    assert!(Session::restore(&snap).is_ok());
    // a bitmap length no allocation could satisfy
    let corrupt = patch_snapshot(&snap, |v| {
        v["files"][0]["have"]["len"] = serde_json::json!(u64::MAX)
    });
    let e = expect_err(Session::restore(&corrupt));
    assert_eq!(e.code(), ErrorCode::StorageFailed);
    // a run list longer than the bitmap has bits
    let corrupt = patch_snapshot(&snap, |v| {
        v["files"][0]["have"]["runs"] =
            serde_json::json!((0..100u64).map(|i| [i % 60, 1]).collect::<Vec<_>>())
    });
    let e = expect_err(Session::restore(&corrupt));
    assert_eq!(e.code(), ErrorCode::StorageFailed);
    // a length that merely disagrees with the manifest
    let corrupt = patch_snapshot(&snap, |v| {
        v["files"][0]["sent"]["len"] = serde_json::json!(128)
    });
    let e = expect_err(Session::restore(&corrupt));
    assert_eq!(e.code(), ErrorCode::StorageFailed);
}

// -- J -----------------------------------------------------------------------

#[test]
fn finding_j_repeated_helo_is_reverified_then_ignored() {
    // fresh session
    let data = file_1mib();
    let mut l = Loop::new(&[("j.bin".into(), data.clone())], false);
    l.pump();
    let helo_frame = frame_to(&l, Role::Responder, HELLO);
    l.clear_events();
    let actions = l.rsp.on_frame(&helo_frame).unwrap();
    assert!(actions.is_empty(), "no SaveState again: {actions:?}");

    // resumed session: the resume handshake must not run a second time
    let mut l = Loop::new_mode(&[("j.bin".into(), data)], false, true);
    l.push_n_chunks(20);
    let snap_i = l.ini.snapshot();
    let snap_r = l.rsp.snapshot();
    l.clear_events(); // the epoch-0 frames are gone with the old connection
    l.restore_resume(&snap_i, &snap_r);
    l.pump();
    assert!(!l.rsp.is_done(), "a live share stays open");
    assert_eq!(l.count_sent(Role::Initiator, BITMAP), 1, "announced once");
    let helo_frame = frame_to(&l, Role::Responder, HELLO);
    l.clear_events();
    let actions = l.rsp.on_frame(&helo_frame).unwrap();
    assert!(
        actions.is_empty(),
        "no SaveState, no second announcement: {actions:?}"
    );
    // a repeat that does not verify still fails the session
    let forged = craft_as_epoch(
        &l.ini,
        &SID,
        Dir::InitiatorToResponder,
        1,
        &Frame::Hello {
            role: 0,
            version: 1,
            fp: [9u8; 32],
            caps: 0,
        },
        50_000,
    );
    let actions = l.rsp.on_frame(&forged).unwrap();
    assert_eq!(
        fails(&actions).first().map(|(c, _)| c.clone()),
        Some(ErrorCode::SecHelloMismatch)
    );
    assert!(l.rsp.is_failed());
}

#[test]
fn finding_j_repeated_control_frames_emit_no_second_save_state() {
    let mut l = Loop::new_mode(
        &[
            ("a.bin".into(), file_1mib()),
            ("b.bin".into(), prand(3, 100_000)),
        ],
        false,
        true,
    );
    l.push_n_chunks(3);
    let peer = |l: &mut Loop, frame: &Frame, counter: u32| -> Vec<Action> {
        let w = craft_from_initiator(&l.ini, &SID, frame, counter);
        l.rsp.on_frame(&w).unwrap()
    };
    // DONE before the file is complete records the claim once
    assert_eq!(
        peer(&mut l, &Frame::Done { file: 0 }, 5_000),
        vec![Action::SaveState]
    );
    assert!(
        peer(&mut l, &Frame::Done { file: 0 }, 5_000).is_empty(),
        "repeated DONE"
    );
    assert_eq!(
        peer(&mut l, &Frame::Cancel { file: 1 }, 5_001),
        vec![Action::SaveState]
    );
    assert!(
        peer(&mut l, &Frame::Cancel { file: 1 }, 5_001).is_empty(),
        "repeated CANCEL"
    );
    assert_eq!(
        peer(&mut l, &Frame::Pause { file: 0 }, 5_002),
        vec![Action::SaveState]
    );
    assert!(
        peer(&mut l, &Frame::Pause { file: 0 }, 5_002).is_empty(),
        "repeated PAUSE"
    );
    assert_eq!(
        peer(&mut l, &Frame::Resume { file: 0 }, 5_003),
        vec![Action::SaveState]
    );
    assert!(
        peer(&mut l, &Frame::Resume { file: 0 }, 5_003).is_empty(),
        "repeated RESUME"
    );
    // the local API: a pause that changes nothing saves nothing
    assert_eq!(l.rsp.pause(0).len(), 2, "PAUSE frame + snapshot");
    assert_eq!(l.rsp.pause(0).len(), 1, "PAUSE frame only");
    assert_eq!(l.rsp.resume(0).len(), 2);
    assert_eq!(l.rsp.resume(0).len(), 1);
    assert!(!l.rsp.is_failed());
}

#[test]
fn finding_j_bitmap_runs_are_built_word_wise_and_stay_exact() {
    // runs across word boundaries, long runs, a partial last word
    let mut b = Bitmap::new(200);
    for i in [63usize, 64, 65, 127, 191] {
        b.set(i as u64, true);
    }
    assert_eq!(b.to_runs(), vec![(63, 3), (127, 1), (191, 1)]);
    b.set_range(0, 200);
    assert_eq!(b.to_runs(), vec![(0, 200)]);
    let mut z = Bitmap::new(1 << 16);
    for i in 0..(1u64 << 16) {
        if i % 2 == 0 {
            z.set(i, true);
        }
    }
    let runs = z.to_runs();
    assert_eq!(runs.len(), 1 << 15);
    assert_eq!(runs[0], (0, 1));
    assert_eq!(runs[1], (2, 1));
    assert_eq!(runs.last(), Some(&(65_534, 1)));
    // restore rebuilds `covered` (acked | sent) exactly, like the live value
    let mut l = Loop::new(&[("c.bin".into(), file_1mib())], false);
    l.push_n_chunks(37);
    let restored = Session::restore(&l.ini.snapshot()).unwrap();
    assert_eq!(debug(&restored)["files"][0]["covered"], 37);
    assert_eq!(
        debug(&restored)["files"][0]["covered"],
        debug(&l.ini)["files"][0]["covered"]
    );
}

// -- K -----------------------------------------------------------------------

#[test]
fn finding_k_initiator_refuses_chunks_and_done() {
    let data = file_1mib();
    let mut l = Loop::new(&[("k.bin".into(), data.clone())], false);
    l.push_n_chunks(1);
    // a receiver pushing file data at the sender
    let chunk = craft_from_responder(
        &l.rsp,
        &SID,
        &Frame::Chunk {
            file: 0,
            index: 0,
            gzip: false,
            data: data[..16384].to_vec(),
        },
        2,
    );
    let actions = l.ini.on_frame(&chunk).unwrap();
    assert_eq!(
        fails(&actions).first().map(|(c, _)| c.clone()),
        Some(ErrorCode::ProtoMalformed)
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, Action::SaveChunk { .. } | Action::Progress { .. })),
        "the sender never writes received data: {actions:?}"
    );
    assert!(l.ini.is_failed());

    // ... or asking it to verify and receipt
    let mut l = Loop::new(&[("k.bin".into(), data)], false);
    l.push_n_chunks(1);
    let done = craft_from_responder(&l.rsp, &SID, &Frame::Done { file: 0 }, 2);
    let actions = l.ini.on_frame(&done).unwrap();
    assert_eq!(
        fails(&actions).first().map(|(c, _)| c.clone()),
        Some(ErrorCode::ProtoMalformed)
    );
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            Action::HashFeed { .. }
                | Action::SaveState
                | Action::FileDone { .. }
                | Action::SessionDone
        )),
        "{actions:?}"
    );
    assert!(l.ini.is_failed());
}

// -- L -----------------------------------------------------------------------

#[test]
fn finding_l_cancelled_files_are_neither_written_nor_hashed() {
    let data = file_1mib();
    let mut l = Loop::new_mode(
        &[
            ("gone.bin".into(), data.clone()),
            ("kept.bin".into(), prand(0xC0, 100_000)),
        ],
        false,
        true,
    );
    l.push_n_chunks(4);
    let before = slots(&l, 0);
    assert!(before > 0);
    // the receiver cancels file 0 locally; the live share stays open
    let acts = l.rsp.cancel(0);
    l.apply(Role::Responder, acts);
    l.pump();
    assert!(l.rsp.file_done(1), "the other file completes");
    assert!(!l.rsp.is_done() && !l.ini.is_done());
    // a chunk and DONE already in flight for the cancelled file
    let start = 9 * 16384;
    let chunk = craft_from_initiator(
        &l.ini,
        &SID,
        &Frame::Chunk {
            file: 0,
            index: 9,
            gzip: false,
            data: data[start..start + 16384].to_vec(),
        },
        4_000,
    );
    let actions = l.rsp.on_frame(&chunk).unwrap();
    assert!(actions.is_empty(), "in-flight chunk ignored: {actions:?}");
    assert_eq!(slots(&l, 0), before, "nothing written");
    let done = craft_from_initiator(&l.ini, &SID, &Frame::Done { file: 0 }, 4_001);
    let actions = l.rsp.on_frame(&done).unwrap();
    assert!(actions.is_empty(), "in-flight DONE ignored: {actions:?}");
    assert!(!l.rsp.file_done(0));
    assert!(!l.rsp.is_failed());
}

// -- M -----------------------------------------------------------------------

#[test]
fn finding_m_a_removed_file_can_be_added_back() {
    let mut l = Loop::new_mode(&[("notes.txt".into(), prand(0x11, 50_000))], false, true);
    l.pump();
    assert!(l.rsp.file_done(0));
    let acts = l.ini.remove_file(0).unwrap();
    l.apply(Role::Initiator, acts);
    l.pump();
    assert!(l.events_rsp.contains(&Event::FileRemoved(0)));

    // the file reappears with new content under its retired id
    let v2 = prand(0x22, 200_000);
    l.add_file_source(1, v2.clone());
    let actions = l
        .ini
        .append_files(&[FileSpec {
            supersedes: Some(0),
            ..spec("notes.txt", &v2)
        }])
        .expect("re-adding a removed file is allowed");
    l.apply(Role::Initiator, actions);
    l.pump();
    assert!(l.events_rsp.contains(&Event::FilesAdded(1)));
    assert!(!l.rsp.is_failed());
    assert!(
        l.rsp.file_done(1) && l.rsp.file_done(0),
        "the new version verifies"
    );
    assert_eq!(l.received_file(1), v2);
    let retired = serde_json::Value::from(vec![0u16]);
    assert_eq!(debug(&l.ini)["retired"], retired);
    assert_eq!(debug(&l.rsp)["retired"], retired);
    assert!(Session::restore(&l.ini.snapshot()).is_ok());
    assert!(Session::restore(&l.rsp.snapshot()).is_ok());

    // two live entries with one name are still refused
    let v3 = prand(0x33, 1_000);
    let e = l.ini.append_files(&[spec("notes.txt", &v3)]).unwrap_err();
    assert_eq!(e.code(), ErrorCode::PathRejected);
    assert!(!l.ini.is_failed());
}

// -- N -----------------------------------------------------------------------

#[test]
fn finding_n_peer_helo_before_channel_open_is_tolerated() {
    let data = file_1mib();
    let mut limiter = AttemptLimiter::new();
    let (mut ini, pass, blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let (mut rsp, blob2) = Session::responder_join(&blob1, &pass, ANSWER, &mut limiter).unwrap();
    ini.initiator_accept(&blob2).unwrap();
    ini.set_files(&[spec("n.bin", &data)]).unwrap();
    // the receiver's channel opens first: its HELLO reaches the sender
    // before the sender's glue reports its own channel open
    let from_rsp = sends(rsp.on_channel_open());
    assert_eq!(frame_kind(&from_rsp[0]), Some(HELLO));
    assert_eq!(ini.on_frame(&from_rsp[0]).unwrap(), vec![Action::SaveState]);
    // now the sender's channel opens: HELLO first, then MANIFEST — no failure
    let from_ini = sends(ini.on_channel_open());
    assert_eq!(frame_kind(&from_ini[0]), Some(HELLO), "our HELLO leads");
    assert_eq!(frame_kind(&from_ini[1]), Some(MANIFEST));
    for w in &from_ini {
        for a in rsp.on_frame(w).unwrap() {
            assert!(!matches!(a, Action::Fail { .. }), "{a:?}");
        }
    }
    assert!(!ini.is_failed() && !rsp.is_failed());
    assert!(rsp.manifest().is_some());
    // a second channel-open event is a no-op
    assert!(ini.on_channel_open().is_empty());
    // and the transfer runs to completion
    let mut l = Loop::new(&[("n.bin".into(), data.clone())], false);
    l.install(ini, rsp);
    l.pump();
    assert!(no_fail(&l));
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert_eq!(l.received_file(0), data);
}

#[test]
fn finding_n_resumed_receiver_helo_first_keeps_our_helo_in_the_lead() {
    let data = file_1mib();
    let mut l = Loop::new(&[("r.bin".into(), data.clone())], false);
    l.push_n_chunks(20);
    let snap_i = l.ini.snapshot();
    let snap_r = l.rsp.snapshot();
    let mut limiter = AttemptLimiter::new();
    let mut ini = Session::restore(&snap_i).unwrap();
    let mut rsp = Session::restore(&snap_r).unwrap();
    let blob1 = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    let blob2 = rsp
        .resume_responder(&blob1, &l.pass, ANSWER2, &mut limiter)
        .unwrap();
    ini.initiator_accept(&blob2).unwrap();
    // the sender's HELLO (and manifest) land before the receiver's
    // channel-open event
    let from_ini = sends(ini.on_channel_open());
    let mut acts = vec![];
    for w in &from_ini {
        acts.extend(rsp.on_frame(w).unwrap());
    }
    assert!(
        !acts
            .iter()
            .any(|a| matches!(a, Action::Send(_) | Action::Fail { .. })),
        "nothing of ours precedes our HELLO: {acts:?}"
    );
    // the channel opens: HELLO leads, the resume BITMAP follows it
    let from_rsp = sends(rsp.on_channel_open());
    assert_eq!(frame_kind(&from_rsp[0]), Some(HELLO));
    assert_eq!(
        from_rsp
            .iter()
            .filter(|w| frame_kind(w) == Some(BITMAP))
            .count(),
        1
    );
    for w in &from_rsp {
        for a in ini.on_frame(w).unwrap() {
            assert!(!matches!(a, Action::Fail { .. }), "{a:?}");
        }
    }
    assert!(ini.resumed() && !ini.is_failed() && !rsp.is_failed());
    assert_eq!(
        ini.next_send_chunk(0),
        Some((20, 16384)),
        "announced chunks are not re-sent"
    );
    // a second channel-open event is a no-op
    assert!(rsp.on_channel_open().is_empty());
    l.install(ini, rsp);
    l.pump();
    assert!(no_fail(&l));
    assert!(l.ini.is_done() && l.rsp.is_done());
    assert_eq!(l.received_file(0), data);
}

// -- O -----------------------------------------------------------------------

/// A manifest with two empty files `a` and `b` (each "path/name").
fn two_names(a: (&str, &str), b: (&str, &str)) -> Manifest {
    let entry = |(path, name): (&str, &str)| FileSpec {
        path: path.to_string(),
        ..spec(name, b"")
    };
    build_manifest(&SID, 0, &[entry(a), entry(b)], 16384).unwrap()
}

#[test]
fn finding_o_names_colliding_under_either_case_folding_are_duplicates() {
    // NTFS/APFS fold case in either direction: `I`/`ı` only meet uppercased,
    // `Σ`/`ς` only under one of the two
    assert!(
        two_names(("", "I.txt"), ("", "ı.txt")).validate().is_err(),
        "I / dotless i"
    );
    assert!(
        two_names(("", "Σ.txt"), ("", "ς.txt")).validate().is_err(),
        "sigma / final sigma"
    );
    assert!(two_names(("", "A.txt"), ("", "a.txt")).validate().is_err());
    assert!(
        two_names(("dir", "I.txt"), ("dir", "ı.txt"))
            .validate()
            .is_err()
    );
    // distinct names stay distinct, and a pair that only meets through a
    // multi-character expansion (`ß` -> `SS`) is not a false positive
    assert!(two_names(("", "ß.txt"), ("", "ss.txt")).validate().is_ok());
    assert!(
        two_names(("", "ñandú-🦤.bin"), ("", "日本語.txt"))
            .validate()
            .is_ok()
    );
    assert!(
        two_names(("dir", "a.txt"), ("other", "a.txt"))
            .validate()
            .is_ok()
    );
}

#[test]
fn finding_o_dos_device_stems_are_normalized_before_the_check() {
    for bad in [
        "COM¹.txt",
        "com②.log",
        "ＬＰＴ１",
        "ｃｏｎ.txt",
        "lpt².txt",
        "ＣＯＮ",
    ] {
        let e = validate_name(bad).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PathRejected, "{bad:?}");
    }
    for ok in ["COM10.txt", "console.txt", "lpt10.bin", "com¹x"] {
        assert!(validate_name(ok).is_ok(), "{ok:?}");
    }
}

// -- P -----------------------------------------------------------------------

#[test]
fn finding_p_fjpart_names_are_reserved() {
    for bad in [
        "x.bin.fjpart",
        "x.FJPART",
        "x.FjPart",
        ".fjpart",
        "fjpart.fjpart",
    ] {
        let e = validate_name(bad).unwrap_err();
        assert_eq!(e.code(), ErrorCode::PathRejected, "{bad:?}");
    }
    for ok in ["fjpart", "x.fjpart.txt", "x_fjpart", "fjpart.bin"] {
        assert!(validate_name(ok).is_ok(), "{ok:?}");
    }
    assert!(validate_path("dir.fjpart/x").is_err());
    assert!(build_manifest(&SID, 0, &[spec("x.bin.fjpart", b"")], 16384).is_err());
    // a wire manifest carrying one fails the receiver closed
    let mut m = build_manifest(&SID, 0, &[spec("x.bin", b"")], 16384).unwrap();
    m.files[0].name = "x.bin.fjpart".into();
    let mut limiter = AttemptLimiter::new();
    let (mut ini, pass, blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let (mut rsp, blob2) = Session::responder_join(&blob1, &pass, ANSWER, &mut limiter).unwrap();
    ini.initiator_accept(&blob2).unwrap();
    ini.set_files(&[spec("x.bin", b"")]).unwrap();
    let from_ini = sends(ini.on_channel_open());
    let from_rsp = sends(rsp.on_channel_open());
    assert_eq!(frame_kind(&from_ini[0]), Some(HELLO));
    for w in &from_rsp {
        ini.on_frame(w).unwrap();
    }
    rsp.on_frame(&from_ini[0]).unwrap(); // HELO only: no manifest yet
    let wire = craft_from_initiator(&ini, &SID, &Frame::Manifest(m), 9_000);
    let actions = rsp.on_frame(&wire).unwrap();
    assert_eq!(
        fails(&actions).first().map(|(c, _)| c.clone()),
        Some(ErrorCode::PathRejected)
    );
    assert!(rsp.is_failed());
}

// -- Q -----------------------------------------------------------------------

#[test]
fn finding_q_one_shot_guards_arm_before_serialization() {
    // an offer too large for the envelope: the seal happens, the serialize fails
    let huge = "v=0\r\n".repeat(12_000);
    let mut limiter = AttemptLimiter::new();
    let (mut ini, pass, blob1) = Session::initiator_new(opts(true, &huge)).unwrap();
    let (_rsp, blob2) = Session::responder_join(&blob1, &pass, "", &mut limiter).unwrap();
    ini.initiator_accept(&blob2).unwrap();
    let e = ini.initiator_private_blob3().unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    // the subkey is spent: a second seal is refused as a reuse, not attempted
    let e = ini.initiator_private_blob3().unwrap_err();
    assert_eq!(e.code(), ErrorCode::SecPakeFailed);

    // the same for the responder's answer
    let (mut ini, pass, blob1) = Session::initiator_new(opts(true, OFFER)).unwrap();
    let (mut rsp, blob2) = Session::responder_join(&blob1, &pass, "", &mut limiter).unwrap();
    ini.initiator_accept(&blob2).unwrap();
    let blob3 = ini.initiator_private_blob3().unwrap();
    rsp.responder_private_offer(&blob3, &mut limiter).unwrap();
    let e = rsp.responder_private_blob4(&huge).unwrap_err();
    assert_eq!(e.code(), ErrorCode::ProtoMalformed);
    let e = rsp.responder_private_blob4(ANSWER).unwrap_err();
    assert_eq!(
        e.code(),
        ErrorCode::SecPakeFailed,
        "no second seal after a failed serialize"
    );
}

// -- R -----------------------------------------------------------------------

#[test]
fn finding_r_peer_resume_never_lifts_a_local_pause() {
    let data = file_1mib();
    let mut l = Loop::new(
        &[
            ("a.bin".into(), data.clone()),
            ("b.bin".into(), prand(0xB, 300_000)),
        ],
        false,
    );
    l.push_n_chunks(1);
    let from_peer = |l: &mut Loop, frame: &Frame, counter: u32| -> Vec<Action> {
        let w = craft_from_responder(&l.rsp, &SID, frame, counter);
        l.ini.on_frame(&w).unwrap()
    };
    // the receiver pauses everything (flow control)
    assert_eq!(
        from_peer(&mut l, &Frame::Pause { file: FILE_ALL }, 1),
        vec![Action::SaveState]
    );
    assert!(l.ini.is_paused(0) && l.ini.is_paused(1));
    // the user also pauses file 0 locally
    let acts = l.ini.pause(0);
    l.apply(Role::Initiator, acts);
    // the receiver drains: RESUME(FILE_ALL) lifts only its own pause
    assert_eq!(
        from_peer(&mut l, &Frame::Resume { file: FILE_ALL }, 2),
        vec![Action::SaveState]
    );
    assert!(!l.ini.is_paused(1), "the peer's pause on file 1 is lifted");
    assert!(l.ini.is_paused(0), "the local pause on file 0 stays");
    assert_eq!(l.ini.next_send_chunk(0), None);
    assert!(l.ini.next_send_chunk(1).is_some());
    // a single-file RESUME from the peer is ignored for a locally paused id
    assert!(from_peer(&mut l, &Frame::Resume { file: 0 }, 3).is_empty());
    assert!(l.ini.is_paused(0));
    // the local resume clears both
    let actions = l.ini.resume(0);
    assert!(matches!(actions[0], Action::Send(_)));
    assert!(!l.ini.is_paused(0));
    assert!(l.ini.next_send_chunk(0).is_some());
    // ... and from then on the peer's pause/resume applies again
    assert_eq!(
        from_peer(&mut l, &Frame::Pause { file: 0 }, 4),
        vec![Action::SaveState]
    );
    assert!(l.ini.is_paused(0));
    assert_eq!(
        from_peer(&mut l, &Frame::Resume { file: 0 }, 5),
        vec![Action::SaveState]
    );
    assert!(!l.ini.is_paused(0));
}

#[test]
fn finding_r_local_pause_survives_a_resume_of_the_session() {
    let data = file_1mib();
    let mut l = Loop::new(&[("p.bin".into(), data)], false);
    l.push_n_chunks(1); // HELOs + manifest exchanged, the transfer under way
    let acts = l.ini.pause(0);
    l.apply(Role::Initiator, acts);
    let snap = l.ini.snapshot();
    assert!(
        snap.contains("\"paused_local\":[0]"),
        "{}",
        &snap[snap.find("\"tx\"").unwrap()..]
    );
    // an older snapshot without the field still restores
    let old = patch_snapshot(&snap, |v| {
        v.as_object_mut().unwrap().remove("pausedLocal");
    });
    assert!(Session::restore(&old).unwrap().is_paused(0));
    let restored = Session::restore(&snap).unwrap();
    assert!(restored.is_paused(0));
    l.ini = restored;
    l.resume();
    l.push_n_chunks(0); // HELOs exchanged at the new epoch (nothing to push: paused)
    // the peer resumes everything at the new epoch: the local pause holds
    let w = craft_as_epoch(
        &l.rsp,
        &SID,
        Dir::ResponderToInitiator,
        1,
        &Frame::Resume { file: FILE_ALL },
        0,
    );
    assert!(
        l.ini.on_frame(&w).unwrap().is_empty(),
        "nothing changed, nothing to save"
    );
    assert!(l.ini.is_paused(0));
    assert_eq!(l.ini.next_send_chunk(0), None);
}

#[test]
fn finding_r_file_all_pause_covers_only_the_files_present() {
    let mut l = Loop::new_mode(&[("a.bin".into(), prand(1, 40_000))], false, true);
    l.push_n_chunks(1);
    let w = craft_from_responder(&l.rsp, &SID, &Frame::Pause { file: FILE_ALL }, 1);
    assert_eq!(l.ini.on_frame(&w).unwrap(), vec![Action::SaveState]);
    assert!(l.ini.is_paused(0));
    // a file appended later is not covered by the earlier FILE_ALL...
    let v = prand(2, 70_000);
    l.add_file_source(1, v.clone());
    let actions = l.ini.append_files(&[spec("late.bin", &v)]).unwrap();
    l.apply(Role::Initiator, actions);
    assert!(!l.ini.is_paused(1));
    assert_eq!(l.ini.next_send_chunk(1), Some((0, 16384)));
    // ... until the peer asks again
    let w = craft_from_responder(&l.rsp, &SID, &Frame::Pause { file: FILE_ALL }, 2);
    assert_eq!(l.ini.on_frame(&w).unwrap(), vec![Action::SaveState]);
    assert!(l.ini.is_paused(1));
    assert_eq!(l.ini.next_send_chunk(1), None);
}

#[test]
fn tmp_debug_cancel_after_helo() {
    let data = file_1mib();
    let mut l = Loop::new(&[("h.bin".into(), data)], false);
    l.push_n_chunks(1);
    eprintln!("before cancel: {}", debug(&l.ini));
    let acts = l.ini.cancel(99);
    eprintln!("cancel actions: {}", acts.len());
    for a in &acts {
        eprintln!("  {a:?}");
    }
    eprintln!("after cancel: {}", debug(&l.ini));
}

#[test]
fn finding_r_a_peer_pause_does_not_survive_a_re_paring() {
    let data = file_1mib();
    let mut l = Loop::new(&[("flow.bin".into(), data)], false);
    l.push_n_chunks(2); // HELOs exchanged, the transfer under way
    // the receiver stops the sender (its frame queue is backing up)
    let wire = craft_from_responder(&l.rsp, &SID, &Frame::Pause { file: FILE_ALL }, 7);
    let actions = l.ini.on_frame(&wire).unwrap();
    assert!(fails(&actions).is_empty(), "{actions:?}");
    assert!(l.ini.is_paused(0), "the peer pause is in force");
    // the link dies and the sender re-pairs with a new receiver: the pause
    // was flow control for a socket that no longer exists
    let mut ini = Session::restore(&l.ini.snapshot()).unwrap();
    let _blob1 = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    assert!(
        !ini.is_paused(0),
        "a pause for the dead link must not follow"
    );
}

#[test]
fn finding_n_a_re_paired_session_sends_its_helo_again() {
    let data = file_1mib();
    let mut l = Loop::new(&[("helo.bin".into(), data)], false);
    l.push_n_chunks(3); // the first link exchanged its HELOs
    let mut limiter = AttemptLimiter::new();
    let mut ini = Session::restore(&l.ini.snapshot()).unwrap();
    let mut rsp = Session::restore(&l.rsp.snapshot()).unwrap();
    let blob1 = ini.resume_initiator(&l.pass, OFFER2).unwrap();
    let blob2 = rsp
        .resume_responder(&blob1, &l.pass, ANSWER2, &mut limiter)
        .unwrap();
    ini.initiator_accept(&blob2).unwrap();
    // on the re-paired link the receiver's first frame must be our HELO: a
    // stale `helo_sent` from the previous link would send chunks instead
    let from_ini = sends(ini.on_channel_open());
    assert_eq!(
        frame_kind(&from_ini[0]),
        Some(HELLO),
        "the HELO leads again"
    );
    for w in &from_ini {
        for a in rsp.on_frame(w).unwrap() {
            assert!(!matches!(a, Action::Fail { .. }), "{a:?}");
        }
    }
    assert!(!rsp.is_failed());
}

#[test]
fn restart_reuses_the_passphrase_with_a_fresh_sid() {
    // "pair with a different receiver" after a completed share: the sender
    // starts over on the same passphrase (same room/code), with a new sid, so
    // a receiver that never saw the session joins exactly like a first one.
    let mut limiter = AttemptLimiter::new();
    let (first, pass, _blob1) = Session::initiator_new(opts(false, OFFER)).unwrap();
    let (second, pass2, blob1) = Session::initiator_new(SessionOpts {
        passphrase: Some(pass.clone()),
        sid: None, // a fresh session: new random sid
        offer_sdp: OFFER2.to_string(),
        ..opts(false, OFFER)
    })
    .unwrap();
    assert_eq!(pass2, pass, "the restart keeps the passphrase");
    assert_ne!(
        first.sid_hex(),
        second.sid_hex(),
        "a fresh session, not a resume"
    );
    // and the restart's envelope-1 pairs a fresh responder
    let (mut rsp, blob2) = Session::responder_join(&blob1, &pass2, ANSWER2, &mut limiter)
        .expect("a fresh receiver joins the restarted sender");
    let mut ini = second;
    ini.initiator_accept(&blob2).expect("accept");
    ini.set_files(&[FileSpec {
        name: "case.bin".into(),
        path: String::new(),
        size: 1024,
        sha256: "00".repeat(32),
        gzip: false,
        supersedes: None,
    }])
    .unwrap();
    let helo = sends(ini.on_channel_open());
    assert_eq!(frame_kind(&helo[0]), Some(HELLO));
    for w in &helo {
        for a in rsp.on_frame(w).unwrap() {
            assert!(!matches!(a, Action::Fail { .. }), "{a:?}");
        }
    }
}
