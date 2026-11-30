//! Live-share capability gating: every live-share frame must be honoured by
//! BOTH sides. A receiver that did not opt in (`set_local_caps(0)`) fails
//! closed on APPEND/REMOVE/BYE, and a sender that did not opt in refuses to
//! produce them.

mod common;

use common::{ANSWER, OFFER, craft_from_initiator, sha256_hex};
use fj_protocol::manifest::FileSpec;
use fj_protocol::pake::AttemptLimiter;
use fj_protocol::session::{Action, Session, SessionOpts};
use std::collections::VecDeque;

const SID: [u8; 16] = [7u8; 16];

fn spec(name: &str, data: &[u8]) -> FileSpec {
    FileSpec {
        name: name.into(),
        path: String::new(),
        size: data.len() as u64,
        sha256: sha256_hex(data),
        gzip: false,
        supersedes: None,
    }
}

/// Paired (keys derived, channel not yet opened) initiator + responder.
fn paired(live: bool) -> (Session, Session, String) {
    let mut limiter = AttemptLimiter::new();
    let (mut ini, passphrase, blob1) = Session::initiator_new(SessionOpts {
        words: 6,
        private3: false,
        chunk_size: 16384,
        channels: 1,
        sid: Some(SID),
        offer_sdp: OFFER.into(),
        passphrase: None,
    })
    .expect("initiator");
    let (rsp, blob2) =
        Session::responder_join(&blob1, &passphrase, ANSWER, &mut limiter).expect("responder");
    ini.initiator_accept(&blob2).expect("accept");
    ini.set_files_live(&[spec("a.txt", b"hello")], live)
        .expect("set_files");
    (ini, rsp, passphrase)
}

fn opens(s: &mut Session) -> VecDeque<Vec<u8>> {
    let mut q = VecDeque::new();
    for a in s.on_channel_open() {
        if let Action::Send(b) = a {
            q.push_back(b);
        }
    }
    q
}

/// Deliver every frame in `from` to `to`; returns the actions produced.
fn deliver(
    from: VecDeque<Vec<u8>>,
    to: &mut Session,
) -> std::result::Result<Vec<Action>, fj_protocol::Error> {
    let mut out = Vec::new();
    for w in from {
        out.extend(to.on_frame(&w)?);
    }
    Ok(out)
}

/// An APPEND frame encrypted with `ini`'s initiator->responder key, exactly
/// as a sender that ignores the receiver's HELO capabilities would send it.
/// The receiver takes the counter from the header (D4), so any unused value
/// works.
fn crafted_append(ini: &Session, entries: Vec<fj_protocol::FileEntry>) -> Vec<u8> {
    craft_from_initiator(ini, &SID, &fj_protocol::Frame::Append(entries), 1_000_000)
}

#[test]
fn receiver_without_caps_fails_closed_on_append() {
    let (mut ini, mut rsp, _) = paired(false);
    rsp.set_local_caps(0).expect("caps before open");
    let qi = opens(&mut ini);
    let qr = opens(&mut rsp);
    deliver(qr, &mut ini).expect("HELO ok");
    deliver(qi, &mut rsp).expect("HELO + MANIFEST ok");
    assert!(!rsp.is_failed());

    let entry = fj_protocol::manifest::build_entry(1, &spec("sneaky", b"x"), 16384).expect("entry");
    let mut frames = VecDeque::new();
    frames.push_back(crafted_append(&ini, vec![entry]));
    let actions = deliver(frames, &mut rsp).expect("frame delivered");
    let failed = actions.iter().any(|a| {
        matches!(
            a,
            Action::Fail {
                code: fj_protocol::ErrorCode::ProtoMalformed,
                ..
            }
        )
    });
    assert!(
        failed && rsp.is_failed(),
        "APPEND must fail the session closed"
    );
}

#[test]
fn honest_sender_refuses_append_towards_peer_without_caps() {
    let (mut ini, mut rsp, _) = paired(false);
    rsp.set_local_caps(0).expect("caps before open");
    let qi = opens(&mut ini);
    let qr = opens(&mut rsp);
    deliver(qr, &mut ini).expect("HELO ok");
    deliver(qi, &mut rsp).expect("HELO + MANIFEST ok");
    let err = ini
        .append_files(&[spec("b.txt", b"b")])
        .expect_err("peer advertised no APPEND");
    assert_eq!(err.code(), fj_protocol::ErrorCode::ProtoMalformed);
    assert!(!rsp.is_failed(), "nothing was sent");
}

#[test]
fn sender_without_caps_refuses_live_share() {
    let (mut ini, mut rsp, _) = paired(false);
    ini.set_local_caps(0).expect("caps before open");
    let qi = opens(&mut ini);
    let qr = opens(&mut rsp);
    deliver(qr, &mut ini).expect("HELO ok");
    deliver(qi, &mut rsp).expect("HELO + MANIFEST ok");
    assert!(ini.append_files(&[spec("b.txt", b"b")]).is_err());
    assert!(ini.remove_file(0).is_err());
    assert!(ini.end_session().is_err());
}

#[test]
fn live_share_requires_local_caps() {
    let (mut ini, _, _) = paired(false);
    ini.set_local_caps(0).expect("caps before open");
    let err = ini
        .set_files_live(&[spec("a.txt", b"hello")], true)
        .expect_err("live manifest without CAPS_LIVE");
    assert_eq!(err.code(), fj_protocol::ErrorCode::ProtoMalformed);
}

#[test]
fn caps_must_precede_channel_open() {
    let (mut ini, _, _) = paired(false);
    let _ = opens(&mut ini);
    assert!(ini.set_local_caps(0).is_err());
}

#[test]
fn live_manifest_is_one_shot_when_receiver_did_not_opt_in() {
    let (mut ini, mut rsp, _) = paired(true);
    rsp.set_local_caps(0).expect("caps before open");
    let qi = opens(&mut ini);
    let qr = opens(&mut rsp);
    deliver(qr, &mut ini).expect("HELO ok");
    let mut written = Vec::new();
    let mut pending: VecDeque<Action> = deliver(qi, &mut rsp).expect("HELO + MANIFEST ok").into();
    // the sender pushes the file's single chunk; DONE rides along
    let (index, len) = ini.next_send_chunk(0).expect("one chunk to push");
    let (w, a) = ini
        .push_chunk_data(0, index, &b"hello"[..len as usize])
        .expect("push");
    let mut qc = VecDeque::new();
    qc.push_back(w);
    for y in a {
        if let Action::Send(b) = y {
            qc.push_back(b);
        }
    }
    pending.extend(deliver(qc, &mut rsp).expect("chunk + DONE ok"));
    let mut qrsp = VecDeque::new();
    loop {
        while let Some(a) = pending.pop_front() {
            match a {
                Action::Send(b) => qrsp.push_back(b),
                Action::SaveChunk { data, .. } => written.push(data),
                Action::HashFeed { file } => {
                    let buf = written.concat();
                    pending.extend(rsp.hash_feed(file, &buf).expect("hash"));
                }
                Action::SessionDone => {
                    assert!(rsp.is_done(), "receiver settles without CAPS_LIVE");
                    return;
                }
                Action::Progress { .. }
                | Action::FileDone { .. }
                | Action::Receipt(_)
                | Action::SaveState => {}
                other => panic!("unexpected action {other:?}"),
            }
        }
        if qrsp.is_empty() {
            break;
        }
        pending.extend(deliver(qrsp, &mut ini).expect("receipt ok"));
        qrsp = VecDeque::new();
    }
    panic!("receiver never reached SessionDone");
}
