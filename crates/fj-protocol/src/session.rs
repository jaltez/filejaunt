//! Sans-IO transfer state machine.
//!
//! The glue (CLI / WASM web client) owns WebRTC, files and timers; this
//! module owns everything protocol: pairing, HELO verification, manifest,
//! chunk scheduling (sequential-first; holes-first after a resume BITMAP),
//! pause/resume/cancel, receipts and session snapshots.
//!
//! All outbound frames are returned as already-encrypted wire bytes in
//! `Action::Send` (header in the clear, payload AES-GCM with the
//! direction/epoch key and the session's tx counter), so the glue can never
//! desynchronize counters.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use crate::bitmap::{Bitmap, BitmapJson};
use crate::crypto::{self, Dir, Key32};
use crate::envelope::{Envelope1, Envelope2, Envelope3, Envelope4, PairingMode, validate_env1};
use crate::error::{Error, ErrorCode, Result, err};
use crate::frame::{CAPS_APPEND, CAPS_LIVE, CAPS_SYNC, Frame, FrameType};
use crate::manifest::{FileSpec, Manifest, build_entry, build_manifest, validate_entry};
use crate::pake::{AttemptLimiter, PakeSide};
use crate::receipt::{Receipt, ReceiptMsg};
use crate::{
    FILE_ALL, MANIFEST_INLINE_MAX, MANIFEST_MAX_BYTES, MAX_CHUNK_DATA, MAX_CONTROL_FRAME,
    MAX_TEXT_BYTES, PROTOCOL_VERSION, SAVE_EVERY_CHUNKS, WORDS_DEFAULT, words,
};

use crate::crypto::Dir::{InitiatorToResponder, ResponderToInitiator};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// Sender: creates the offer, pushes chunks. SPAKE2 side A.
    Initiator,
    /// Receiver: joins, writes files. SPAKE2 side B.
    Responder,
}

/// Options for a fresh initiator session.
#[derive(Debug, Clone)]
pub struct SessionOpts {
    /// Words in the generated passphrase (4..=12, default 6).
    pub words: usize,
    /// Private 3-step pairing (SDP never in clear).
    pub private3: bool,
    /// Chunk size (CHUNK_SIZE_DEFAULT or negotiated CHUNK_SIZE_LARGE).
    pub chunk_size: u32,
    /// Data channels to announce (1 or CHANNELS_MAX).
    pub channels: usize,
    /// Deterministic sid (test vectors only; None = OsRng).
    pub sid: Option<[u8; 16]>,
    /// The offer SDP created by the glue BEFORE pairing starts.
    pub offer_sdp: String,
    /// Reuse an existing passphrase (a fresh session of the same share:
    /// new sid, same code/room). None generates `words` new words.
    pub passphrase: Option<String>,
}

impl Default for SessionOpts {
    fn default() -> Self {
        SessionOpts {
            words: WORDS_DEFAULT,
            private3: false,
            chunk_size: crate::CHUNK_SIZE_DEFAULT,
            channels: 1,
            sid: None,
            offer_sdp: String::new(),
            passphrase: None,
        }
    }
}

/// Instructions to the glue. `Send` carries encrypted wire bytes ready for
/// the DataChannel.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Send(Vec<u8>),
    /// Persist `session.snapshot()` now.
    SaveState,
    /// Write decrypted (and decompressed) chunk data at the file's chunk index.
    SaveChunk {
        file: u16,
        index: u64,
        data: Vec<u8>,
    },
    /// Re-read the completed file from storage and feed `hash_feed`.
    HashFeed {
        file: u16,
    },
    /// done/total in bytes; wire_bytes attributed to this file.
    Progress {
        file: u16,
        done: u64,
        total: u64,
        wire_bytes: u64,
        resumed: bool,
    },
    /// Receiver: file complete and hash-verified. Sender: receipt accepted.
    FileDone {
        file: u16,
        sha256: [u8; 32],
        verified: bool,
    },
    EmitText(String),
    /// Live share: the peer appended files; entries carry name/path/size.
    FilesAdded(Vec<crate::manifest::FileEntry>),
    /// Live share (M4): the sender removed this file. The receiver keeps
    /// whatever it already has and marks it as removed.
    FileRemoved {
        file: u16,
    },
    Receipt(Receipt),
    SessionDone,
    Fail {
        code: ErrorCode,
        msg: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Keys derived, SDPs known; waiting for the DataChannel to open.
    Paired,
    /// Channel open, HELO sent; peer HELO may still be pending.
    HeloPending,
    /// Both HELOs verified.
    Active,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FileSnap {
    id: u16,
    #[serde(default)]
    sent: Option<BitmapJson>,
    #[serde(default)]
    acked: Option<BitmapJson>,
    #[serde(default)]
    have: Option<BitmapJson>,
    #[serde(default)]
    done_claimed: bool,
    #[serde(default)]
    done_sent: bool,
    #[serde(default)]
    file_done: bool,
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    receipt_sent: bool,
    #[serde(default)]
    bytes_moved: u64,
    #[serde(default)]
    wire_bytes: u64,
    #[serde(default)]
    dups: u64,
    #[serde(default)]
    gzip: Option<bool>,
    /// R1: the RECEIPT this side produced for the file (responder only).
    /// Absent on snapshots written before it was persisted.
    #[serde(default)]
    receipt: Option<ReceiptMsg>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Snapshot {
    v: u8,
    role: Role,
    sid: String,
    epoch: u32,
    #[serde(default)]
    private3: bool,
    #[serde(default = "one_channel")]
    channels: usize,
    manifest: Option<Manifest>,
    tx: u32,
    rx: u32,
    ctrl_seq: u32,
    #[serde(default)]
    resumed: bool,
    files: Vec<FileSnap>,
    paused: Vec<u16>,
    /// Ids paused through the local API (a peer RESUME never lifts them);
    /// absent in snapshots written before it existed.
    #[serde(default)]
    paused_local: Vec<u16>,
    cancelled: Vec<u16>,
    /// M4: files retired by REMOVE or superseded by a later append.
    #[serde(default)]
    retired: Vec<u16>,
}

/// Per-file live state shared by both roles (fields used per role).
struct FileState {
    id: u16,
    /// Sender: chunks pushed this epoch.
    sent: Bitmap,
    /// Sender: chunks the receiver confirmed (BITMAP).
    acked: Bitmap,
    /// Sender: acked | sent, maintained incrementally (O(1) completion test).
    covered: Bitmap,
    covered_ones: u64,
    /// Sender: next index to consider in the send plan (O(1) amortized).
    cursor: u64,
    /// Receiver: chunks written.
    have: Bitmap,
    have_ones: u64,
    done_claimed: bool,
    done_sent: bool,
    file_done: bool,
    verified: bool,
    receipt_sent: bool,
    bytes_moved: u64,
    wire_bytes: u64,
    dups: u64,
    gzip: Option<bool>,
    /// Responder: the RECEIPT sent for this file, kept so a resume can
    /// re-send it when the initiator never saw it (R1).
    receipt: Option<ReceiptMsg>,
}

/// R2: multi-part MANIFEST being reassembled (responder).
struct ManifestRx {
    total_len: usize,
    parts: usize,
    /// Part payloads indexed by seq; `None` = not received (yet).
    data: Vec<Option<Vec<u8>>>,
    /// Parts received so far; parts arrive in order, so this is the seq of
    /// the next part still expected.
    got: usize,
}

/// R2: number of MANIFEST_PARTs a serialized manifest of `total_len` bytes
/// is cut into (only called above `MANIFEST_INLINE_MAX`).
fn manifest_parts(total_len: usize) -> usize {
    total_len.div_ceil(MANIFEST_INLINE_MAX)
}

/// Runs of set bits carried by one BITMAP frame. Each run serialises to at
/// most ~24 bytes of JSON (chunk indices stay below 2^27), so 2000 runs
/// fit `MAX_CONTROL_FRAME` with room to spare; a more fragmented `have`
/// travels as several frames the initiator merges.
const BITMAP_RUNS_PER_FRAME: usize = 2000;

impl ManifestRx {
    /// Assembler for a MANIFEST_BEGIN, or `None` on parameters no sender
    /// may produce: empty or above `MANIFEST_MAX_BYTES`, or a part count
    /// other than `ceil(total_len / MANIFEST_INLINE_MAX)` (every part but
    /// the last is exactly `MANIFEST_INLINE_MAX` bytes).
    fn new(total_len: usize, parts: usize) -> Option<ManifestRx> {
        if total_len == 0 || total_len > MANIFEST_MAX_BYTES || parts != manifest_parts(total_len) {
            return None;
        }
        Some(ManifestRx {
            total_len,
            parts,
            data: vec![None; parts],
            got: 0,
        })
    }

    /// Exact payload length of part `seq`.
    fn part_len(&self, seq: usize) -> usize {
        MANIFEST_INLINE_MAX.min(self.total_len - seq * MANIFEST_INLINE_MAX)
    }
}

/// Serialized JSON length of `v` (the largest `usize` if it cannot be
/// serialized, which makes every size check fail closed).
fn serialized_len<T: Serialize + ?Sized>(v: &T) -> usize {
    serde_json::to_vec(v).map(|j| j.len()).unwrap_or(usize::MAX)
}

/// R2: the frames carrying `manifest`: one `Frame::Manifest` when its JSON
/// fits `MANIFEST_INLINE_MAX` (wire v1, byte-identical), otherwise
/// MANIFEST_BEGIN followed by the JSON cut into ordered MANIFEST_PARTs of
/// at most `MANIFEST_INLINE_MAX` bytes.
fn manifest_frames(manifest: &Manifest) -> Vec<Frame> {
    let json = serde_json::to_vec(manifest).expect("manifest serializes");
    if json.len() <= MANIFEST_INLINE_MAX {
        return vec![Frame::Manifest(manifest.clone())];
    }
    let mut frames = vec![Frame::ManifestBegin {
        total_len: json.len() as u32,
        parts: manifest_parts(json.len()) as u16,
    }];
    frames.extend(
        json.chunks(MANIFEST_INLINE_MAX)
            .enumerate()
            .map(|(seq, data)| Frame::ManifestPart {
                seq: seq as u16,
                data: data.to_vec(),
            }),
    );
    frames
}

/// R2(d): cut `entries` into consecutive slices whose `{"files":[...]}`
/// JSON payload fits `MANIFEST_INLINE_MAX` bytes (an entry too large on
/// its own travels alone). The length is overestimated by one byte.
fn split_append(entries: &[crate::manifest::FileEntry]) -> Vec<&[crate::manifest::FileEntry]> {
    // `{"files":` + `[` + `]}` around the comma-separated entries
    const WRAP: usize = 12;
    let mut out = Vec::new();
    let mut start = 0;
    let mut len = WRAP;
    for (i, e) in entries.iter().enumerate() {
        let e_len = serialized_len(e).saturating_add(1); // entry + its comma
        if i > start && len + e_len > MANIFEST_INLINE_MAX {
            out.push(&entries[start..i]);
            start = i;
            len = WRAP;
        }
        len += e_len;
    }
    out.push(&entries[start..]);
    out
}

pub struct Session {
    role: Role,
    sid: [u8; 16],
    epoch: u32,
    private3: bool,
    channels: usize,
    chunk_size: u32,
    passphrase: Zeroizing<String>,
    k_root: Option<Key32>,
    k_tx: Option<Key32>,
    k_rx: Option<Key32>,
    k_confirm: Option<Key32>,
    k_receipt: Option<Key32>,
    k_pf: Option<Key32>,
    pake: Option<PakeSide>,
    pake1_b64: String,
    pake2_b64: String,
    offer_sdp: String,
    answer_sdp: String,
    tx_counter: u32,
    rx_counter: u32,
    /// F1: one-shot guards — each p3 envelope subkey seals exactly one SDP
    /// per pairing, so the GCM key+nonce pair is never reused. Reset only
    /// on re-pairing (fresh K_root).
    env_offer_sealed: bool,
    env_answer_sealed: bool,
    ctrl_seq: u32,
    phase: Phase,
    helo_received: bool,
    /// Our HELO went out with the channel open. Set once the peer's HELO
    /// may have arrived first, so the resume handshake always follows it.
    helo_sent: bool,
    manifest_sent: bool,
    manifest: Option<Manifest>,
    files: Vec<FileState>,
    paused: BTreeSet<u16>,
    /// Ids paused through the local API (`pause`): a peer RESUME, single
    /// or FILE_ALL, never lifts these; a local `resume` clears both sets.
    /// Always a subset of `paused`.
    paused_local: BTreeSet<u16>,
    cancelled: BTreeSet<u16>,
    /// M4: ids retired by REMOVE or superseded; never sent, always settles.
    retired: BTreeSet<u16>,
    resumed: bool,
    /// Capability bits the peer advertised in HELO (0 for old peers).
    peer_caps: u8,
    /// Capability bits THIS side advertises in HELO. Every live-share
    /// frame is gated on both `local_caps` and `peer_caps`.
    local_caps: u8,
    chunks_since_save: u64,
    hashers: std::collections::HashMap<u16, (sha2::Sha256, u64)>,
    /// R2: multi-part MANIFEST being reassembled (responder only). Never
    /// snapshotted: an assembly cut by a resume restarts from the peer's
    /// next MANIFEST_BEGIN.
    manifest_rx: Option<ManifestRx>,
}

/// Fresh per-file state for a manifest entry (live-share appends reuse it).
fn file_state(f: &crate::manifest::FileEntry) -> FileState {
    FileState {
        id: f.id,
        sent: Bitmap::new(f.chunks),
        acked: Bitmap::new(f.chunks),
        covered: Bitmap::new(f.chunks),
        covered_ones: 0,
        cursor: 0,
        have: Bitmap::new(f.chunks),
        have_ones: 0,
        done_claimed: false,
        done_sent: false,
        file_done: false,
        verified: false,
        receipt_sent: false,
        receipt: None,
        bytes_moved: 0,
        wire_bytes: 0,
        dups: 0,
        gzip: None,
    }
}

fn one_channel() -> usize {
    1
}

fn now_ts() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        // SystemTime is unavailable on wasm32-unknown-unknown
        (js_sys::Date::now() / 1000.0) as i64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

impl Session {
    // ------------------------------------------------------------------
    // Fresh pairing: 2-step (p2)
    // ------------------------------------------------------------------

    /// Create the initiator (sender) session: generates the passphrase and
    /// envelope-1. Call `set_files` before the channel opens.
    pub fn initiator_new(opts: SessionOpts) -> Result<(Session, String, String)> {
        let passphrase = match opts.passphrase {
            Some(p) => crate::pake::canonical_passphrase(&p),
            None => words::generate(opts.words)?,
        };
        let sid = opts.sid.unwrap_or_else(crate::pake::new_sid);
        let mut s = Session::empty(Role::Initiator, sid, 0, opts.private3, &passphrase)?;
        s.chunk_size = opts.chunk_size;
        s.channels = opts.channels.clamp(1, crate::CHANNELS_MAX);
        s.pair_start(&opts.offer_sdp)?;
        let blob1 = s.build_envelope1()?;
        Ok((s, passphrase, blob1))
    }

    /// Responder joins with envelope-1 + the passphrase + the answer SDP its
    /// glue created after applying the (clear, p2-only) offer.
    pub fn responder_join(
        blob1_raw: &str,
        passphrase: &str,
        answer_sdp: &str,
        limiter: &mut AttemptLimiter,
    ) -> Result<(Session, String)> {
        let env1 = Session::parse_envelope1(blob1_raw)?;
        let (sid, mode) = validate_env1(&env1)?;
        limiter.check(&sid)?;
        let canonical = Zeroizing::new(crate::pake::canonical_passphrase(passphrase));
        let mut s = Session::empty(
            Role::Responder,
            sid,
            env1.ep,
            mode == PairingMode::P3,
            &canonical,
        )?;
        s.channels = env1.ch.clamp(1, crate::CHANNELS_MAX);
        if let Err(e) = s.pair_respond(&env1) {
            if limiter.record_failure(&sid).is_err() {
                return err(
                    ErrorCode::SecAttemptLimit,
                    "too many failed pairing attempts; refusing",
                );
            }
            return Err(e);
        }
        s.answer_sdp = answer_sdp.to_string();
        let blob2 = s.build_envelope2(mode)?;
        Ok((s, blob2))
    }

    /// Initiator consumes envelope-2: finishes PAKE, decrypts the answer
    /// (p2). SEC_PAKE_FAILED on wrong passphrase / tampered envelope.
    pub fn initiator_accept(&mut self, blob2_raw: &str) -> Result<Vec<Action>> {
        self.pairing(|s| s.accept_blob2(blob2_raw))
    }

    fn accept_blob2(&mut self, blob2_raw: &str) -> Result<Vec<Action>> {
        self.ensure_role(Role::Initiator)?;
        let env2: Envelope2 =
            serde_json::from_str(&crate::envelope::inflate(blob2_raw)?).map_err(|e| {
                crate::error::Error::new(ErrorCode::ProtoMalformed, format!("bad envelope-2: {e}"))
            })?;
        if env2.v != PROTOCOL_VERSION {
            return err(ErrorCode::ProtoVersion, "envelope version mismatch");
        }
        // The answer travels exactly one way per pairing mode: under K_env_a
        // in p2, inside blob-4 in p3. A blob-2 of the other shape is a
        // downgrade attempt on the signaling path, never an answer to use.
        match (self.private3, env2.sdpe.as_ref()) {
            (false, None) => {
                return err(
                    ErrorCode::ProtoMalformed,
                    "envelope-2 carries no encrypted answer",
                );
            }
            (true, Some(_)) => {
                return err(
                    ErrorCode::ProtoMalformed,
                    "envelope-2 carries an answer in private pairing",
                );
            }
            _ => {}
        }
        self.pair_finish(&env2.pake)?;
        if let Some(sdpe) = &env2.sdpe {
            let ct = crate::envelope::b64_decode(sdpe)?;
            let Some(k) = self.k_root.as_ref() else {
                return err(ErrorCode::ProtoMalformed, "keys not derived");
            };
            self.answer_sdp =
                crypto::decrypt_sdp(&crypto::derive_env_answer(k, &self.sid), "sdp-answer", &ct)
                    .map_err(|e| {
                        crate::error::Error::new(ErrorCode::SecPakeFailed, e.msg().to_string())
                    })?;
        }
        // p3: blob-2 carries only the PAKE message; the answer arrives
        // encrypted in blob-4 (initiator_private_final).
        self.phase = Phase::Paired;
        Ok(vec![])
    }

    // ------------------------------------------------------------------
    // Private 3-step (p3): all SDP encrypted
    // ------------------------------------------------------------------

    /// Initiator -> responder: encrypted offer.
    pub fn initiator_private_blob3(&mut self) -> Result<String> {
        self.pairing(|s| s.seal_offer())
    }

    fn seal_offer(&mut self) -> Result<String> {
        // F1: the envelope-offer subkey seals exactly one SDP per pairing;
        // a second seal would reuse the GCM key+nonce.
        if self.env_offer_sealed {
            return err(
                ErrorCode::SecPakeFailed,
                "envelope key already used for this pairing",
            );
        }
        self.ensure_role(Role::Initiator)?;
        if !self.private3 {
            return err(ErrorCode::ProtoMalformed, "session is not in private mode");
        }
        let Some(k) = self.k_root.as_ref() else {
            return err(ErrorCode::ProtoMalformed, "keys not derived");
        };
        let ct = crypto::encrypt_sdp(
            &crypto::derive_env_offer(k, &self.sid),
            "sdp-offer",
            &self.offer_sdp,
        );
        // armed right after the seal: a failure below must never leave the
        // subkey available for a second use
        self.env_offer_sealed = true;
        crate::envelope::serialize(&Envelope3 {
            v: PROTOCOL_VERSION,
            sdpe: crate::envelope::b64(&ct),
        })
    }

    /// Responder decrypts blob-3 and returns the offer SDP for the glue to
    /// apply before creating its answer.
    pub fn responder_private_offer(
        &mut self,
        blob3_raw: &str,
        limiter: &mut AttemptLimiter,
    ) -> Result<String> {
        self.pairing(|s| s.open_offer(blob3_raw, limiter))
    }

    fn open_offer(&mut self, blob3_raw: &str, limiter: &mut AttemptLimiter) -> Result<String> {
        self.ensure_role(Role::Responder)?;
        if !self.private3 {
            return err(ErrorCode::ProtoMalformed, "session is not in private mode");
        }
        let env3: Envelope3 =
            serde_json::from_str(&crate::envelope::inflate(blob3_raw)?).map_err(|e| {
                crate::error::Error::new(ErrorCode::ProtoMalformed, format!("bad envelope-3: {e}"))
            })?;
        if env3.v != PROTOCOL_VERSION {
            return err(ErrorCode::ProtoVersion, "envelope version mismatch");
        }
        let ct = crate::envelope::b64_decode(&env3.sdpe)?;
        let Some(k) = self.k_root.as_ref() else {
            return err(ErrorCode::ProtoMalformed, "keys not derived");
        };
        match crypto::decrypt_sdp(&crypto::derive_env_offer(k, &self.sid), "sdp-offer", &ct) {
            Ok(offer) => {
                limiter.clear(&self.sid);
                self.offer_sdp = offer.clone();
                Ok(offer)
            }
            Err(e) => {
                limiter.record_failure(&self.sid)?;
                Err(crate::error::Error::new(
                    ErrorCode::SecPakeFailed,
                    e.msg().to_string(),
                ))
            }
        }
    }

    /// Responder -> initiator: encrypted answer (after the glue created it).
    pub fn responder_private_blob4(&mut self, answer_sdp: &str) -> Result<String> {
        self.pairing(|s| s.seal_answer(answer_sdp))
    }

    fn seal_answer(&mut self, answer_sdp: &str) -> Result<String> {
        // F1: the envelope-answer subkey seals exactly one SDP per pairing;
        // a second seal would reuse the GCM key+nonce.
        if self.env_answer_sealed {
            return err(
                ErrorCode::SecPakeFailed,
                "envelope key already used for this pairing",
            );
        }
        self.ensure_role(Role::Responder)?;
        if !self.private3 {
            return err(ErrorCode::ProtoMalformed, "session is not in private mode");
        }
        let k = self.k_root.as_ref().ok_or_else(|| {
            crate::error::Error::new(ErrorCode::ProtoMalformed, "keys not derived")
        })?;
        let ct = crypto::encrypt_sdp(
            &crypto::derive_env_answer(k, &self.sid),
            "sdp-answer",
            answer_sdp,
        );
        // armed right after the seal (see seal_offer)
        self.env_answer_sealed = true;
        self.answer_sdp = answer_sdp.to_string();
        crate::envelope::serialize(&Envelope4 {
            v: PROTOCOL_VERSION,
            sdpe: crate::envelope::b64(&ct),
        })
    }

    /// Initiator consumes blob-4.
    pub fn initiator_private_final(&mut self, blob4_raw: &str) -> Result<Vec<Action>> {
        self.pairing(|s| s.accept_blob4(blob4_raw))
    }

    fn accept_blob4(&mut self, blob4_raw: &str) -> Result<Vec<Action>> {
        self.ensure_role(Role::Initiator)?;
        if !self.private3 {
            return err(ErrorCode::ProtoMalformed, "session is not in private mode");
        }
        let env4: Envelope4 =
            serde_json::from_str(&crate::envelope::inflate(blob4_raw)?).map_err(|e| {
                crate::error::Error::new(ErrorCode::ProtoMalformed, format!("bad envelope-4: {e}"))
            })?;
        if env4.v != PROTOCOL_VERSION {
            return err(ErrorCode::ProtoVersion, "envelope version mismatch");
        }
        let ct = crate::envelope::b64_decode(&env4.sdpe)?;
        let Some(k) = self.k_root.as_ref() else {
            return err(ErrorCode::ProtoMalformed, "keys not derived");
        };
        self.answer_sdp =
            crypto::decrypt_sdp(&crypto::derive_env_answer(k, &self.sid), "sdp-answer", &ct)
                .map_err(|e| {
                    crate::error::Error::new(ErrorCode::SecPakeFailed, e.msg().to_string())
                })?;
        self.phase = Phase::Paired;
        Ok(vec![])
    }

    // ------------------------------------------------------------------
    // Resume (epoch + 1, same passphrase, fresh pairing)
    // ------------------------------------------------------------------

    /// Restored initiator re-pairs: bumps the epoch, returns envelope-1.
    pub fn resume_initiator(&mut self, passphrase: &str, offer_sdp: &str) -> Result<String> {
        self.pairing(|s| s.repair_initiator(passphrase, offer_sdp))
    }

    /// Everything that can fail is checked before the session is mutated,
    /// so a refused resume leaves the restored state exactly as it was.
    fn repair_initiator(&mut self, passphrase: &str, offer_sdp: &str) -> Result<String> {
        self.ensure_role(Role::Initiator)?;
        if self.manifest.is_none() {
            return err(
                ErrorCode::ProtoMalformed,
                "cannot resume without a manifest",
            );
        }
        if offer_sdp.is_empty() {
            return err(ErrorCode::ProtoMalformed, "offer SDP required");
        }
        let next_epoch = self.epoch.checked_add(1).ok_or_else(|| {
            crate::error::Error::new(ErrorCode::ProtoMalformed, "epoch exhausted")
        })?;
        self.epoch = next_epoch;
        self.reset_transport_state();
        self.passphrase = Zeroizing::new(crate::pake::canonical_passphrase(passphrase));
        self.pair_start(offer_sdp)?;
        self.resumed = true;
        self.build_envelope1()
    }

    /// Restored responder re-pairs via a fresh envelope-1 (same sid, `ep`
    /// above its saved epoch) and a new answer SDP. The epoch only moves
    /// forward: the initiator burns one on every restart, so it may be
    /// ahead by any number of attempts that never reached this side.
    pub fn resume_responder(
        &mut self,
        blob1_raw: &str,
        passphrase: &str,
        answer_sdp: &str,
        limiter: &mut AttemptLimiter,
    ) -> Result<String> {
        self.pairing(|s| s.repair_responder(blob1_raw, passphrase, answer_sdp, limiter))
    }

    fn repair_responder(
        &mut self,
        blob1_raw: &str,
        passphrase: &str,
        answer_sdp: &str,
        limiter: &mut AttemptLimiter,
    ) -> Result<String> {
        self.ensure_role(Role::Responder)?;
        if self.manifest.is_none() {
            return err(
                ErrorCode::ProtoMalformed,
                "cannot resume without a manifest",
            );
        }
        let env1 = Session::parse_envelope1(blob1_raw)?;
        let (sid, mode) = validate_env1(&env1)?;
        if sid != self.sid {
            return err(ErrorCode::ProtoMalformed, "resume sid mismatch");
        }
        limiter.check(&sid)?;
        if self.epoch == u32::MAX {
            return err(ErrorCode::ProtoMalformed, "epoch exhausted");
        }
        if env1.ep <= self.epoch {
            return err(
                ErrorCode::ProtoMalformed,
                "resume epoch is not newer than the saved one",
            );
        }
        self.epoch = env1.ep;
        self.channels = env1.ch.clamp(1, crate::CHANNELS_MAX);
        self.private3 = matches!(mode, PairingMode::P3);
        self.reset_transport_state();
        self.passphrase = Zeroizing::new(crate::pake::canonical_passphrase(passphrase));
        if let Err(e) = self.pair_respond(&env1) {
            if limiter.record_failure(&sid).is_err() {
                return err(
                    ErrorCode::SecAttemptLimit,
                    "too many failed pairing attempts; refusing",
                );
            }
            return Err(e);
        }
        self.answer_sdp = answer_sdp.to_string();
        self.resumed = true;
        self.build_envelope2(mode)
    }

    /// After HELO on a resumed connection the receiver announces its state
    /// (R1): a BITMAP for every file it has not verified — complete ones
    /// are verified right away — the stored RECEIPT again for every file it
    /// had already verified, and SessionDone once nothing is left to
    /// receive.
    pub fn on_resume_handshake(&mut self) -> Vec<Action> {
        if self.role != Role::Responder || !self.resumed {
            return vec![];
        }
        self.emit_missing_bitmaps()
    }

    fn emit_missing_bitmaps(&mut self) -> Vec<Action> {
        let mut actions = vec![Action::SaveState];
        // R1(a): every file that is neither cancelled, retired nor verified
        // is announced, complete or not. A complete file that was never
        // verified lost the DONE that starts its hash with the connection:
        // verify it now, exactly as if DONE had arrived.
        let announced: Vec<u16> = self
            .files
            .iter()
            .filter(|f| !f.file_done && self.file_live(f))
            .map(|f| f.id)
            .collect();
        let verify: Vec<u16> = self
            .files
            .iter()
            .filter(|f| {
                !f.file_done
                    && self.file_live(f)
                    && self
                        .manifest
                        .as_ref()
                        .and_then(|m| m.file(f.id))
                        .is_some_and(|e| f.have_ones >= e.chunks)
            })
            .map(|f| f.id)
            .collect();
        for file in announced {
            let runs = self.file_ref(file).expect("file state").have.to_runs();
            for part in runs.chunks(BITMAP_RUNS_PER_FRAME) {
                actions.push(self.send(Frame::Bitmap {
                    file,
                    runs: part.to_vec(),
                }));
            }
            if verify.contains(&file) {
                self.file_mut(file).expect("file state").done_claimed = true;
                actions.extend(self.start_hash(file));
            }
        }
        // R1(c): a verified file has nothing missing, so it gets no BITMAP;
        // but an initiator that never saw its RECEIPT can never settle. Send
        // the stored receipt again (once per epoch) so the initiator holds
        // it whether or not it asks again with DONE.
        let resends: Vec<(u16, ReceiptMsg)> = self
            .files
            .iter()
            .filter(|f| f.file_done && !f.receipt_sent && self.file_live(f))
            .filter_map(|f| self.stored_receipt(f.id).map(|r| (f.id, r)))
            .collect();
        for (file, msg) in resends {
            self.file_mut(file).expect("file state").receipt_sent = true;
            actions.push(self.send(Frame::Receipt(msg)));
        }
        if self.phase == Phase::Active && self.all_files_settled_receiver() && !self.live_session()
        {
            // every file is verified (or cancelled/retired): the receiver
            // has nothing left to receive in this epoch
            self.phase = Phase::Done;
            actions.push(Action::SessionDone);
        }
        actions
    }

    // ------------------------------------------------------------------
    // Sender file setup
    // ------------------------------------------------------------------

    /// Initiator: set the files to transfer (call before channel open).
    pub fn set_files(&mut self, specs: &[FileSpec]) -> Result<()> {
        self.set_files_live(specs, false)
    }

    /// Like `set_files`, but marks the session as a live share: with a
    /// CAPS_LIVE peer the session stays open after all files settle.
    pub fn set_files_live(&mut self, specs: &[FileSpec], live: bool) -> Result<()> {
        if self.is_terminal() {
            return err(ErrorCode::ProtoMalformed, "session not active");
        }
        self.ensure_role(Role::Initiator)?;
        if live && self.local_caps & CAPS_LIVE == 0 {
            return err(
                ErrorCode::ProtoMalformed,
                "live share needs CAPS_LIVE (see set_local_caps)",
            );
        }
        let mut manifest = build_manifest(&self.sid, self.epoch, specs, self.chunk_size)?;
        manifest.live = live;
        self.set_manifest(manifest, &[])?;
        // carry the per-file compression decision into the send state
        self.carry_gzip(specs);
        Ok(())
    }

    fn carry_gzip(&mut self, specs: &[FileSpec]) {
        for (i, spec) in specs.iter().enumerate() {
            if let Some(f) = self.files.get_mut(i) {
                f.gzip = Some(spec.gzip);
            }
        }
    }

    /// Install a manifest that was already validated: `retired` lets ids
    /// removed earlier keep their output path free for a replacement.
    pub(crate) fn set_manifest(&mut self, manifest: Manifest, retired: &[u16]) -> Result<()> {
        manifest.validate_live(retired)?;
        // R2(c): the wire cap on one serialized manifest
        if self.role == Role::Initiator && serialized_len(&manifest) > MANIFEST_MAX_BYTES {
            return err(ErrorCode::PathRejected, "manifest too large");
        }
        self.files = manifest.files.iter().map(file_state).collect();
        self.manifest = Some(manifest);
        Ok(())
    }

    // ------------------------------------------------------------------
    // Channel lifecycle
    // ------------------------------------------------------------------

    /// Capability bits this side advertises in HELO (`CAPS_LIVE` |
    /// `CAPS_APPEND` | `CAPS_SYNC` by default, i.e. live-share features on).
    /// Glue that does not implement live share (the CLI unless `--live`)
    /// must pass `0`: live-share frames are then neither sent nor accepted
    /// (a peer that sends one anyway fails the session closed).
    /// Must be called before `on_channel_open` (and again after `restore`).
    pub fn set_local_caps(&mut self, caps: u8) -> Result<()> {
        if self.phase != Phase::Paired {
            return err(
                ErrorCode::ProtoMalformed,
                "set_local_caps must precede the channel open",
            );
        }
        self.local_caps = caps & (CAPS_LIVE | CAPS_APPEND | CAPS_SYNC);
        Ok(())
    }

    /// The glue calls this once the DataChannel is open. Emits encrypted
    /// HELO (and, for the initiator, MANIFEST + DONEs for empty files).
    /// The peer's HELO may have arrived first: then ours goes out now and
    /// whatever that HELO triggers (the resume handshake) follows it. A
    /// second call is a no-op.
    pub fn on_channel_open(&mut self) -> Vec<Action> {
        if self.helo_sent || self.is_terminal() {
            return vec![];
        }
        if self.phase != Phase::Paired && self.phase != Phase::Active {
            return vec![
                self.fail_action(ErrorCode::ProtoMalformed, "channel opened in wrong phase"),
            ];
        }
        let mut actions = vec![self.send_helo()];
        self.helo_sent = true;
        self.phase = if self.helo_received {
            Phase::Active
        } else {
            Phase::HeloPending
        };
        if self.role == Role::Initiator && self.manifest.is_some() {
            actions.extend(self.send_manifest_action());
        }
        if self.helo_received {
            actions.extend(self.on_both_helos());
        }
        actions
    }

    /// Send the MANIFEST if the channel opened before files were set.
    pub fn send_manifest_if_pending(&mut self) -> Vec<Action> {
        if self.role == Role::Initiator
            && !self.is_terminal()
            && self.phase != Phase::Paired
            && !self.manifest_sent
        {
            self.manifest_sent = true;
            self.send_manifest_action()
        } else {
            vec![]
        }
    }

    fn send_helo(&mut self) -> Action {
        let Some(k) = self.k_confirm.as_ref().cloned() else {
            return self.fail_action(ErrorCode::ProtoMalformed, "HELO before keys were derived");
        };
        let fp = crypto::confirm_fp(&k, &self.offer_sdp, &self.answer_sdp, &self.sid);
        let role_byte = match self.role {
            Role::Initiator => 0,
            Role::Responder => 1,
        };
        self.send(Frame::Hello {
            role: role_byte,
            version: PROTOCOL_VERSION,
            fp,
            caps: self.local_caps,
        })
    }

    fn send_manifest_action(&mut self) -> Vec<Action> {
        self.manifest_sent = true;
        let Some(manifest) = self.manifest.clone() else {
            return vec![];
        };
        // record per-file gzip decisions from the manifest policy
        let mut actions: Vec<Action> = manifest_frames(&manifest)
            .into_iter()
            .map(|frame| self.send(frame))
            .collect();
        actions.push(Action::SaveState);
        // empty files are immediately DONE
        let empty: Vec<u16> = self
            .files
            .iter()
            .filter(|f| manifest.file(f.id).map(|e| e.chunks == 0).unwrap_or(false))
            .map(|f| f.id)
            .collect();
        for id in empty {
            if let Some(f) = self.files.iter_mut().find(|f| f.id == id) {
                f.done_sent = true;
            }
            actions.push(self.send(Frame::Done { file: id }));
        }
        actions
    }

    // ------------------------------------------------------------------
    // Frame I/O
    // ------------------------------------------------------------------

    /// Feed one complete wire message (as received on the DataChannel).
    /// Decrypts with the rx counter, decodes, advances the state machine.
    pub fn on_frame(&mut self, wire: &[u8]) -> Result<Vec<Action>> {
        // Terminal phases are absorbing, before anything else: a late or
        // replayed frame — even one that fails to decrypt — must not revive
        // or extend a finished/failed session.
        if self.is_terminal() {
            return Ok(vec![]);
        }
        if wire.len() < crate::FRAME_HEADER_LEN {
            return err(ErrorCode::ProtoMalformed, "frame shorter than header");
        }
        let mut header = [0u8; 12];
        header.copy_from_slice(&wire[..12]);
        let frame = match self.decrypt(&header, &wire[12..]) {
            Ok(f) => f,
            Err(e) => {
                self.phase = Phase::Failed;
                // Before the HELO completes, a decryption failure IS a pairing
                // authentication failure (wrong passphrase / forged peer):
                // surface SEC_PAKE_FAILED so attempt limiting and exit codes
                // treat it as a security event, not protocol noise.
                let code = if self.helo_received {
                    e.code()
                } else {
                    ErrorCode::SecPakeFailed
                };
                return Ok(vec![Action::Fail {
                    code,
                    msg: e.msg().to_string(),
                }]);
            }
        };
        self.handle_frame(frame)
    }

    fn handle_frame(&mut self, frame: Frame) -> Result<Vec<Action>> {
        // First frame from the peer must be HELO.
        if !self.helo_received {
            let Frame::Hello {
                role,
                version,
                fp,
                caps,
            } = frame
            else {
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "first frame was not HELO"));
            };
            return self.on_helo(role, version, fp, caps);
        }
        // R2: nothing may interleave with a multi-part MANIFEST in progress
        // (a duplicate HELO from another channel excepted).
        if self.manifest_rx.is_some()
            && !matches!(
                &frame,
                Frame::Hello { .. } | Frame::ManifestBegin { .. } | Frame::ManifestPart { .. }
            )
        {
            self.manifest_rx = None;
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "frame received while MANIFEST is incomplete",
            ));
        }
        match frame {
            Frame::Hello {
                role,
                version,
                fp,
                caps,
            } => {
                // duplicate HELOs happen when the peer announces on every
                // channel; the fingerprint must still match
                self.on_helo(role, version, fp, caps)
            }
            Frame::Manifest(m) => self.on_manifest(m),
            Frame::ManifestBegin { total_len, parts } => self.on_manifest_begin(total_len, parts),
            Frame::ManifestPart { seq, data } => self.on_manifest_part(seq, data),
            Frame::ChunkReq { .. } => Ok(vec![]), // push model; BITMAP covers resume
            Frame::Chunk {
                file,
                index,
                gzip,
                data,
            } => self.on_chunk(file, index, gzip, data),
            Frame::Bitmap { file, runs } => self.on_bitmap(file, runs),
            Frame::Pause { file } => {
                if self.set_paused_peer(file, true) {
                    Ok(vec![Action::SaveState])
                } else {
                    Ok(vec![])
                }
            }
            Frame::Resume { file } => {
                if self.set_paused_peer(file, false) {
                    Ok(vec![Action::SaveState])
                } else {
                    Ok(vec![])
                }
            }
            Frame::Cancel { file } => self.on_cancel(file),
            Frame::Receipt(r) => self.on_receipt(r),
            Frame::Text(t) => Ok(vec![Action::EmitText(t)]),
            Frame::Error { code, msg } => {
                // The peer's code is its claim, not our diagnosis: it can
                // announce any code with any text. Surfaced as the local
                // PEER_CANCEL (no new wire code), the claim prefixed.
                self.phase = Phase::Failed;
                Ok(vec![Action::Fail {
                    code: ErrorCode::PeerCancel,
                    msg: format!("peer reported {code}: {msg}"),
                }])
            }
            Frame::Done { file } => self.on_done(file),
            Frame::Bye => self.on_bye(),
            Frame::Append(entries) => self.on_append(entries),
            Frame::Remove { file } => self.on_remove(file),
        }
    }

    fn on_helo(&mut self, role: u8, version: u8, fp: [u8; 32], caps: u8) -> Result<Vec<Action>> {
        let expect_role = match self.role {
            Role::Initiator => 1u8,
            Role::Responder => 0u8,
        };
        let Some(k) = self.k_confirm.as_ref().cloned() else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "HELO before keys were derived"));
        };
        let want = crypto::confirm_fp(&k, &self.offer_sdp, &self.answer_sdp, &self.sid);
        if version != PROTOCOL_VERSION || role != expect_role || !crypto::ct_eq(&fp, &want) {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::SecHelloMismatch, "HELO fingerprint mismatch"));
        }
        // A repeated HELO (the peer announces on every channel, or the
        // frame was re-delivered) is re-verified above and then ignored:
        // the first one already produced everything it triggers.
        if self.helo_received {
            return Ok(vec![]);
        }
        self.peer_caps = caps;
        self.helo_received = true;
        self.phase = Phase::Active;
        let mut actions = vec![Action::SaveState];
        // Our HELO leads: the resume handshake only goes out once it has
        // (any frame of ours before HELO fails the peer's first-frame check)
        if self.helo_sent {
            actions.extend(self.on_both_helos());
        }
        Ok(actions)
    }

    /// Both HELOs are in (ours sent, the peer's received): what the peer's
    /// HELO triggers on a resumed connection, exactly once.
    fn on_both_helos(&mut self) -> Vec<Action> {
        if self.resumed
            && self.role == Role::Initiator
            && self.all_files_settled_initiator()
            && !self.live_session()
        {
            // R1: a restored initiator that already holds every receipt
            // has nothing left to send or wait for
            self.phase = Phase::Done;
            vec![Action::SessionDone]
        } else {
            self.on_resume_handshake()
        }
    }

    fn fail_pair(&mut self, code: ErrorCode, msg: &str) -> Vec<Action> {
        // Best-effort ERROR frame before failing. Callers set Phase::Failed
        // first, so gate on the peer having keys (i.e. HELO exchanged) rather
        // than on the phase. The ERROR may fail to encrypt; Fail still goes.
        let mut actions = Vec::new();
        if self.k_tx.is_some() && self.helo_received {
            actions.push(self.send(Frame::Error {
                code: code.clone(),
                msg: msg.to_string(),
            }));
        }
        actions.push(Action::Fail {
            code,
            msg: msg.to_string(),
        });
        actions
    }

    fn fail_action(&mut self, code: ErrorCode, msg: &str) -> Action {
        self.phase = Phase::Failed;
        Action::Fail {
            code,
            msg: msg.to_string(),
        }
    }

    // ------------------------------------------------------------------
    // Manifest / chunks (receiver)
    // ------------------------------------------------------------------

    fn on_manifest(&mut self, m: Manifest) -> Result<Vec<Action>> {
        if self.role != Role::Responder {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "initiator must not receive MANIFEST",
            ));
        }
        if self.manifest.is_some() {
            // Duplicate MANIFEST (multi-channel fan-out of the manifest) is
            // tolerated only if identical.
            if self.manifest.as_ref() == Some(&m) {
                return Ok(vec![]);
            }
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "MANIFEST changed mid-session"));
        }
        // The manifest travels AEAD-authenticated under the current epoch
        // key, so its epoch is informational: it records when the manifest
        // was built. A resumed initiator re-sends the original (older
        // epoch) manifest, also to a receiver that joins fresh; only an
        // epoch ahead of ours cannot be honest.
        if m.sid != hex::encode(self.sid) || m.epoch > self.epoch {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "MANIFEST sid/epoch mismatch"));
        }
        if let Err(e) = m.validate() {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(e.code(), e.msg()));
        }
        let Some(first) = m.files.first() else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::PathRejected, "empty manifest"));
        };
        let uniform = m.files.iter().all(|f| f.chunk_size == first.chunk_size);
        if !uniform {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "manifest mixes chunk sizes"));
        }
        self.chunk_size = first.chunk_size;
        if let Err(e) = self.set_manifest(m, &[]) {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(e.code(), e.msg()));
        }
        Ok(vec![Action::SaveState])
    }

    /// R2: MANIFEST_BEGIN opens a multi-part reassembly. Fails closed on
    /// parameters no sender produces and on a Begin that differs from the
    /// one being assembled. Ignored: a Begin identical to the one being
    /// assembled and any Begin once the manifest is installed (the CLI
    /// broadcasts control frames on every channel).
    fn on_manifest_begin(&mut self, total_len: u32, parts: u16) -> Result<Vec<Action>> {
        if self.role != Role::Responder {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "initiator must not receive MANIFEST",
            ));
        }
        if self.manifest.is_some() {
            return Ok(vec![]);
        }
        if let Some(rx) = &self.manifest_rx {
            if rx.total_len == total_len as usize && rx.parts == parts as usize {
                return Ok(vec![]);
            }
            self.manifest_rx = None;
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "MANIFEST_BEGIN changed while assembling",
            ));
        }
        match ManifestRx::new(total_len as usize, parts as usize) {
            Some(rx) => {
                self.manifest_rx = Some(rx);
                Ok(vec![])
            }
            None => {
                self.phase = Phase::Failed;
                Ok(self.fail_pair(
                    ErrorCode::ProtoMalformed,
                    "MANIFEST_BEGIN parameters invalid",
                ))
            }
        }
    }

    /// R2: MANIFEST_PART. Parts arrive in order: `seq` must be the next one
    /// expected; a repeat of an earlier one is ignored when identical and
    /// fails closed otherwise. The reassembled JSON is installed through
    /// `on_manifest` only once the last part is in.
    fn on_manifest_part(&mut self, seq: u16, data: Vec<u8>) -> Result<Vec<Action>> {
        if self.role != Role::Responder {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "initiator must not receive MANIFEST",
            ));
        }
        if self.manifest.is_some() {
            return Ok(vec![]);
        }
        let seq = seq as usize;
        let outcome: Result<bool> = match self.manifest_rx.as_mut() {
            None => err(
                ErrorCode::ProtoMalformed,
                "MANIFEST_PART without MANIFEST_BEGIN",
            ),
            Some(rx) if seq > rx.got => err(
                ErrorCode::ProtoMalformed,
                format!("MANIFEST_PART {seq} out of order (expected {})", rx.got),
            ),
            Some(rx) if seq < rx.got => match rx.data.get(seq) {
                Some(Some(prev)) if *prev == data => Ok(false),
                Some(Some(_)) => err(
                    ErrorCode::ProtoMalformed,
                    format!("MANIFEST_PART {seq} repeated with different bytes"),
                ),
                _ => err(
                    ErrorCode::ProtoMalformed,
                    format!("MANIFEST_PART {seq} unavailable"),
                ),
            },
            Some(rx) if data.len() != rx.part_len(seq) => err(
                ErrorCode::ProtoMalformed,
                format!("MANIFEST_PART {seq} length does not match MANIFEST_BEGIN"),
            ),
            Some(rx) => {
                rx.data[seq] = Some(data);
                rx.got += 1;
                Ok(rx.got == rx.parts)
            }
        };
        let complete = match outcome {
            Ok(complete) => complete,
            Err(e) => {
                self.manifest_rx = None;
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(e.code(), e.msg()));
            }
        };
        if !complete {
            return Ok(vec![]);
        }
        let rx = self.manifest_rx.take().expect("complete assembly");
        let mut json = Vec::with_capacity(rx.total_len);
        for part in rx.data {
            json.extend_from_slice(&part.expect("every part received"));
        }
        let m: Manifest = match serde_json::from_slice(&json) {
            Ok(m) => m,
            Err(e) => {
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(
                    ErrorCode::ProtoMalformed,
                    &format!("bad MANIFEST JSON: {e}"),
                ));
            }
        };
        self.on_manifest(m)
    }

    fn on_chunk(
        &mut self,
        file: u16,
        index: u64,
        gzip: bool,
        data: Vec<u8>,
    ) -> Result<Vec<Action>> {
        // only the responder receives file data: a receiver must not be
        // able to make the initiator write chunks, hash or issue receipts
        if self.role != Role::Responder {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "initiator must not receive CHUNK",
            ));
        }
        let Some(entry) = self.manifest.as_ref().and_then(|m| m.file(file).cloned()) else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                &format!("CHUNK for unknown file {file}"),
            ));
        };
        if !self.id_live(file) {
            // in-flight/cross-channel traffic for a removed or cancelled
            // file: keep what is there as-is, never write, hash or verify
            return Ok(vec![]);
        }
        if index >= entry.chunks {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "chunk index out of range"));
        }
        let expected = std::cmp::min(
            entry.chunk_size as u64,
            entry.size.saturating_sub(index * entry.chunk_size as u64),
        ) as usize;
        let wire_len = (crate::FRAME_HEADER_LEN + 11 + data.len() + 16) as u64;
        let raw = if gzip {
            match decompress_chunk(&data, expected) {
                Ok(d) => d,
                Err(e) => {
                    self.phase = Phase::Failed;
                    return Ok(self.fail_pair(e.code(), e.msg()));
                }
            }
        } else {
            data
        };
        if raw.len() != expected {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "chunk length mismatch"));
        }
        // a completed file ignores any duplicate traffic (resume re-sends)
        if self.file_ref(file).map(|f| f.file_done).unwrap_or(false) {
            return Ok(vec![]);
        }
        let dup = self
            .file_ref(file)
            .map(|f| f.have.get(index))
            .unwrap_or(false);
        let mut actions = Vec::new();
        if dup {
            let f = self.file_mut(file).expect("file state");
            f.dups += 1;
            f.wire_bytes += wire_len;
        } else {
            let f = self.file_mut(file).expect("file state");
            if f.have.set_counted(index) {
                f.have_ones += 1;
            }
            f.bytes_moved += raw.len() as u64;
            f.wire_bytes += wire_len;
            actions.push(Action::SaveChunk {
                file,
                index,
                data: raw,
            });
            self.chunks_since_save += 1;
        }
        let (done, wire) = {
            let f = self.file_ref(file).expect("file state");
            (f.bytes_moved, f.wire_bytes)
        };
        actions.push(Action::Progress {
            file,
            done,
            total: entry.size,
            wire_bytes: wire,
            resumed: dup || self.resumed,
        });
        if self.chunks_since_save >= SAVE_EVERY_CHUNKS {
            self.chunks_since_save = 0;
            actions.push(Action::SaveState);
        }
        let (full, claimed) = {
            let f = self.file_ref(file).expect("file state");
            (f.have_ones >= entry.chunks, f.done_claimed)
        };
        if full && claimed {
            actions.extend(self.start_hash(file));
        }
        Ok(actions)
    }

    fn on_done(&mut self, file: u16) -> Result<Vec<Action>> {
        // only the responder receives DONE (see on_chunk)
        if self.role != Role::Responder {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "initiator must not receive DONE"));
        }
        let Some(entry) = self.manifest.as_ref().and_then(|m| m.file(file).cloned()) else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                &format!("DONE for unknown file {file}"),
            ));
        };
        if !self.id_live(file) {
            return Ok(vec![]);
        }
        if self.file_mut(file).expect("file state").file_done {
            // R1(c): resumed with the file already verified and the
            // initiator asking (DONE) for a receipt it never saw: send it
            // again. Snapshots without a stored receipt have nothing to
            // send. Outside a resume this stays a no-op.
            if !self.resumed {
                return Ok(vec![]);
            }
            return Ok(match self.stored_receipt(file) {
                Some(msg) => vec![self.send(Frame::Receipt(msg))],
                None => vec![],
            });
        }
        let f = self.file_mut(file).expect("file state");
        let full = f.have_ones >= entry.chunks;
        // a repeated DONE changes nothing: the claim is already on record
        let first = !f.done_claimed;
        f.done_claimed = true;
        if full || entry.chunks == 0 {
            Ok(self.start_hash(file))
        } else if first {
            Ok(vec![Action::SaveState])
        } else {
            Ok(vec![])
        }
    }

    /// Receiver: begin (or immediately finish, for empty files) hash
    /// verification of a completed file.
    fn start_hash(&mut self, file: u16) -> Vec<Action> {
        if self.file_ref(file).map(|f| f.file_done).unwrap_or(false) {
            return vec![];
        }
        if self.hashers.contains_key(&file) {
            return vec![];
        }
        self.hashers.insert(file, (sha2::Sha256::default(), 0));
        vec![Action::HashFeed { file }]
    }

    /// Receiver glue feeds re-read file bytes; auto-finishes at full size.
    pub fn hash_feed(&mut self, file: u16, bytes: &[u8]) -> Result<Vec<Action>> {
        use sha2::Digest;
        let Some(entry) = self.manifest.as_ref().and_then(|m| m.file(file).cloned()) else {
            return err(ErrorCode::ProtoMalformed, "hash_feed for unknown file");
        };
        let Some((h, fed)) = self.hashers.get_mut(&file) else {
            return err(
                ErrorCode::ProtoMalformed,
                "hash_feed without pending HashFeed",
            );
        };
        h.update(bytes);
        *fed += bytes.len() as u64;
        if *fed < entry.size {
            return Ok(vec![]);
        }
        if *fed > entry.size {
            return err(ErrorCode::StorageFailed, "hash_feed overshot file size");
        }
        let (h, _) = self.hashers.remove(&file).expect("present");
        let digest: [u8; 32] = h.finalize().into();
        let hex_digest = hex::encode(digest);
        let verified = hex_digest == entry.sha256.to_lowercase();
        // Terminal phases are absorbing: a hash that completes after the
        // session ended still settles the file locally (the glue finalizes
        // or discards it), but nothing is sent and the phase does not move.
        let terminal = self.is_terminal();
        if !verified {
            if !terminal {
                self.phase = Phase::Failed;
            }
            return Ok(vec![Action::Fail {
                code: ErrorCode::HashMismatch,
                msg: format!(
                    "file {file} hash mismatch: got {hex_digest}, manifest {}",
                    entry.sha256
                ),
            }]);
        }
        let ts = now_ts();
        let sid_hex = hex::encode(self.sid);
        let pake1 = self.pake1_b64.clone();
        let pake2 = self.pake2_b64.clone();
        {
            let f = self.file_mut(file).expect("file state");
            f.file_done = true;
            f.verified = true;
        }
        let mut actions = vec![Action::FileDone {
            file,
            sha256: digest,
            verified: true,
        }];
        // the receipt's MACs need the pairing keys, which a session that
        // failed closed no longer holds
        if let (Some(k_receipt), Some(k_pf)) = (self.k_receipt.as_ref(), self.k_pf.as_ref()) {
            let mac = crate::receipt::receipt_mac(k_receipt, file, &hex_digest, entry.size, ts);
            let macpf = crate::receipt::receipt_mac_pf(k_pf, file, &hex_digest, entry.size, ts);
            let msg = ReceiptMsg {
                file,
                sha256: hex_digest.clone(),
                bytes: entry.size,
                ts,
                mac,
            };
            let receipt = Receipt::from_msg(&msg, &sid_hex, &pake1, &pake2, &macpf);
            {
                let f = self.file_mut(file).expect("file state");
                f.receipt_sent = !terminal;
                f.receipt = Some(msg.clone());
            }
            actions.push(Action::Receipt(receipt));
            if !terminal {
                actions.push(self.send(Frame::Receipt(msg)));
            }
        }
        actions.push(Action::SaveState);
        if !terminal && self.all_files_settled_receiver() && !self.live_session() {
            self.phase = Phase::Done;
            actions.push(Action::SessionDone);
        }
        Ok(actions)
    }

    // ------------------------------------------------------------------
    // Bitmaps (sender side of resume)
    // ------------------------------------------------------------------

    fn on_bitmap(&mut self, file: u16, runs: Vec<(u64, u64)>) -> Result<Vec<Action>> {
        if self.role != Role::Initiator {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "responder must not receive BITMAP",
            ));
        }
        let Some(entry) = self.manifest.as_ref().and_then(|m| m.file(file).cloned()) else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                &format!("BITMAP for unknown file {file}"),
            ));
        };
        if self.retired.contains(&file) {
            return Ok(vec![]);
        }
        let merged = self
            .file_mut(file)
            .expect("file state")
            .acked
            .merge_runs_counted(&runs);
        let (acked_count, wire_bytes, added) = match merged {
            Ok(added) => {
                let f = self.file_mut(file).expect("file state");
                // acked bits are covered too; new holes may sit before the
                // cursor, so the plan rescans from the start
                f.covered_ones += f.covered.or_counted(&f.acked);
                f.cursor = 0;
                (f.acked.count_ones(), f.wire_bytes, added)
            }
            Err(e) => {
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(e.code(), e.msg()));
            }
        };
        // any acked chunk beyond what we sent this epoch is pre-resume progress
        self.resumed = true;
        let mut actions = vec![Action::Progress {
            file,
            done: acked_count.min(entry.chunks) * entry.chunk_size as u64,
            total: entry.size,
            wire_bytes,
            resumed: true,
        }];
        // duplicate BITMAPs (multi-channel, replays) cost nothing: no state
        // change, no snapshot
        if added > 0 {
            actions.push(Action::SaveState);
        }
        // R1(b): the receiver holds every chunk but we hold no receipt for
        // the file — its DONE, or the RECEIPT that DONE triggered, was lost
        // with the connection. Ask for the receipt again.
        let ask_receipt = {
            let f = self.file_mut(file).expect("file state");
            if f.acked.count_ones() >= entry.chunks && !f.done_sent && !f.file_done {
                f.done_sent = true;
                true
            } else {
                false
            }
        };
        if ask_receipt {
            actions.push(self.send(Frame::Done { file }));
        }
        Ok(actions)
    }

    /// R1: the stored RECEIPT for an already verified file, re-stamped for
    /// the current epoch. The wire MAC is session-live (K_receipt differs
    /// per pairing), so it is computed again; the receipt itself — hash,
    /// size, timestamp and therefore the exported `macpf` — is unchanged.
    /// `None` when this side produced no receipt for the file (initiator,
    /// or a snapshot written before receipts were persisted).
    fn stored_receipt(&self, file: u16) -> Option<ReceiptMsg> {
        let stored = self.file_ref(file)?.receipt.clone()?;
        let k_receipt = self.k_receipt.as_ref().expect("keys");
        let mac = crate::receipt::receipt_mac(
            k_receipt,
            stored.file,
            &stored.sha256,
            stored.bytes,
            stored.ts,
        );
        Some(ReceiptMsg { mac, ..stored })
    }

    // ------------------------------------------------------------------
    // Sender: chunk plan (sequential-first; holes-first on resume)
    // ------------------------------------------------------------------

    /// Next chunk to send for `file`: ascending over chunks the receiver has
    /// not confirmed. Returns (index, read_len).
    pub fn next_send_chunk(&self, file: u16) -> Option<(u64, u32)> {
        if self.role != Role::Initiator || self.phase != Phase::Active {
            return None;
        }
        let entry = self.manifest.as_ref().and_then(|m| m.file(file))?;
        let f = self.files.iter().find(|f| f.id == file)?;
        if f.done_sent
            || f.file_done
            || self.paused.contains(&file)
            || self.cancelled.contains(&file)
            || self.retired.contains(&file)
        {
            return None;
        }
        let n = entry.chunks;
        // first index not acked and not sent this epoch, from the cursor
        let mut i = f.cursor;
        while i < n {
            if !f.acked.get(i) && !f.sent.get(i) {
                let len = std::cmp::min(
                    entry.chunk_size as u64,
                    entry.size - i * entry.chunk_size as u64,
                );
                return Some((i, len as u32));
            }
            i += 1;
        }
        // everything either sent or acked: if all acked -> done; if sent but
        // waiting, nothing to push now
        None
    }

    /// File ids in manifest order (glue iterates these for sending).
    pub fn file_ids(&self) -> Vec<u16> {
        self.manifest
            .as_ref()
            .map(|m| m.files.iter().map(|f| f.id).collect())
            .unwrap_or_default()
    }

    /// Sender glue read the chunk; returns encrypted wire bytes + actions.
    pub fn push_chunk_data(
        &mut self,
        file: u16,
        index: u64,
        bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<Action>)> {
        if self.is_terminal() {
            return err(ErrorCode::ProtoMalformed, "session not active");
        }
        if self.role != Role::Initiator {
            return err(
                ErrorCode::ProtoMalformed,
                "only the initiator pushes chunks",
            );
        }
        let Some(entry) = self.manifest.as_ref().and_then(|m| m.file(file).cloned()) else {
            return err(ErrorCode::ProtoMalformed, "chunk for unknown file");
        };
        if index >= entry.chunks {
            return err(ErrorCode::ProtoMalformed, "chunk index out of range");
        }
        let expected = std::cmp::min(
            entry.chunk_size as usize,
            (entry.size - index * entry.chunk_size as u64) as usize,
        );
        if bytes.len() != expected {
            return err(
                ErrorCode::StorageFailed,
                "read length does not match chunk plan",
            );
        }
        if bytes.len() > MAX_CHUNK_DATA {
            return err(
                ErrorCode::ProtoMalformed,
                "chunk data exceeds u16 length field",
            );
        }
        let use_gzip = self.file_gzip(file);
        let (data, gz) = if use_gzip {
            match compress_chunk(bytes) {
                Some(c) if c.len() < bytes.len() => (c, true),
                _ => (bytes.to_vec(), false),
            }
        } else {
            (bytes.to_vec(), false)
        };
        let frame = Frame::Chunk {
            file,
            index,
            gzip: gz,
            data,
        };
        let wire = self.encrypt_frame(&frame)?;
        let (done, wire_total) = {
            let f = self.file_mut(file).expect("file state");
            f.sent.set(index, true);
            f.cursor = index + 1;
            if f.covered.set_counted(index) {
                f.covered_ones += 1;
            }
            f.bytes_moved += bytes.len() as u64;
            f.wire_bytes += wire.len() as u64;
            (f.bytes_moved, f.wire_bytes)
        };
        self.chunks_since_save += 1;
        let mut actions = vec![Action::Progress {
            file,
            done,
            total: entry.size,
            wire_bytes: wire_total,
            resumed: self.resumed,
        }];
        // DONE fires when the receiver has (or will have, from this epoch's
        // sends) every chunk: |acked UNION sent| == chunks. On resume the
        // sent bitmap alone never fills (pre-resume chunks are only acked).
        let all_covered = {
            let f = self.file_ref(file).expect("file state");
            f.covered_ones >= entry.chunks && !f.done_sent
        };
        if all_covered {
            self.file_mut(file).expect("file state").done_sent = true;
            actions.push(self.send(Frame::Done { file }));
        }
        if self.chunks_since_save >= SAVE_EVERY_CHUNKS {
            self.chunks_since_save = 0;
            actions.push(Action::SaveState);
        }
        Ok((wire, actions))
    }

    fn file_gzip(&self, file: u16) -> bool {
        // Sender-side per-file decision (resolve_gzip_auto / FileSpec). The
        // manifest "gzip" field is informational; the per-chunk wire flag is
        // authoritative for the receiver.
        self.files
            .iter()
            .find(|f| f.id == file)
            .map(|f| f.gzip.unwrap_or(false))
            .unwrap_or(false)
    }

    /// Resolve gzip "auto" per file by probing 4 sample chunks (glue reads
    /// them from storage). Returns per-file decision and stores it.
    pub fn resolve_gzip_auto(&mut self, file: u16, samples: &[Vec<u8>]) -> Result<bool> {
        let use_gz = if samples.is_empty() {
            false
        } else {
            let mut raw = 0usize;
            let mut comp = 0usize;
            for s in samples {
                raw += s.len();
                comp += compress_chunk(s).map_or(s.len(), |c| c.len());
            }
            (comp as f64) < 0.9 * raw as f64
        };
        let f = self.file_mut(file).ok_or_else(|| {
            crate::error::Error::new(ErrorCode::ProtoMalformed, "unknown file for gzip probe")
        })?;
        f.gzip = Some(use_gz);
        Ok(use_gz)
    }

    // ------------------------------------------------------------------
    // Receipts (sender side)
    // ------------------------------------------------------------------

    fn on_receipt(&mut self, r: ReceiptMsg) -> Result<Vec<Action>> {
        if self.role != Role::Initiator {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "responder must not receive RECEIPT",
            ));
        }
        let Some(entry) = self.manifest.as_ref().and_then(|m| m.file(r.file).cloned()) else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "RECEIPT for unknown file"));
        };
        let k_receipt = self.k_receipt.as_ref().expect("keys").clone();
        if !crate::receipt::verify_receipt_mac(&k_receipt, &r) {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "RECEIPT MAC invalid"));
        }
        let verified =
            r.sha256.to_lowercase() == entry.sha256.to_lowercase() && r.bytes == entry.size;
        // a receipt the peer authenticated but cannot be parsed fails the
        // session closed, like every other malformed frame
        let digest_bytes = match hex::decode(&r.sha256) {
            Ok(d) => d,
            Err(_) => {
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "RECEIPT sha256 not hex"));
            }
        };
        let Ok(digest) = <[u8; 32]>::try_from(digest_bytes.as_slice()) else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "RECEIPT sha256 must be 32 bytes"));
        };
        let k_pf = self.k_pf.as_ref().expect("keys").clone();
        let macpf =
            crate::receipt::receipt_mac_pf(&k_pf, r.file, &r.sha256.to_lowercase(), r.bytes, r.ts);
        let receipt = Receipt::from_msg(
            &r,
            &hex::encode(self.sid),
            &self.pake1_b64,
            &self.pake2_b64,
            &macpf,
        );
        let f = self.file_mut(r.file).expect("file state");
        if f.file_done {
            // R1(d): a repeat of a receipt already held (re-sent after a
            // resume, or re-delivered on another channel) changes nothing
            return Ok(vec![]);
        }
        f.file_done = true;
        f.verified = verified;
        let mut actions = vec![
            Action::Receipt(receipt),
            Action::FileDone {
                file: r.file,
                sha256: digest,
                verified,
            },
            Action::SaveState,
        ];
        if self.all_files_settled_initiator() && !self.live_session() {
            self.phase = Phase::Done;
            actions.push(Action::SessionDone);
        }
        Ok(actions)
    }

    fn all_files_settled_initiator(&self) -> bool {
        !self.files.is_empty()
            && self.files.iter().all(|f| {
                f.file_done || self.cancelled.contains(&f.id) || self.retired.contains(&f.id)
            })
    }

    fn all_files_settled_receiver(&self) -> bool {
        !self.files.is_empty()
            && self.files.iter().all(|f| {
                f.file_done || self.cancelled.contains(&f.id) || self.retired.contains(&f.id)
            })
    }

    // ------------------------------------------------------------------
    // Cancel / pause / text
    // ------------------------------------------------------------------

    fn on_cancel(&mut self, file: u16) -> Result<Vec<Action>> {
        if file == FILE_ALL {
            self.phase = Phase::Failed;
            return Ok(vec![Action::Fail {
                code: ErrorCode::PeerCancel,
                msg: "peer cancelled the whole session".into(),
            }]);
        }
        if self.manifest.as_ref().and_then(|m| m.file(file)).is_none() {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "CANCEL for unknown file"));
        }
        // a repeated CANCEL changes nothing: no snapshot, no second Done
        if !self.cancelled.insert(file) {
            return Ok(vec![]);
        }
        if (self.all_files_settled_receiver() || self.all_files_settled_initiator())
            && !self.live_session()
        {
            self.phase = Phase::Done;
            return Ok(vec![Action::SessionDone]);
        }
        Ok(vec![Action::SaveState])
    }

    /// Local pause (emits PAUSE to the peer). `file` or FILE_ALL. The ids
    /// are remembered as locally paused: a peer RESUME never lifts them.
    /// A no-op once the session has ended.
    pub fn pause(&mut self, file: u16) -> Vec<Action> {
        if self.is_terminal() {
            return vec![];
        }
        let changed = self.set_paused_local(file, true);
        let mut actions = vec![self.send(Frame::Pause { file })];
        if changed {
            actions.push(Action::SaveState);
        }
        actions
    }

    /// Debug/diagnostic snapshot (no key material).
    pub fn debug_json(&self) -> String {
        let phase = match self.phase {
            Phase::Paired => "paired",
            Phase::HeloPending => "heloPending",
            Phase::Active => "active",
            Phase::Done => "done",
            Phase::Failed => "failed",
        };
        let files: Vec<serde_json::Value> = self
            .files
            .iter()
            .map(|f| {
                serde_json::json!({
                    "id": f.id,
                    "acked": f.acked.count_ones(),
                    "sent": f.sent.count_ones(),
                    "covered": f.covered_ones,
                    "have": f.have_ones,
                    "cursor": f.cursor,
                    "doneSent": f.done_sent,
                    "fileDone": f.file_done,
                })
            })
            .collect();
        serde_json::json!({
            "phase": phase,
            "role": match self.role { Role::Initiator => "initiator", Role::Responder => "responder" },
            "epoch": self.epoch,
            "resumed": self.resumed,
            "done": self.is_done(),
            "failed": self.is_failed(),
            "paused": self.paused.iter().copied().collect::<Vec<_>>(),
            "pausedLocal": self.paused_local.iter().copied().collect::<Vec<_>>(),
            "cancelled": self.cancelled.iter().copied().collect::<Vec<_>>(),
            "retired": self.retired.iter().copied().collect::<Vec<_>>(),
            "files": files,
        })
        .to_string()
    }

    /// Local resume (emits RESUME to the peer). Clears the pause however
    /// it was set, locally or by the peer. A no-op once the session ended.
    pub fn resume(&mut self, file: u16) -> Vec<Action> {
        if self.is_terminal() {
            return vec![];
        }
        let changed = self.set_paused_local(file, false);
        let mut actions = vec![self.send(Frame::Resume { file })];
        if changed {
            actions.push(Action::SaveState);
        }
        actions
    }

    /// Ids of the files in the manifest right now — what FILE_ALL means at
    /// this moment. Files appended later are not covered by an earlier
    /// FILE_ALL: the sender asks again.
    fn current_file_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.files.iter().map(|f| f.id)
    }

    /// Local API pause (`on`) / resume of `file` (or every current file for
    /// FILE_ALL). A local pause is remembered in `paused_local`, which
    /// only a local resume clears. Returns true when either set changed.
    fn set_paused_local(&mut self, file: u16, on: bool) -> bool {
        let before = (self.paused.len(), self.paused_local.len());
        if file == FILE_ALL {
            if on {
                let ids: Vec<u16> = self.current_file_ids().collect();
                self.paused.extend(ids.iter().copied());
                self.paused_local.extend(ids);
            } else {
                self.paused.clear();
                self.paused_local.clear();
            }
        } else if on {
            self.paused.insert(file);
            self.paused_local.insert(file);
        } else {
            self.paused.remove(&file);
            self.paused_local.remove(&file);
        }
        (self.paused.len(), self.paused_local.len()) != before
    }

    /// Peer PAUSE (`on`) / RESUME of `file` (or every current file for
    /// FILE_ALL). A peer RESUME never lifts a pause the local API asked
    /// for. Returns true when the effective pause set changed.
    fn set_paused_peer(&mut self, file: u16, on: bool) -> bool {
        let before = self.paused.len();
        if on {
            if file == FILE_ALL {
                let ids: Vec<u16> = self.current_file_ids().collect();
                self.paused.extend(ids);
            } else {
                self.paused.insert(file);
            }
        } else if file == FILE_ALL {
            let local: Vec<u16> = self.paused_local.iter().copied().collect();
            self.paused = local.into_iter().collect();
        } else if !self.paused_local.contains(&file) {
            self.paused.remove(&file);
        }
        self.paused.len() != before
    }

    /// Local cancel: clean close (SessionDone, no error). Emits CANCEL.
    /// A no-op once the session has ended.
    pub fn cancel(&mut self, file: u16) -> Vec<Action> {
        if self.is_terminal() {
            return vec![];
        }
        if file == FILE_ALL {
            let ids: Vec<u16> = self.files.iter().map(|f| f.id).collect();
            self.cancelled.extend(ids);
        } else {
            self.cancelled.insert(file);
        }
        let mut actions = vec![self.send(Frame::Cancel { file })];
        let settled = self.all_files_settled_initiator() || self.all_files_settled_receiver();
        // In a live share, cancelling one file keeps the session open;
        // cancelling everything is intent to leave.
        if settled && (file == FILE_ALL || !self.live_session()) {
            self.phase = Phase::Done;
            actions.push(Action::SessionDone);
        }
        actions
    }

    /// Send a TEXT frame (max 32 KiB). Returns encrypted wire bytes.
    pub fn send_text(&mut self, text: &str) -> Result<Vec<u8>> {
        if text.len() > MAX_TEXT_BYTES {
            return err(ErrorCode::ProtoMalformed, "TEXT exceeds 32 KiB");
        }
        if self.phase == Phase::Failed || self.phase == Phase::Done {
            return err(ErrorCode::ProtoMalformed, "session not active");
        }
        self.encrypt_frame(&Frame::Text(text.to_string()))
    }

    // ------------------------------------------------------------------
    // Live share (docs/LIVE-SHARE.md)
    // ------------------------------------------------------------------

    /// True when both sides agreed to keep the session open past the last
    /// settled file: the initiator marked the manifest live and the peer
    /// advertised CAPS_LIVE. Old peers collapse this to false.
    fn live_session(&self) -> bool {
        self.manifest.as_ref().is_some_and(|m| m.live)
            && self.peer_caps & CAPS_LIVE != 0
            && self.local_caps & CAPS_LIVE != 0
    }

    /// Leave a live share cleanly: sends BYE, ends the session.
    pub fn end_session(&mut self) -> Result<Vec<Action>> {
        if self.phase != Phase::Active || !self.live_session() {
            return err(
                ErrorCode::ProtoMalformed,
                "end_session: not an active live session",
            );
        }
        let mut actions = vec![self.send(Frame::Bye)];
        self.phase = Phase::Done;
        actions.push(Action::SessionDone);
        Ok(actions)
    }

    fn on_bye(&mut self) -> Result<Vec<Action>> {
        if !self.live_session() || self.phase != Phase::Active {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "BYE outside a live session"));
        }
        self.phase = Phase::Done;
        Ok(vec![Action::SessionDone])
    }

    /// Add files to a live session. Initiator only; requires the peer to
    /// have advertised CAPS_APPEND. New ids continue the manifest.
    pub fn append_files(&mut self, specs: &[FileSpec]) -> Result<Vec<Action>> {
        self.ensure_role(Role::Initiator)?;
        if self.phase != Phase::Active {
            return err(
                ErrorCode::ProtoMalformed,
                "append_files: session not active",
            );
        }
        if self.peer_caps & CAPS_APPEND == 0 || self.local_caps & CAPS_APPEND == 0 {
            return err(
                ErrorCode::ProtoMalformed,
                "append not enabled between these peers",
            );
        }
        if specs.is_empty() {
            return err(ErrorCode::PathRejected, "append_files: no files");
        }
        let base = self
            .manifest
            .as_ref()
            .ok_or_else(|| Error::new(ErrorCode::PathRejected, "append before set_files"))?
            .files
            .len() as u16;
        let mut entries = Vec::with_capacity(specs.len());
        let mut retire: Vec<u16> = Vec::new();
        for (i, s) in specs.iter().enumerate() {
            let id = base
                .checked_add(i as u16)
                .ok_or_else(|| Error::new(ErrorCode::PathRejected, "file id overflows u16"))?;
            if let Some(target) = s.supersedes {
                if target == id {
                    return err(
                        ErrorCode::PathRejected,
                        "append_files: supersedes own file id",
                    );
                }
                let t = self
                    .manifest
                    .as_ref()
                    .and_then(|m| m.file(target))
                    .ok_or_else(|| {
                        Error::new(
                            ErrorCode::PathRejected,
                            format!("append_files: supersedes unknown file {target}"),
                        )
                    })?;
                if self.cancelled.contains(&target) {
                    return err(
                        ErrorCode::PathRejected,
                        "append_files: supersedes a cancelled file",
                    );
                }
                if t.name != s.name || t.path != s.path {
                    return err(
                        ErrorCode::PathRejected,
                        "append_files: supersedes name/path mismatch",
                    );
                }
                retire.push(target);
            }
            entries.push(build_entry(id, s, self.chunk_size)?);
        }
        // Re-validate the whole extended manifest (ids, limits, totals).
        let mut extended = self.manifest.clone().expect("manifest checked above");
        extended
            .total
            .checked_add(entries.iter().map(|e| e.size).sum::<u64>())
            .ok_or_else(|| Error::new(ErrorCode::PathRejected, "manifest total overflow"))?;
        extended.total = extended
            .total
            .saturating_add(entries.iter().map(|e| e.size).sum::<u64>());
        extended.files.extend(entries.iter().cloned());
        extended.validate_live(&self.retired_ids())?;
        // R2: the extended manifest must stay within the wire cap
        if serialized_len(&extended) > MANIFEST_MAX_BYTES {
            return err(ErrorCode::PathRejected, "manifest too large");
        }
        // Empty appended files are immediately DONE, like at session start.
        // R2(d): the entries travel in consecutive APPEND frames that each
        // fit the transport; the receiver validates and applies every
        // frame on its own (ids continue from its manifest length).
        let mut actions = Vec::new();
        for batch in split_append(&entries) {
            actions.push(self.send(Frame::Append(batch.to_vec())));
        }
        for e in &entries {
            self.files.push(file_state(e));
            if e.chunks == 0 {
                if let Some(f) = self.files.last_mut() {
                    f.done_sent = true;
                }
                actions.push(self.send(Frame::Done { file: e.id }));
            }
        }
        self.manifest = Some(extended);
        self.retired.extend(retire);
        self.carry_appended_gzip(base, specs);
        actions.push(Action::SaveState);
        Ok(actions)
    }

    fn carry_appended_gzip(&mut self, base: u16, specs: &[FileSpec]) {
        for (i, spec) in specs.iter().enumerate() {
            if let Some(id) = base.checked_add(i as u16)
                && let Some(f) = self.files.iter_mut().find(|f| f.id == id)
            {
                f.gzip = Some(spec.gzip);
            }
        }
    }

    fn on_append(&mut self, entries: Vec<crate::manifest::FileEntry>) -> Result<Vec<Action>> {
        if self.role == Role::Initiator {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "initiator must not receive APPEND",
            ));
        }
        if self.phase != Phase::Active {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "APPEND outside an active session",
            ));
        }
        if self.peer_caps & CAPS_APPEND == 0 || self.local_caps & CAPS_APPEND == 0 {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "APPEND not enabled between these peers",
            ));
        }
        let Some(m) = self.manifest.as_ref() else {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "APPEND before MANIFEST"));
        };
        if entries.is_empty() {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "empty APPEND"));
        }
        // F9: replayed APPEND (re-delivery on another channel) is idempotent
        // when every entry is already part of the manifest verbatim.
        if entries.iter().all(|e| m.file(e.id) == Some(e)) {
            return Ok(vec![]);
        }
        let base = m.files.len() as u16;
        for (i, e) in entries.iter().enumerate() {
            let expect = base
                .checked_add(i as u16)
                .ok_or_else(|| Error::new(ErrorCode::ProtoMalformed, "file id overflows u16"))?;
            if e.id != expect {
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(
                    ErrorCode::ProtoMalformed,
                    &format!("APPEND id {} out of sequence (expected {expect})", e.id),
                ));
            }
            if e.chunk_size != self.chunk_size {
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(ErrorCode::ProtoMalformed, "APPEND mixes chunk sizes"));
            }
            if let Err(e) = validate_entry(e) {
                self.phase = Phase::Failed;
                return Ok(self.fail_pair(e.code(), e.msg()));
            }
            if let Some(target) = e.supersedes {
                let Some(t) = m.file(target) else {
                    self.phase = Phase::Failed;
                    return Ok(self.fail_pair(
                        ErrorCode::ProtoMalformed,
                        &format!("APPEND supersedes unknown file {target}"),
                    ));
                };
                if self.cancelled.contains(&target) {
                    self.phase = Phase::Failed;
                    return Ok(self.fail_pair(
                        ErrorCode::ProtoMalformed,
                        "APPEND supersedes a cancelled file",
                    ));
                }
                if t.name != e.name || t.path != e.path {
                    self.phase = Phase::Failed;
                    return Ok(self.fail_pair(
                        ErrorCode::ProtoMalformed,
                        "APPEND supersedes name/path mismatch",
                    ));
                }
            }
        }
        let mut extended = m.clone();
        extended.total = extended
            .total
            .saturating_add(entries.iter().map(|e| e.size).sum::<u64>());
        extended.files.extend(entries.iter().cloned());
        if let Err(e) = extended.validate_live(&self.retired_ids()) {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(e.code(), e.msg()));
        }
        for e in &entries {
            if let Some(target) = e.supersedes {
                self.retired.insert(target);
            }
            self.files.push(file_state(e));
        }
        self.manifest = Some(extended);
        Ok(vec![Action::FilesAdded(entries), Action::SaveState])
    }

    /// M4: initiator removes a file from the live share. The receiver keeps
    /// whatever it already has and marks it as removed. Idempotent.
    pub fn remove_file(&mut self, file: u16) -> Result<Vec<Action>> {
        self.ensure_role(Role::Initiator)?;
        if self.phase != Phase::Active {
            return err(ErrorCode::ProtoMalformed, "remove_file: session not active");
        }
        let want = CAPS_SYNC | CAPS_APPEND;
        if (self.peer_caps & want) != want || (self.local_caps & want) != want {
            return err(ErrorCode::ProtoMalformed, "peer lacks sync capability");
        }
        if self.manifest.as_ref().and_then(|m| m.file(file)).is_none() {
            return err(
                ErrorCode::PathRejected,
                format!("remove_file: unknown file {file}"),
            );
        }
        if !self.retired.insert(file) {
            return Ok(vec![]);
        }
        let mut actions = vec![self.send(Frame::Remove { file }), Action::SaveState];
        // like cancel: retiring the last unsettled file completes a one-shot
        // session; a live share stays open
        if self.all_files_settled_initiator() && !self.live_session() {
            self.phase = Phase::Done;
            actions.push(Action::SessionDone);
        }
        Ok(actions)
    }

    fn on_remove(&mut self, file: u16) -> Result<Vec<Action>> {
        if self.role == Role::Initiator {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "initiator must not receive REMOVE",
            ));
        }
        if self.phase != Phase::Active {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "REMOVE outside an active session",
            ));
        }
        if self.peer_caps & CAPS_SYNC == 0 || self.local_caps & CAPS_SYNC == 0 {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                "REMOVE not enabled between these peers",
            ));
        }
        if self.manifest.as_ref().and_then(|m| m.file(file)).is_none() {
            self.phase = Phase::Failed;
            return Ok(self.fail_pair(
                ErrorCode::ProtoMalformed,
                &format!("REMOVE for unknown file {file}"),
            ));
        }
        if !self.retired.insert(file) {
            return Ok(vec![]);
        }
        let mut actions = vec![Action::FileRemoved { file }, Action::SaveState];
        if self.all_files_settled_receiver() && !self.live_session() {
            self.phase = Phase::Done;
            actions.push(Action::SessionDone);
        }
        Ok(actions)
    }

    // ------------------------------------------------------------------
    // Encrypt / decrypt plumbing
    // ------------------------------------------------------------------

    fn tx_dir(&self) -> Dir {
        match self.role {
            Role::Initiator => InitiatorToResponder,
            Role::Responder => ResponderToInitiator,
        }
    }

    fn rx_dir(&self) -> Dir {
        match self.role {
            Role::Initiator => ResponderToInitiator,
            Role::Responder => InitiatorToResponder,
        }
    }

    /// Encrypt + advance the tx counter. Returns wire bytes; errors when the
    /// counter is exhausted (F9: no wrap-around → no key+nonce reuse).
    fn encrypt_frame(&mut self, frame: &Frame) -> Result<Vec<u8>> {
        // D4: the header `seq` field carries the encryption counter for
        // EVERY frame (chunk_index stays in the CHUNK payload), so frame
        // decryption never depends on cross-channel arrival order.
        let counter = self.tx_counter;
        let mut plain = Vec::new();
        frame.encode(&mut plain, counter);
        // W4: a control frame above the SCTP message limit can never reach
        // the peer; fail the session instead of letting the transport drop
        // it silently.
        if frame.kind() != FrameType::Chunk && plain.len() + 16 > MAX_CONTROL_FRAME {
            return err(
                ErrorCode::ProtoMalformed,
                format!(
                    "control frame 0x{:02X} exceeds {MAX_CONTROL_FRAME} bytes",
                    frame.kind() as u8
                ),
            );
        }
        let mut header = [0u8; 12];
        header.copy_from_slice(&plain[..12]);
        let Some(key) = self.k_tx.as_ref().cloned() else {
            return err(ErrorCode::ProtoMalformed, "session not paired");
        };
        let ct = crypto::encrypt_frame(
            &key,
            self.epoch,
            self.tx_dir(),
            counter,
            &header,
            &plain[12..],
        );
        self.tx_counter = self.tx_counter.checked_add(1).ok_or_else(|| {
            crate::error::Error::new(ErrorCode::ProtoMalformed, "tx counter exhausted")
        })?;
        let mut wire = plain[..12].to_vec();
        wire.extend_from_slice(&ct);
        Ok(wire)
    }

    fn send(&mut self, frame: Frame) -> Action {
        match self.encrypt_frame(&frame) {
            Ok(wire) => Action::Send(wire),
            Err(e) => self.fail_action(e.code(), e.msg()),
        }
    }

    fn decrypt(&mut self, header: &[u8; 12], ct: &[u8]) -> Result<Frame> {
        if self.k_rx.is_none() {
            return err(
                ErrorCode::ProtoMalformed,
                "frame received before pairing completed",
            );
        }
        let key = self.k_rx.as_ref().expect("keys").clone();
        // D4: the counter rides in the header seq field
        let counter = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let pt = crypto::decrypt_frame(&key, self.epoch, self.rx_dir(), counter, header, ct)?;
        self.rx_counter = self.rx_counter.wrapping_add(1);
        let mut wire = header.to_vec();
        wire.extend_from_slice(&pt);
        Frame::decode(&wire)
    }

    // ------------------------------------------------------------------
    // Pairing internals
    // ------------------------------------------------------------------

    fn empty(
        role: Role,
        sid: [u8; 16],
        epoch: u32,
        private3: bool,
        passphrase: &str,
    ) -> Result<Session> {
        let canonical = Zeroizing::new(crate::pake::canonical_passphrase(passphrase));
        Ok(Session {
            role,
            sid,
            epoch,
            private3,
            channels: 1,
            chunk_size: crate::CHUNK_SIZE_DEFAULT,
            passphrase: canonical,
            k_root: None,
            k_tx: None,
            k_rx: None,
            k_confirm: None,
            k_receipt: None,
            k_pf: None,
            pake: None,
            pake1_b64: String::new(),
            pake2_b64: String::new(),
            offer_sdp: String::new(),
            answer_sdp: String::new(),
            tx_counter: 0,
            rx_counter: 0,
            env_offer_sealed: false,
            env_answer_sealed: false,
            ctrl_seq: 0,
            phase: Phase::Paired,
            helo_received: false,
            helo_sent: false,
            manifest_sent: false,
            manifest: None,
            files: vec![],
            paused: BTreeSet::new(),
            paused_local: BTreeSet::new(),
            cancelled: BTreeSet::new(),
            retired: BTreeSet::new(),
            resumed: false,
            peer_caps: 0,
            local_caps: CAPS_LIVE | CAPS_APPEND | CAPS_SYNC,
            chunks_since_save: 0,
            hashers: Default::default(),
            manifest_rx: None,
        })
    }

    fn ensure_role(&self, role: Role) -> Result<()> {
        if self.role == role {
            Ok(())
        } else {
            err(
                ErrorCode::ProtoMalformed,
                "operation not allowed for this role",
            )
        }
    }

    /// Every pairing/resume entry point funnels through this: an error
    /// fails the session closed (phase Failed, every key dropped), so a
    /// half-finished pairing can neither send under the previous pairing's
    /// keys nor pass for a live session.
    fn pairing<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let out = f(self);
        if out.is_err() {
            self.fail_closed();
        }
        out
    }

    fn fail_closed(&mut self) {
        self.phase = Phase::Failed;
        self.pake = None;
        self.drop_keys();
    }

    /// Forget every key: on a failed pairing (fail closed) and on drop.
    fn drop_keys(&mut self) {
        self.k_root = None;
        self.k_tx = None;
        self.k_rx = None;
        self.k_confirm = None;
        self.k_receipt = None;
        self.k_pf = None;
    }

    /// Done and Failed are absorbing: nothing revives or extends them.
    fn is_terminal(&self) -> bool {
        matches!(self.phase, Phase::Done | Phase::Failed)
    }

    /// Neither cancelled nor retired (M4): still part of the transfer.
    fn id_live(&self, id: u16) -> bool {
        !self.cancelled.contains(&id) && !self.retired.contains(&id)
    }

    fn retired_ids(&self) -> Vec<u16> {
        self.retired.iter().copied().collect()
    }

    fn pair_start(&mut self, offer_sdp: &str) -> Result<()> {
        if offer_sdp.is_empty() {
            return err(ErrorCode::ProtoMalformed, "offer SDP required");
        }
        self.offer_sdp = offer_sdp.to_string();
        let pake = PakeSide::start_initiator(self.passphrase.as_bytes(), &self.sid);
        self.pake = Some(pake);
        self.phase = Phase::Paired;
        Ok(())
    }

    fn pair_respond(&mut self, env1: &Envelope1) -> Result<()> {
        let pake_a_msg = crate::envelope::b64_decode(&env1.pake)?;
        let pake = PakeSide::start_responder(self.passphrase.as_bytes(), &self.sid);
        let own_msg = pake.message().to_vec();
        let secret = pake.finish(&pake_a_msg)?;
        self.pake1_b64 = env1.pake.clone();
        self.pake2_b64 = crate::envelope::b64(&own_msg);
        self.derive_keys(&secret);
        self.offer_sdp = env1.sdp.clone().unwrap_or_default();
        self.phase = Phase::Paired;
        Ok(())
    }

    fn pair_finish(&mut self, pake2_b64: &str) -> Result<()> {
        let pake = self.pake.take().ok_or_else(|| {
            crate::error::Error::new(ErrorCode::ProtoMalformed, "pairing already finished")
        })?;
        let pake2 = crate::envelope::b64_decode(pake2_b64)?;
        let secret = pake.finish(&pake2)?;
        self.pake2_b64 = pake2_b64.to_string();
        self.derive_keys(&secret);
        Ok(())
    }

    fn derive_keys(&mut self, secret: &[u8]) {
        // F1: a (re-)pairing derives a fresh K_root; the one-shot envelope
        // guards arm only here. A pairing that fails before new keys exist
        // can therefore never fall back to the previous pairing's keys.
        self.env_offer_sealed = false;
        self.env_answer_sealed = false;
        let root = crypto::derive_root(secret, &self.sid);
        let k_tx = crypto::derive_dir_key(&root, &self.sid, self.tx_dir(), self.epoch);
        let k_rx = crypto::derive_dir_key(&root, &self.sid, self.rx_dir(), self.epoch);
        let k_confirm = crypto::derive_confirm(&root, &self.sid);
        let k_receipt = crypto::derive_receipt(&root, &self.sid);
        let k_pf = crypto::derive_receipt_pf(self.passphrase.as_bytes(), &self.sid);
        self.k_root = Some(root);
        self.k_tx = Some(k_tx);
        self.k_rx = Some(k_rx);
        self.k_confirm = Some(k_confirm);
        self.k_receipt = Some(k_receipt);
        self.k_pf = Some(k_pf);
    }

    fn build_envelope1(&mut self) -> Result<String> {
        let pake = self
            .pake
            .as_ref()
            .expect("pairing started")
            .message()
            .to_vec();
        self.pake1_b64 = crate::envelope::b64(&pake);
        let env1 = Envelope1 {
            v: PROTOCOL_VERSION,
            sid: hex::encode(self.sid),
            pake: self.pake1_b64.clone(),
            sdp: if self.private3 {
                None
            } else {
                Some(self.offer_sdp.clone())
            },
            ep: self.epoch,
            mode: if self.private3 {
                "p3".into()
            } else {
                "p2".into()
            },
            ch: self.channels,
        };
        crate::envelope::serialize(&env1)
    }

    fn build_envelope2(&mut self, mode: PairingMode) -> Result<String> {
        if self.pake2_b64.is_empty() {
            return err(ErrorCode::ProtoMalformed, "pairing not started");
        }
        let sdpe = if mode == PairingMode::P2 {
            // F1: the answer subkey seals exactly one SDP per pairing; a
            // second call would reuse the GCM key+nonce.
            if self.env_answer_sealed {
                return err(
                    ErrorCode::SecPakeFailed,
                    "envelope key already used for this pairing",
                );
            }
            let k = self.k_root.as_ref().ok_or_else(|| {
                crate::error::Error::new(ErrorCode::ProtoMalformed, "keys not derived")
            })?;
            let ct = crypto::encrypt_sdp(
                &crypto::derive_env_answer(k, &self.sid),
                "sdp-answer",
                &self.answer_sdp,
            );
            self.env_answer_sealed = true;
            Some(crate::envelope::b64(&ct))
        } else {
            None
        };
        crate::envelope::serialize(&Envelope2 {
            v: PROTOCOL_VERSION,
            pake: self.pake2_b64.clone(),
            sdpe,
        })
    }

    fn parse_envelope1(raw: &str) -> Result<Envelope1> {
        let json = crate::envelope::inflate(raw)?;
        let env1: Envelope1 = serde_json::from_str(&json).map_err(|e| {
            crate::error::Error::new(
                ErrorCode::ProtoMalformed,
                format!("bad envelope-1 JSON: {e}"),
            )
        })?;
        Ok(env1)
    }

    fn reset_transport_state(&mut self) {
        self.tx_counter = 0;
        self.rx_counter = 0;
        self.ctrl_seq = 0;
        self.helo_received = false;
        // a re-paired link announces itself again: `helo_sent` gates
        // on_channel_open, and a stale `true` would silence the HELO (the
        // peer then fails on the first frame that is not one)
        self.helo_sent = false;
        self.chunks_since_save = 0;
        self.hashers.clear();
        self.manifest_rx = None;
        // Flow control from the peer belonged to the link that is gone: a
        // re-pairing starts unpaused, or a sender paused by a receiver that
        // dropped would never stream again. Pauses the local user chose stay.
        self.paused.retain(|id| self.paused_local.contains(id));
        // sender: this epoch re-sends anything not acked; coverage is
        // recomputed from the receiver-confirmed bitmap only
        for f in &mut self.files {
            f.sent = Bitmap::new(f.sent.len());
            f.cursor = 0; // rescan from the start of this epoch's plan
            f.covered = Bitmap::new(f.acked.len());
            f.covered_ones = f.covered.or_counted(&f.acked);
            f.done_sent = f.file_done;
            f.done_claimed = f.done_claimed || f.file_done;
            // nothing was sent in this epoch yet: verified files re-send
            // their receipt once at the resume handshake (R1)
            f.receipt_sent = false;
        }
    }

    // ------------------------------------------------------------------
    // Snapshots
    // ------------------------------------------------------------------

    pub fn snapshot(&self) -> String {
        let snap = Snapshot {
            v: PROTOCOL_VERSION,
            role: self.role,
            sid: hex::encode(self.sid),
            epoch: self.epoch,
            private3: self.private3,
            channels: self.channels,
            manifest: self.manifest.clone(),
            tx: self.tx_counter,
            rx: self.rx_counter,
            ctrl_seq: self.ctrl_seq,
            resumed: self.resumed,
            files: self
                .files
                .iter()
                .map(|f| FileSnap {
                    id: f.id,
                    sent: Some(BitmapJson::from(&f.sent)),
                    acked: Some(BitmapJson::from(&f.acked)),
                    have: Some(BitmapJson::from(&f.have)),
                    done_claimed: f.done_claimed,
                    done_sent: f.done_sent,
                    file_done: f.file_done,
                    verified: f.verified,
                    receipt_sent: f.receipt_sent,
                    bytes_moved: f.bytes_moved,
                    wire_bytes: f.wire_bytes,
                    dups: f.dups,
                    gzip: f.gzip,
                    receipt: f.receipt.clone(),
                })
                .collect(),
            paused: self.paused.iter().copied().collect(),
            paused_local: self.paused_local.iter().copied().collect(),
            cancelled: self.cancelled.iter().copied().collect(),
            retired: self.retired.iter().copied().collect(),
        };
        serde_json::to_string(&snap).expect("snapshot serializes")
    }

    pub fn restore(json: &str) -> Result<Session> {
        let snap: Snapshot = serde_json::from_str(json).map_err(|e| {
            crate::error::Error::new(ErrorCode::StorageFailed, format!("bad snapshot: {e}"))
        })?;
        if snap.v != PROTOCOL_VERSION {
            return err(ErrorCode::ProtoVersion, "snapshot version mismatch");
        }
        let sid = crate::envelope::parse_sid(&snap.sid)?;
        // NOTE: no key material in snapshots; keys are re-derived on resume.
        let mut s = Session {
            role: snap.role,
            sid,
            epoch: snap.epoch,
            private3: snap.private3,
            channels: snap.channels.clamp(1, crate::CHANNELS_MAX),
            chunk_size: snap
                .manifest
                .as_ref()
                .and_then(|m| m.files.first())
                .map(|f| f.chunk_size)
                .unwrap_or(crate::CHUNK_SIZE_DEFAULT),
            passphrase: Zeroizing::new(String::new()),
            k_root: None,
            k_tx: None,
            k_rx: None,
            k_confirm: None,
            k_receipt: None,
            k_pf: None,
            pake: None,
            pake1_b64: String::new(),
            pake2_b64: String::new(),
            offer_sdp: String::new(),
            answer_sdp: String::new(),
            tx_counter: snap.tx,
            rx_counter: snap.rx,
            env_offer_sealed: false,
            env_answer_sealed: false,
            ctrl_seq: snap.ctrl_seq,
            phase: Phase::Paired,
            helo_received: false,
            helo_sent: false,
            manifest_sent: false,
            manifest: None,
            files: vec![],
            paused: snap.paused.into_iter().collect(),
            paused_local: snap.paused_local.into_iter().collect(),
            cancelled: snap.cancelled.into_iter().collect(),
            retired: snap.retired.into_iter().collect(),
            resumed: snap.resumed,
            peer_caps: 0,
            local_caps: CAPS_LIVE | CAPS_APPEND | CAPS_SYNC,
            chunks_since_save: 0,
            hashers: Default::default(),
            manifest_rx: None,
        };
        if let Some(m) = &snap.manifest {
            let retired = s.retired_ids();
            let manifest = m.clone();
            s.set_manifest(manifest, &retired).map_err(|e| {
                Error::new(
                    ErrorCode::StorageFailed,
                    format!("bad snapshot: {}", e.msg()),
                )
            })?;
        }
        for fs in snap.files {
            if let Some(f) = s.files.iter_mut().find(|f| f.id == fs.id) {
                let want = f.have.len();
                // validated before anything is allocated: a corrupt length
                // or run list comes back as an error, never an abort/OOM
                let to_bitmap = |b: &BitmapJson| {
                    if b.len != want {
                        return Err(crate::error::Error::new(
                            ErrorCode::StorageFailed,
                            "snapshot bitmap length does not match the manifest",
                        ));
                    }
                    if b.runs.len() as u64 > want {
                        return Err(crate::error::Error::new(
                            ErrorCode::StorageFailed,
                            "snapshot bitmap has more runs than bits",
                        ));
                    }
                    b.to_bitmap().map_err(|e| {
                        crate::error::Error::new(
                            ErrorCode::StorageFailed,
                            format!("bad snapshot bitmap: {e}"),
                        )
                    })
                };
                if let Some(b) = &fs.sent {
                    f.sent = to_bitmap(b)?;
                }
                if let Some(b) = &fs.acked {
                    f.acked = to_bitmap(b)?;
                }
                if let Some(b) = &fs.have {
                    f.have = to_bitmap(b)?;
                }
                f.done_claimed = fs.done_claimed;
                f.done_sent = fs.done_sent;
                f.file_done = fs.file_done;
                f.verified = fs.verified;
                f.receipt_sent = fs.receipt_sent;
                f.bytes_moved = fs.bytes_moved;
                f.wire_bytes = fs.wire_bytes;
                f.dups = fs.dups;
                f.gzip = fs.gzip;
                f.receipt = fs.receipt;
                f.have_ones = f.have.count_ones();
                // covered = acked | sent, word-wise
                let mut covered = Bitmap::new(want);
                let from_acked = covered.or_counted(&f.acked);
                f.covered_ones = from_acked + covered.or_counted(&f.sent);
                f.covered = covered;
                f.cursor = 0;
            }
        }
        Ok(s)
    }

    // ------------------------------------------------------------------
    // Introspection for glue/tests
    // ------------------------------------------------------------------

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn sid_hex(&self) -> String {
        hex::encode(self.sid)
    }

    pub fn sid(&self) -> [u8; 16] {
        self.sid
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Visual verification checksum (Wormhole-style): first 4 bytes of
    /// SHA-256(K_confirm) as 8 uppercase hex chars. Both peers derive the
    /// same value after pairing; comparing them on screen/voice detects an
    /// active MITM in the signaling channel. Empty before pairing.
    pub fn verify_checksum(&self) -> Option<String> {
        use sha2::Digest;
        let k = self.k_confirm.as_ref()?;
        let d = sha2::Sha256::digest(**k);
        let hex = hex::encode(d);
        let upper = hex[..8].to_uppercase();
        Some(format!("{} {}", &upper[..4], &upper[4..]))
    }

    /// Whether this session uses private (p3) pairing (restored on resume).
    pub fn private3(&self) -> bool {
        self.private3
    }

    /// Data channel count of this session (restored/resumed from the envelope).
    pub fn channels(&self) -> usize {
        self.channels
    }

    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    pub fn is_failed(&self) -> bool {
        self.phase == Phase::Failed
    }

    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    /// The (decrypted) answer SDP known to this side; empty before pairing.
    pub fn answer_sdp(&self) -> &str {
        &self.answer_sdp
    }

    /// The offer SDP known to this side; empty before pairing (responder in
    /// p3 learns it from blob-3).
    pub fn offer_sdp(&self) -> &str {
        &self.offer_sdp
    }

    pub fn file_progress(&self, file: u16) -> Option<(u64, u64, u64)> {
        let f = self.files.iter().find(|f| f.id == file)?;
        Some((
            f.bytes_moved,
            self.manifest
                .as_ref()
                .and_then(|m| m.file(file))
                .map(|e| e.size)
                .unwrap_or(0),
            f.wire_bytes,
        ))
    }

    /// True while this is a live share that both sides keep open.
    pub fn is_live(&self) -> bool {
        self.live_session()
    }

    pub fn dup_count(&self, file: u16) -> u64 {
        self.files
            .iter()
            .find(|f| f.id == file)
            .map(|f| f.dups)
            .unwrap_or(0)
    }

    pub fn is_paused(&self, file: u16) -> bool {
        self.paused.contains(&file)
    }

    pub fn resumed(&self) -> bool {
        self.resumed
    }

    pub fn pake_messages_b64(&self) -> (String, String) {
        (self.pake1_b64.clone(), self.pake2_b64.clone())
    }

    /// K_root hex — TEST/vectors only (never log in production paths).
    /// F8: compiled only under the `test-util` feature so no production or
    /// third-party build ever exposes key material.
    #[cfg(feature = "test-util")]
    pub fn k_root_hex_for_test(&self) -> Option<String> {
        self.k_root.as_ref().map(|k| hex::encode(**k))
    }

    pub fn file_done(&self, file: u16) -> bool {
        self.files
            .iter()
            .find(|f| f.id == file)
            .map(|f| f.file_done)
            .unwrap_or(false)
    }

    /// Neither cancelled nor retired (M4): still part of the transfer.
    fn file_live(&self, f: &FileState) -> bool {
        self.id_live(f.id)
    }

    fn file_mut(&mut self, id: u16) -> Option<&mut FileState> {
        self.files.iter_mut().find(|f| f.id == id)
    }

    fn file_ref(&self, id: u16) -> Option<&FileState> {
        self.files.iter().find(|f| f.id == id)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.passphrase.zeroize();
        self.drop_keys();
        self.offer_sdp.zeroize();
        self.answer_sdp.zeroize();
    }
}

/// gzip-compress `data` and return the compressed length (probe helper for
/// the "auto" policy).
pub fn gzip_probe_bytes(data: &[u8]) -> usize {
    compress_chunk(data).map_or(data.len(), |c| c.len())
}

/// gzip a chunk (level 6, rust_backend). `None` when compression failed:
/// the caller ships the chunk raw instead of corrupt gzip bytes.
fn compress_chunk(data: &[u8]) -> Option<Vec<u8>> {
    use flate2::read::GzEncoder;
    use std::io::Read;
    let mut enc = GzEncoder::new(data, flate2::Compression::default());
    let mut out = Vec::new();
    enc.read_to_end(&mut out).ok().map(|_| out)
}

/// gunzip a chunk with a hard output cap; PROTO_MALFORMED on bombs.
fn decompress_chunk(data: &[u8], expected: usize) -> Result<Vec<u8>> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    let dec = GzDecoder::new(data);
    let mut limited = dec.take(crate::CHUNK_SIZE_MAX as u64 + 1);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|_| crate::error::Error::new(ErrorCode::ProtoMalformed, "bad gzip chunk"))?;
    if out.len() > crate::CHUNK_SIZE_MAX as usize || out.len() != expected {
        return err(ErrorCode::ProtoMalformed, "chunk decompressed size invalid");
    }
    Ok(out)
}
