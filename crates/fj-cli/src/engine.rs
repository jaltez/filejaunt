//! Transfer engines: sender (offer side) and receiver (answer side), driven
//! by `fj-protocol::Session` + `fj-webrtc::PeerHandle`.
//!
//! Frame flow: `PeerHandle` callbacks (awaited in webrtc-rs's per-channel
//! read loops) push decrypted wire bytes into a bounded tokio mpsc channel,
//! so a peer that outruns the consumer is back-pressured instead of
//! buffered; the async engine drains the channel and feeds
//! `session.on_frame`. Outbound `Action::Send` bytes from channel-open go
//! to ALL data channels (HELO/MANIFEST are idempotent on the peer); chunk
//! data rides channel `index % channels`.
//!
//! Receiver safety net: nothing is written before the user (or `--yes`)
//! consents to the listing of what the manifest would write; chunks land in
//! `<name>.fjpart` and are renamed to the final name only once the hash
//! verified; every path component is opened relative to its parent with
//! `O_NOFOLLOW`, so no symlink is ever followed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::Duration;

use fj_protocol::manifest::{FileEntry, FileSpec};
use fj_protocol::pake::AttemptLimiter;
use fj_protocol::session::{Action, Session, SessionOpts};
use fj_protocol::{ErrorCode, FILE_ALL};
use fj_webrtc::{IceConfig, PeerHandle};
use tokio::sync::mpsc as tokio_mpsc;

use crate::store::Store;
use crate::ui;
use crate::ui::{Mode, Out};

pub const PUBLIC_STUN: &[&str] = &[
    "stun:stun.l.google.com:19302",
    "stun:stun1.l.google.com:19302",
];

/// Inbound frames held per peer connection before the webrtc read loops
/// wait (true backpressure towards the sender).
const FRAME_QUEUE: usize = 128;
/// Frames handled per receiver loop round, so liveness checks stay live.
const FRAME_BATCH: usize = 256;
/// Slices of a completed file handed from the reader thread to the re-hash.
const HASH_SLICE: usize = 1024 * 1024;
/// Receiver: no frame at all for this long (not paused, nothing hashing).
const RECEIVER_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Sender: chunks waiting but none move for this long.
const SENDER_STALL_TIMEOUT: Duration = Duration::from_secs(15);
/// Sender: nothing left to push and no frame for this long (a receiver
/// re-hashing a huge file stays silent, legitimately, for a long time).
const SENDER_WAIT_TIMEOUT: Duration = Duration::from_secs(60 * 30);
/// Sender: "still waiting" log cadence while waiting for the peer.
const SENDER_WAIT_LOG_EVERY: Duration = Duration::from_secs(30);
/// A closed connection gets this long to deliver the frames still in its
/// read loop (the last RECEIPT/DONE) before the loop gives up.
const DEAD_GRACE: Duration = Duration::from_secs(2);
/// File names listed before "… and K more".
const LISTING_MAX_NAMES: usize = 20;
/// Signaling events queued from the relay before new ones are dropped.
const RELAY_QUEUE: usize = 8;
/// Suffix of the in-progress file next to its final name.
const PART_SUFFIX: &str = ".fjpart";

pub fn parse_stun(spec: &str) -> Vec<String> {
    match spec.trim() {
        "none" => vec![],
        "public" => PUBLIC_STUN.iter().map(|s| s.to_string()).collect(),
        other => other
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    }
}

/// USER:PASS@HOST:PORT -> (turn:host:port, user, pass)
pub fn parse_turn(spec: &str) -> Option<(String, String, String)> {
    let (userpass, hostport) = spec.rsplit_once('@')?;
    let (user, pass) = userpass.split_once(':')?;
    let hostport = hostport.trim_start_matches("turn://");
    Some((
        format!("turn:{hostport}"),
        user.to_string(),
        pass.to_string(),
    ))
}

/// Engine outcome: `Done` = clean session completion (exit 0).
pub enum Outcome {
    Done,
}

struct LocalFile {
    spec: FileSpec,
    path: PathBuf,
}

pub struct Engine {
    pub out: Out,
    pub store: Store,
    pub ice: IceConfig,
    pub channels: usize,
    pub yes: bool,
    /// Advertise the live-share capabilities (APPEND/REMOVE/BYE). Off by
    /// default: the HELO then carries caps 0 and the core fails closed on
    /// any live-share frame, so a sender cannot add entries after the
    /// user consented to the manifest.
    pub live: bool,
    /// resume: passphrase known up-front (prompt suppressed)
    pub passphrase_prompt: Option<String>,
    /// relay URL for pairing-blob transport (None = manual paste mode)
    pub relay_url: Option<String>,
    /// file id -> absolute source path (sender side; used to wrap state)
    pub sources: std::cell::RefCell<Vec<PathBuf>>,
}

impl Engine {
    fn log_step(&self, msg: &str) {
        self.out.stderr_line(msg);
    }

    /// Wormhole-style visual checksum derived from K_confirm. Show on both
    /// screens; matching values rule out a signaling-channel MITM.
    fn show_checksum(&self, session: &Session, relay_mode: bool) {
        if !relay_mode {
            return;
        }
        let Some(sum) = session.verify_checksum() else {
            return;
        };
        match self.out.mode {
            Mode::Json => {
                self.out
                    .json(serde_json::json!({"type": "checksum", "checksum": sum}));
            }
            Mode::Human => {
                self.out.stderr_line(&format!(
                    "verification checksum: {sum} — compare on both screens"
                ));
            }
        }
    }

    /// Structured failure: stderr line always; NDJSON `error` event in --json
    /// mode (the documented event contract).
    fn fail_event(&self, code: ErrorCode, msg: &str) -> ErrorCode {
        eprintln!("[{code}] {}", ui::sanitize(msg));
        if self.out.mode == Mode::Json {
            self.out.json(serde_json::json!({
                "type": "error", "code": code.as_str(), "msg": msg,
            }));
        }
        code
    }

    /// Sender state wrapper: session snapshot + source paths (receiver state
    /// is stored as the plain snapshot).
    fn wrap_sender_state(&self, _sid: &str, session: &Session, sources: &[PathBuf]) -> String {
        let snapshot: serde_json::Value =
            serde_json::from_str(&session.snapshot()).unwrap_or(serde_json::Value::Null);
        serde_json::json!({
            "v": 1,
            "role": "sender",
            "sources": sources.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
            "session": snapshot,
        })
        .to_string()
    }

    /// Capability bits for a fresh session: 0 unless `--live`.
    fn local_caps(&self, session: &mut Session) -> Result<(), ErrorCode> {
        if !self.live {
            session.set_local_caps(0).map_err(|e| {
                eprintln!("session capabilities: {}", e.msg());
                ErrorCode::ProtoMalformed
            })?;
        }
        Ok(())
    }
}

/// Read a trimmed line from stdin; hidden prompt when interactive.
pub fn read_line_prompt(prompt: &str) -> String {
    if stdin_is_tty() {
        rpassword::prompt_password(prompt)
            .unwrap_or_default()
            .trim()
            .to_string()
    } else {
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
        line.trim().to_string()
    }
}

fn stdin_is_tty() -> bool {
    // SAFETY: isatty only inspects the descriptor
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    sha256_reader(&mut std::fs::File::open(path)?)
}

fn sha256_reader(r: &mut impl Read) -> std::io::Result<String> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn collect_files(paths: &[PathBuf]) -> std::io::Result<Vec<(PathBuf, String, String)>> {
    let mut out = Vec::new();
    /// `rel_dir` is the receiver-side directory of `p`; a directory adds its
    /// own name, so `send DIR` lands under `DIR/` (the same shape a browser
    /// folder pick produces via webkitRelativePath) and a plain file lands at
    /// the output root.
    fn walk(
        p: &Path,
        rel_dir: &str,
        out: &mut Vec<(PathBuf, String, String)>,
    ) -> std::io::Result<()> {
        let meta = std::fs::symlink_metadata(p)?;
        if meta.is_dir() {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let base = if name.is_empty() {
                rel_dir.to_string()
            } else if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            let mut entries: Vec<_> = std::fs::read_dir(p)?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .collect();
            entries.sort();
            for e in entries {
                walk(&e, &base, out)?;
            }
        } else if meta.is_file() {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            out.push((p.to_path_buf(), name, rel_dir.to_string()));
        }
        Ok(())
    }
    for p in paths {
        walk(p, "", &mut out)?;
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

/// Register frame callbacks for all channels; returns the bounded receiver
/// (`FRAME_QUEUE` frames in flight: beyond that the webrtc read loop waits).
async fn wire_frames(peer: &Arc<PeerHandle>, channels: usize) -> tokio_mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = tokio_mpsc::channel::<Vec<u8>>(FRAME_QUEUE);
    for ch in 0..channels.max(1) {
        let tx = tx.clone();
        peer.on_frame(ch, move |bytes| {
            let tx = tx.clone();
            async move {
                if std::env::var("FJ_DEBUG").is_ok() && bytes.len() > 12 {
                    eprintln!(
                        "[fj-debug pid={}] ch{ch} delivered type=0x{:02x} seq={}",
                        std::process::id(),
                        bytes[1],
                        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
                    );
                }
                let _ = tx.send(bytes).await;
            }
        })
        .await;
    }
    rx
}

impl Engine {
    // ------------------------------------------------------------------
    // sender
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        paths: &[PathBuf],
        words: usize,
        private3: bool,
        gzip: &str,
        receivers: usize,
        resume: Option<(&str, &str)>,
    ) -> Result<Outcome, ErrorCode> {
        let listing = if let Some((sid, _pass)) = resume {
            // sender resume: source paths come from the saved state
            let raw = self
                .store
                .load_session(sid, "send")
                .ok_or(ErrorCode::StorageFailed)?;
            let wrapper: serde_json::Value =
                serde_json::from_str(&raw).map_err(|_| ErrorCode::StorageFailed)?;
            wrapper["sources"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(PathBuf::from))
                        .collect::<Vec<PathBuf>>()
                })
                .unwrap_or_default()
                .into_iter()
                .map(|p| {
                    (
                        p.clone(),
                        p.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default(),
                        String::new(),
                    )
                })
                .collect::<Vec<_>>()
        } else {
            collect_files(paths).map_err(|_| ErrorCode::StorageFailed)?
        };
        if listing.is_empty() {
            eprintln!("nothing to send");
            return Err(ErrorCode::StorageFailed);
        }
        if listing.len() > fj_protocol::MAX_FILES {
            eprintln!(
                "too many files ({} > {})",
                listing.len(),
                fj_protocol::MAX_FILES
            );
            return Err(ErrorCode::PathRejected);
        }

        *self.sources.borrow_mut() = listing.iter().map(|(p, _, _)| p.clone()).collect();
        // file specs (hash + gzip probe) computed once, shared by receivers
        let mut locals: Vec<LocalFile> = Vec::with_capacity(listing.len());
        for (path, name, dir) in &listing {
            let meta = std::fs::metadata(path).map_err(|_| ErrorCode::StorageFailed)?;
            let size = meta.len();
            let sha = sha256_file(path).map_err(|_| ErrorCode::StorageFailed)?;
            let gzip_on = match gzip {
                "on" => true,
                "off" => false,
                _ => probe_gzip(path, size)?,
            };
            locals.push(LocalFile {
                spec: FileSpec {
                    name: name.clone(),
                    path: dir.clone(),
                    size,
                    sha256: sha,
                    gzip: gzip_on,
                    supersedes: None,
                },
                path: path.clone(),
            });
        }
        let total: u64 = locals.iter().map(|l| l.spec.size).sum();

        let n = receivers.max(1);
        let mut ctxs: Vec<SendCtx> = Vec::with_capacity(n);
        for i in 0..n {
            if n > 1 && self.out.mode == Mode::Human {
                eprintln!("--- receiver {}/{} ---", i + 1, n);
            } else if n > 1 {
                self.out
                    .json(serde_json::json!({"type": "receiver", "index": i, "of": n}));
            }
            let ctx = self.pair_sender(words, private3, resume, &locals).await?;
            ctxs.push(ctx);
        }

        // manifests: same file list for every receiver session. On resume the
        // restored session already carries the manifest + bitmaps.
        if resume.is_none() {
            let specs: Vec<FileSpec> = locals.iter().map(|l| l.spec.clone()).collect();
            for ctx in &mut ctxs {
                ctx.session.set_files(&specs).map_err(|e| {
                    eprintln!("manifest rejected: {}", e.msg());
                    ErrorCode::PathRejected
                })?;
            }
        }

        if std::env::var("FJ_DEBUG").is_ok() {
            eprintln!(
                "[fj-debug pid={}] send: {} sessions",
                std::process::id(),
                ctxs.len()
            );
        }
        // open channels for every receiver (wait for the wire first: HELO
        // must not race the channel open)
        for ctx in &mut ctxs {
            ctx.peer
                .wait_channels_open(Duration::from_secs(20))
                .await
                .map_err(|_| {
                    eprintln!("data channel did not open (ICE failed?)");
                    ErrorCode::IceFailed
                })?;
            let actions = ctx.session.on_channel_open();
            for a in actions {
                self.route_sender(ctx, a).await?;
            }
            self.emit_path(&ctx.peer).await;
        }
        self.emit_manifest(&locals, total);

        let pause_flag = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        crate::signals::install(pause_flag.clone(), cancel_flag.clone());

        let mut readers: Vec<TakeReader> = Vec::with_capacity(locals.len());
        for l in &locals {
            let f = std::fs::File::open(&l.path).map_err(|_| ErrorCode::StorageFailed)?;
            readers.push(TakeReader::new(f));
        }

        self.drive_sender(&mut ctxs, &locals, &mut readers, &pause_flag, &cancel_flag)
            .await?;
        for ctx in &ctxs {
            self.store.delete_session(&ctx.sid);
        }
        self.out
            .json(serde_json::json!({"type": "done", "ok": true}));
        Ok(Outcome::Done)
    }

    async fn pair_sender(
        &self,
        words: usize,
        private3: bool,
        resume: Option<(&str, &str)>,
        _locals: &[LocalFile],
    ) -> Result<SendCtx, ErrorCode> {
        // For a resume, the snapshot must be loaded BEFORE the offer is
        // created: the offer must contain as many data channels as the
        // original session (the envelope announces `ch`, and the receiver
        // waits for exactly that many).
        let restored = match resume {
            Some((sid, _)) => {
                let raw = self
                    .store
                    .load_session(sid, "send")
                    .ok_or(ErrorCode::StorageFailed)?;
                let snap = serde_json::from_str::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|w| {
                        w.get("session")
                            .map(|s| s.to_string())
                            .filter(|s| s != "null")
                    })
                    .unwrap_or(raw);
                Some(Session::restore(&snap).map_err(|e| {
                    eprintln!("bad session state: {}", e.msg());
                    ErrorCode::StorageFailed
                })?)
            }
            None => None,
        };
        let (channels, private3) = match (&restored, resume) {
            (Some(s), Some((_, _pass))) => (s.channels().max(1), s.private3()),
            _ => (self.channels, private3),
        };
        let peer = PeerHandle::new(&self.ice)
            .await
            .map_err(|_| ErrorCode::IceFailed)?;
        let offer_sdp = peer
            .create_offer(channels)
            .await
            .map_err(|_| ErrorCode::IceFailed)?;
        let (mut session, passphrase, blob1) = match resume {
            None => Session::initiator_new(SessionOpts {
                words,
                private3,
                chunk_size: fj_protocol::CHUNK_SIZE_DEFAULT,
                channels: self.channels,
                sid: None,
                offer_sdp,
                passphrase: None,
            })
            .map_err(|e| {
                eprintln!("pairing failed: {}", e.msg());
                ErrorCode::SecPakeFailed
            })?,
            Some((_sid, pass)) => {
                let mut s = restored.expect("restored above");
                let blob1 = s.resume_initiator(pass, &offer_sdp).map_err(|e| {
                    eprintln!("resume pairing failed: {}", e.msg());
                    ErrorCode::SecPakeFailed
                })?;
                (s, pass.to_string(), blob1)
            }
        };
        // before the channel opens: caps in the HELO
        self.local_caps(&mut session)?;
        let sid = session.sid_hex();
        // Relay mode: one-line pairing code (Wormhole style) — the room id
        // travels in the code, so the receiver types a single string.
        let relay_room = self
            .relay_url
            .as_ref()
            .map(|_| RelayHandle::room_from_passphrase(&passphrase));
        let code = relay_room
            .as_ref()
            .map(|room| pairing_code(room, &passphrase));

        match self.out.mode {
            Mode::Json => self.out.json(serde_json::json!({
                "type": "hello", "sid": sid, "passphrase": passphrase, "blob1": blob1,
                "private3": private3,
                "code": code,
            })),
            Mode::Human => {
                if let Some(code) = &code {
                    if resume.is_some() {
                        eprintln!("\x1b[1;33mresume code (same passphrase session):\x1b[0m");
                    } else {
                        eprintln!("\x1b[1;33mpairing code (say or send it):\x1b[0m");
                    }
                    eprintln!("\x1b[1;32m{code}\x1b[0m");
                } else {
                    if resume.is_some() {
                        eprintln!(
                            "\x1b[1;33mresume passphrase (same as the original session):\x1b[0m"
                        );
                    } else {
                        eprintln!("\x1b[1;33mpassphrase (say it, don't send it):\x1b[0m");
                    }
                    eprintln!("\x1b[1;32m{passphrase}\x1b[0m");
                }
                if self.relay_url.is_none() {
                    eprintln!("blob-1 (paste to the other side):");
                    println!("{blob1}");
                    let _ = std::io::stdout().flush();
                }
            }
        }

        // resume must keep the restored pairing mode/channel count
        let effective_private3 = session.private3();
        let channels = session.channels().max(1);

        // Relay mode: transport blob-1/blob-2 (and blob-3/blob-4 for p3)
        // through the signaling relay room instead of copy/paste. The
        // initiator speaks first (blob-1).
        let relay = if let (Some(url), Some(room)) = (&self.relay_url, &relay_room) {
            let rc = RelayHandle::connect(url, room).await?;
            // initiator speaks first: blob-1 only after the peer joined
            rc.wait_peer().await.map_err(|_| ErrorCode::IceFailed)?;
            rc.send_blob(&blob1)?;
            Some(rc)
        } else {
            None
        };

        let blob2 = match relay.as_ref() {
            Some(rc) => rc.recv_blob().await.map_err(|e| {
                eprintln!("relay recv failed: {e}");
                ErrorCode::IceFailed
            })?,
            None => read_blob_field(self.out.mode, "blob2")?,
        };
        session.initiator_accept(&blob2).map_err(|e| {
            eprintln!("[{}] pairing failed: {}", e.code(), e.msg());
            ErrorCode::SecPakeFailed
        })?;
        self.show_checksum(&session, relay.is_some());
        if effective_private3 {
            let blob3 = session.initiator_private_blob3().map_err(|e| {
                eprintln!("[{}] {}", e.code(), e.msg());
                ErrorCode::SecPakeFailed
            })?;
            let blob4 = match relay.as_ref() {
                Some(rc) => {
                    rc.send_blob(&blob3).map_err(|_| ErrorCode::IceFailed)?;
                    rc.recv_blob().await.map_err(|_| ErrorCode::IceFailed)?
                }
                None => {
                    match self.out.mode {
                        Mode::Json => self
                            .out
                            .json(serde_json::json!({"type": "blob3", "blob3": blob3})),
                        Mode::Human => {
                            eprintln!("blob-3 (paste into the receiver):");
                            println!("{blob3}");
                            let _ = std::io::stdout().flush();
                        }
                    }
                    read_blob_field(self.out.mode, "blob4")?
                }
            };
            session.initiator_private_final(&blob4).map_err(|e| {
                eprintln!("[{}] {}", e.code(), e.msg());
                ErrorCode::SecPakeFailed
            })?;
        }
        // every pairing blob went through: the relay queue is closed to
        // whatever the relay sends afterwards
        if let Some(rc) = &relay {
            rc.pairing_complete();
        }
        // apply the answer to the peer connection (connectivity starts here)
        peer.set_answer(session.answer_sdp())
            .await
            .map_err(|_| ErrorCode::IceFailed)?;
        let frames = wire_frames(&peer, channels).await;
        Ok(SendCtx {
            session,
            peer,
            passphrase,
            sid,
            frames,
            channels,
            done_reported: HashSet::new(),
            receipt_reported: HashSet::new(),
        })
    }

    fn emit_manifest(&self, locals: &[LocalFile], total: u64) {
        match self.out.mode {
            Mode::Json => self.out.json(serde_json::json!({
                "type": "manifest",
                "files": locals.iter().enumerate().map(|(i, l)| serde_json::json!({
                    "id": i, "name": l.spec.name, "path": l.spec.path,
                    "size": l.spec.size, "sha256": l.spec.sha256,
                })).collect::<Vec<_>>(),
                "total": total,
            })),
            Mode::Human => {
                self.out.stderr_line(&format!(
                    "{} file(s), total {}",
                    locals.len(),
                    crate::ui::mib_pub(total)
                ));
            }
        }
    }

    async fn emit_path(&self, peer: &Arc<PeerHandle>) {
        let cand = peer
            .selected_candidate_type()
            .await
            .unwrap_or_else(|| "unknown".into());
        let kind = match cand.as_str() {
            "host" | "srflx" => "direct",
            "relay" => "relay",
            _ => "unknown",
        };
        match self.out.mode {
            Mode::Json => self
                .out
                .json(serde_json::json!({"type": "path", "kind": kind, "candidate": cand})),
            Mode::Human => {
                let label = match cand.as_str() {
                    "host" => "DIRECT(host)".to_string(),
                    "srflx" => "DIRECT(srflx)".to_string(),
                    "relay" => "RELAY".to_string(),
                    other => other.to_string(),
                };
                self.out.stderr_line(&format!("path: {label}"));
            }
        }
    }

    /// Route one action produced on the sender side. `Ok(true)` = session
    /// finished cleanly. Receipt/FileDone may be re-emitted after a resume
    /// (DONE re-sent on BITMAP); each file is reported once.
    async fn route_sender(&self, ctx: &mut SendCtx, a: Action) -> Result<bool, ErrorCode> {
        match a {
            Action::Send(bytes) => {
                // HELO / MANIFEST / empty-file DONE: every channel carries
                // them (duplicate handling is idempotent on the peer)
                for ch in 0..ctx.channels.max(1) {
                    ctx.peer
                        .send_backpressured(ch, bytes.clone())
                        .await
                        .map_err(|_| ErrorCode::IceFailed)?;
                }
                Ok(false)
            }
            Action::SaveState => {
                let wrapped =
                    self.wrap_sender_state(&ctx.sid, &ctx.session, &self.sources.borrow());
                self.store.save_session(&ctx.sid, "send", &wrapped).ok();
                Ok(false)
            }
            Action::Progress {
                file,
                done,
                total,
                wire_bytes,
                resumed,
            } => {
                let name = ctx
                    .session
                    .manifest()
                    .and_then(|m| m.file(file).map(|f| f.name.clone()))
                    .unwrap_or_default();
                match self.out.mode {
                    Mode::Json => self.out.json(serde_json::json!({
                        "type": "progress", "file": file, "name": name, "done": done,
                        "total": total, "wire_bytes": wire_bytes, "resumed": resumed,
                    })),
                    Mode::Human => self.out.progress(&name, done, total, wire_bytes, ""),
                }
                Ok(false)
            }
            Action::FileDone {
                file,
                sha256,
                verified,
            } => {
                self.out.progress_end();
                if !ctx.done_reported.insert(file) {
                    return Ok(false);
                }
                match self.out.mode {
                    Mode::Json => self.out.json(serde_json::json!({
                        "type": "fileDone", "file": file, "sha256": hex::encode(sha256),
                        "verified": verified,
                    })),
                    Mode::Human => {
                        eprintln!("file {file}: done verified={verified}");
                        eprintln!("verified: sha256 {}", hex::encode(sha256));
                    }
                }
                Ok(false)
            }
            Action::Receipt(r) => {
                if !ctx.receipt_reported.insert(r.file) {
                    return Ok(false);
                }
                self.save_receipt(&r, None);
                Ok(false)
            }
            Action::SessionDone => Ok(true),
            Action::Fail { code, msg } => Err(self.fail_event(code, &msg)),
            _ => Ok(false),
        }
    }

    /// Persist a receipt (`receipts/<sid>-<file>.json`, overwritten when the
    /// core hands the same receipt out again) and report it.
    fn save_receipt(&self, r: &fj_protocol::Receipt, path: Option<&Path>) {
        let saved = self.store.save_receipt(r).ok();
        match self.out.mode {
            Mode::Json => {
                let mut ev = serde_json::json!({
                    "type": "receipt", "receipt": r,
                    "saved": saved.as_ref().map(|p| p.to_string_lossy().to_string()),
                });
                if let Some(p) = path {
                    ev["path"] = serde_json::Value::String(p.display().to_string());
                }
                self.out.json(ev);
            }
            Mode::Human => {
                eprintln!(
                    "receipt saved: {}",
                    saved
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "?".into())
                );
                eprintln!("verified: sha256 {}", r.sha256);
                if let Some(p) = path {
                    eprintln!("saved: {}", p.display());
                }
            }
        }
    }

    async fn drive_sender(
        &self,
        ctxs: &mut [SendCtx],
        locals: &[LocalFile],
        readers: &mut [TakeReader],
        pause_flag: &Arc<AtomicBool>,
        cancel_flag: &Arc<AtomicBool>,
    ) -> Result<bool, ErrorCode> {
        let mut ctx_done = vec![false; ctxs.len()];
        let mut was_paused = false;
        let mut last_activity = std::time::Instant::now();
        let mut last_wait_log = std::time::Instant::now();
        let mut dead_since: Vec<Option<std::time::Instant>> = vec![None; ctxs.len()];
        loop {
            // 1) drain inbound frames: every frame is proof of life, not
            // only chunk pushes (a receiver re-hashing a big file sends
            // nothing for a while but is still there)
            let mut inbound = false;
            for ci in 0..ctxs.len() {
                let ctx = &mut ctxs[ci];
                while let Ok(frame) = ctx.frames.try_recv() {
                    inbound = true;
                    let actions = ctx.session.on_frame(&frame).map_err(|e| e.code())?;
                    for a in actions {
                        match a {
                            Action::Send(bytes) => {
                                // post-HELO sends from the peer side of the
                                // receiver (BITMAP/RECEIPT replies route ch0)
                                ctx.peer
                                    .send_backpressured(0, bytes)
                                    .await
                                    .map_err(|_| ErrorCode::IceFailed)?;
                            }
                            other => {
                                if self.route_sender(ctx, other).await? {
                                    ctx_done[ci] = true;
                                }
                            }
                        }
                    }
                }
            }
            if ctx_done.iter().all(|d| *d) {
                return Ok(false);
            }
            if inbound {
                last_activity = std::time::Instant::now();
                last_wait_log = last_activity;
            }
            if cancel_flag.load(Ordering::SeqCst) {
                // SIGINT/SIGTERM: clean cancel, exit 0 (single terminal event)
                for ctx in ctxs.iter_mut() {
                    for a in ctx.session.cancel(FILE_ALL) {
                        if let Action::Send(bytes) = a {
                            let _ = ctx.peer.send_backpressured(0, bytes).await;
                        }
                    }
                }
                self.out
                    .json(serde_json::json!({"type": "done", "ok": false, "cancelled": true}));
                return Ok(true);
            }
            if pause_flag.load(Ordering::SeqCst) {
                if !was_paused {
                    was_paused = true;
                    for ctx in ctxs.iter_mut() {
                        for a in ctx.session.pause(FILE_ALL) {
                            if let Action::Send(bytes) = a {
                                let _ = ctx.peer.send_backpressured(0, bytes).await;
                            }
                        }
                    }
                    match self.out.mode {
                        Mode::Json => self.out.json(serde_json::json!({"type": "paused"})),
                        Mode::Human => eprintln!("paused"),
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            if was_paused {
                was_paused = false;
                for ctx in ctxs.iter_mut() {
                    for a in ctx.session.resume(FILE_ALL) {
                        if let Action::Send(bytes) = a {
                            let _ = ctx.peer.send_backpressured(0, bytes).await;
                        }
                    }
                }
                match self.out.mode {
                    Mode::Json => self.out.json(serde_json::json!({"type": "resumed"})),
                    Mode::Human => eprintln!("resumed"),
                }
            }
            // 2) push one chunk per receiver per round (shared disk read,
            // sequential send). Pipelining was tried and reverted: it stalled
            // CLI transfers; keep the simple, correct loop until a measured
            // alternative exists (roadmap: throughput work).
            let mut pushed = 0usize;
            for ci in 0..ctxs.len() {
                let ctx = &mut ctxs[ci];
                if ctx.session.is_done() || ctx.session.is_failed() {
                    continue;
                }
                for (fi, _local) in locals.iter().enumerate() {
                    if ctx.session.is_paused(fi as u16) {
                        continue;
                    }
                    let Some((index, len)) = ctx.session.next_send_chunk(fi as u16) else {
                        continue;
                    };
                    let data = readers[fi].read_range(
                        index,
                        fj_protocol::CHUNK_SIZE_DEFAULT as u64,
                        len,
                    )?;
                    let (wire, actions) = ctx
                        .session
                        .push_chunk_data(fi as u16, index, &data)
                        .map_err(|e| e.code())?;
                    let ch = (index as usize) % ctx.channels.max(1);
                    ctx.peer
                        .send_backpressured(ch, wire)
                        .await
                        .map_err(|_| ErrorCode::IceFailed)?;
                    pushed += 1;
                    for a in actions {
                        match a {
                            Action::Send(bytes) => {
                                // DONE rides channel 0
                                ctx.peer
                                    .send_backpressured(0, bytes)
                                    .await
                                    .map_err(|_| ErrorCode::IceFailed)?;
                            }
                            Action::SessionDone => {
                                ctx_done[ci] = true;
                            }
                            Action::Fail { code, msg } => {
                                eprintln!("[{code}] {msg}");
                                return Err(code);
                            }
                            other => {
                                self.route_sender(ctx, other).await?;
                            }
                        }
                    }
                    break; // one chunk per receiver per round
                }
            }
            if pushed > 0 {
                last_activity = std::time::Instant::now();
                last_wait_log = last_activity;
            } else {
                // 3) nothing moved: liveness + watchdog
                let live: Vec<&SendCtx> = ctxs
                    .iter()
                    .filter(|c| !c.session.is_done() && !c.session.is_failed())
                    .collect();
                // a dead connection keeps being drained for DEAD_GRACE: its
                // last frames (the receipt) may still be in the read loop
                let now = std::time::Instant::now();
                for (ci, c) in ctxs.iter().enumerate() {
                    if c.session.is_done() || c.session.is_failed() || !c.peer.is_dead() {
                        dead_since[ci] = None;
                        continue;
                    }
                    match dead_since[ci] {
                        None => dead_since[ci] = Some(now),
                        Some(t) if now.duration_since(t) > DEAD_GRACE => {
                            eprintln!("connection lost");
                            return Err(ErrorCode::IceFailed);
                        }
                        Some(_) => {}
                    }
                }
                let peer_paused =
                    !live.is_empty() && live.iter().all(|c| everything_paused(&c.session));
                let has_work = live.iter().any(|c| {
                    c.session.manifest().is_some_and(|m| {
                        m.files.iter().any(|f| {
                            !c.session.is_paused(f.id) && c.session.next_send_chunk(f.id).is_some()
                        })
                    })
                });
                if !peer_paused {
                    let idle = last_activity.elapsed();
                    if has_work {
                        // chunks waiting but none move: dead transport
                        if idle > SENDER_STALL_TIMEOUT {
                            eprintln!("connection stalled (no progress for 15s)");
                            return Err(ErrorCode::IceFailed);
                        }
                    } else {
                        // nothing left to push: only the peer's receipts,
                        // HELO or BITMAP can end this
                        if idle > SENDER_WAIT_TIMEOUT {
                            eprintln!("peer stopped responding (30 min)");
                            return Err(ErrorCode::IceFailed);
                        }
                        if last_wait_log.elapsed() >= SENDER_WAIT_LOG_EVERY {
                            last_wait_log = std::time::Instant::now();
                            self.out.stderr_line(&format!(
                                "waiting for the peer ({} s)",
                                idle.as_secs()
                            ));
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            // allow tokio to breathe under heavy loops
            tokio::task::yield_now().await;
        }
    }

    // ------------------------------------------------------------------
    // receiver
    // ------------------------------------------------------------------

    pub async fn receive(
        &self,
        out_dir: &Path,
        resume_sid: Option<&str>,
    ) -> Result<Outcome, ErrorCode> {
        // 1) pairing transport: relay room (passphrase first — it derives the
        // room id) or manual paste (blob-1, then passphrase)
        let (relay, blob1, passphrase) = match (&self.relay_url, self.passphrase_prompt.as_deref())
        {
            (Some(url), prompt) => {
                let input = match prompt {
                    Some(p) => p.to_string(),
                    None => read_line_prompt("pairing code (or passphrase): "),
                };
                if input.trim().is_empty() {
                    eprintln!("no pairing code given");
                    return Err(ErrorCode::SecPakeFailed);
                }
                // `fj-<room8>-<words>` carries the room id; a bare input
                // falls back to deriving the room from the passphrase.
                let (room, pass) = match parse_pairing_code(&input) {
                    Some((r, p)) => (r, p),
                    None => (
                        RelayHandle::room_from_passphrase(&input),
                        input.trim().to_string(),
                    ),
                };
                let rc = RelayHandle::connect(url, &room).await?;
                let blob1 = rc.recv_blob().await.map_err(|_| ErrorCode::IceFailed)?;
                (Some(rc), blob1, pass)
            }
            (None, prompt) => {
                let blob1 = read_blob_field(self.out.mode, "blob1")?;
                let pass = match prompt {
                    Some(p) => p.to_string(),
                    None => read_line_prompt("passphrase: "),
                };
                if pass.is_empty() {
                    eprintln!("no passphrase given");
                    return Err(ErrorCode::SecPakeFailed);
                }
                (None, blob1, pass)
            }
        };

        let peer = PeerHandle::new(&self.ice)
            .await
            .map_err(|_| ErrorCode::IceFailed)?;
        let mut limiter = AttemptLimiter::new();

        let json = fj_protocol::envelope::inflate(&blob1).map_err(|e| {
            eprintln!("[{}] {}", e.code(), e.msg());
            ErrorCode::ProtoMalformed
        })?;
        let env1: fj_protocol::envelope::Envelope1 =
            serde_json::from_str(&json).map_err(|_| ErrorCode::ProtoMalformed)?;
        let (sid, mode) = fj_protocol::envelope::validate_env1(&env1).map_err(|e| {
            eprintln!("[{}] {}", e.code(), e.msg());
            ErrorCode::ProtoMalformed
        })?;
        let channels = env1.ch.clamp(1, fj_protocol::CHANNELS_MAX);
        let private3 = mode == fj_protocol::envelope::PairingMode::P3;

        let mut session = match resume_sid {
            None => {
                if private3 {
                    // p3: blob-2 carries only the PAKE message; the offer
                    // arrives encrypted in blob-3 and is applied exactly once
                    let (mut s, blob2) =
                        Session::responder_join(&blob1, &passphrase, "", &mut limiter).map_err(
                            |e| {
                                eprintln!("[{}] {}", e.code(), e.msg());
                                e.code()
                            },
                        )?;
                    self.emit_blob2(relay.as_ref(), &blob2);
                    self.p3_responder(&peer, &mut s, channels, &mut limiter, relay.as_ref())
                        .await?;
                    s
                } else {
                    let offer = env1.sdp.clone().unwrap_or_default();
                    let answer = peer
                        .accept_offer(&offer, channels)
                        .await
                        .map_err(|_| ErrorCode::IceFailed)?;
                    let (s, blob2) =
                        Session::responder_join(&blob1, &passphrase, &answer, &mut limiter)
                            .map_err(|e| {
                                eprintln!("[{}] {}", e.code(), e.msg());
                                e.code()
                            })?;
                    self.emit_blob2(relay.as_ref(), &blob2);
                    s
                }
            }
            Some(sid_hex) => {
                let snap = self
                    .store
                    .load_session(sid_hex, "recv")
                    .or_else(|| self.store.load_session(&hex::encode(sid), "recv"))
                    .ok_or(ErrorCode::StorageFailed)?;
                let mut s = Session::restore(&snap).map_err(|e| {
                    eprintln!("bad session state: {}", e.msg());
                    ErrorCode::StorageFailed
                })?;
                if private3 {
                    let blob2 = s
                        .resume_responder(&blob1, &passphrase, "", &mut limiter)
                        .map_err(|e| {
                            eprintln!("[{}] {}", e.code(), e.msg());
                            e.code()
                        })?;
                    self.emit_blob2(relay.as_ref(), &blob2);
                    self.p3_responder(&peer, &mut s, channels, &mut limiter, relay.as_ref())
                        .await?;
                    s
                } else {
                    let offer = env1.sdp.clone().unwrap_or_default();
                    let answer = peer
                        .accept_offer(&offer, channels)
                        .await
                        .map_err(|_| ErrorCode::IceFailed)?;
                    let blob2 = s
                        .resume_responder(&blob1, &passphrase, &answer, &mut limiter)
                        .map_err(|e| {
                            eprintln!("[{}] {}", e.code(), e.msg());
                            e.code()
                        })?;
                    self.emit_blob2(relay.as_ref(), &blob2);
                    s
                }
            }
        };
        // before the channel opens: caps in the HELO (every session, also
        // after restore, whose snapshot does not carry them)
        self.local_caps(&mut session)?;
        // every pairing blob went through: the relay queue is closed to
        // whatever the relay sends afterwards
        if let Some(rc) = &relay {
            rc.pairing_complete();
        }
        // Relay mode MITM check: both screens must show the same checksum.
        self.show_checksum(&session, relay.is_some());

        let frames = wire_frames(&peer, channels.max(self.channels)).await;
        let mut rx = Receiver {
            session,
            peer,
            sid: hex::encode(sid),
            files: HashMap::new(),
            consented: false,
            pending_consent: None,
            resumed: resume_sid.is_some(),
            frames,
            hash_queue: VecDeque::new(),
            hashing: None,
            finalizing: VecDeque::new(),
            done_reported: HashSet::new(),
            receipt_reported: HashSet::new(),
            relay,
        };
        rx.peer
            .wait_channels_open(Duration::from_secs(20))
            .await
            .map_err(|_| {
                eprintln!("data channel did not open (ICE failed?)");
                ErrorCode::IceFailed
            })?;
        let actions = rx.session.on_channel_open();
        for a in actions {
            if self.route_receiver(&mut rx, out_dir, a).await? {
                self.store.delete_session(&rx.sid);
                self.out
                    .json(serde_json::json!({"type": "done", "ok": true}));
                return Ok(Outcome::Done);
            }
        }
        self.emit_path(&rx.peer).await;

        // receiver-side SIGINT/SIGTERM: emit CANCEL and exit cleanly
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let pause_flag = Arc::new(AtomicBool::new(false));
        crate::signals::install(pause_flag, cancel_flag.clone());

        let mut last_frame = std::time::Instant::now();
        let mut dead_since: Option<std::time::Instant> = None;
        loop {
            // F4: once the manifest is known (first MANIFEST frame or a
            // restored snapshot), or after a live APPEND, settle consent for
            // the whole list before any chunk touches disk
            if rx.pending_consent.is_some() {
                let entries = rx.pending_consent.clone().expect("checked above");
                self.consent(&mut rx, out_dir, &entries, true, &cancel_flag)
                    .await?;
                rx.pending_consent = None;
                self.emit_files_added(&entries);
                // the prompt may have taken long: the idle clock restarts
                last_frame = std::time::Instant::now();
                continue;
            }
            if !rx.consented && rx.session.manifest().is_some() {
                let entries: Vec<FileEntry> = rx
                    .session
                    .manifest()
                    .expect("checked above")
                    .files
                    .iter()
                    .filter(|e| !rx.session.file_done(e.id))
                    .cloned()
                    .collect();
                if !entries.is_empty() {
                    self.consent(&mut rx, out_dir, &entries, false, &cancel_flag)
                        .await?;
                }
                rx.consented = true;
                // files verified in an earlier run whose rename never
                // landed are completed now (nothing new is written)
                self.finalize_leftovers(&mut rx, out_dir).await?;
                last_frame = std::time::Instant::now();
                continue;
            }
            if cancel_flag.load(Ordering::SeqCst) {
                for a in rx.session.cancel(FILE_ALL) {
                    if let Action::Send(bytes) = a {
                        let _ = rx.peer.send_backpressured(0, bytes).await;
                    }
                }
                // let the CANCEL reach the peer before we exit
                tokio::time::sleep(Duration::from_millis(300)).await;
                self.remove_parts(&mut rx);
                self.store.delete_session(&rx.sid);
                self.out
                    .json(serde_json::json!({"type": "done", "ok": false, "cancelled": true}));
                return Ok(Outcome::Done);
            }
            let mut handled = 0usize;
            while handled < FRAME_BATCH {
                let frame = match rx.frames.try_recv() {
                    Ok(frame) => frame,
                    Err(_) => break,
                };
                handled += 1;
                last_frame = std::time::Instant::now();
                let actions = match rx.session.on_frame(&frame) {
                    Ok(a) => a,
                    Err(e) => return Err(self.fail_event(e.code(), e.msg())),
                };
                for a in actions {
                    if self.route_receiver(&mut rx, out_dir, a).await? {
                        self.finish(&mut rx);
                        return Ok(Outcome::Done);
                    }
                }
                // the list grew or arrived: nothing further is written or
                // saved until the user answered
                if rx.needs_consent() {
                    break;
                }
            }
            if self.pump_jobs(&mut rx, out_dir).await? {
                self.finish(&mut rx);
                return Ok(Outcome::Done);
            }
            if rx.needs_consent() {
                continue;
            }
            if rx.session.is_failed() {
                return Err(ErrorCode::PeerCancel);
            }
            // the core reports Done as soon as the last hash verified: the
            // session is complete only once every rename landed
            if rx.session.is_done()
                && rx.finalizing.is_empty()
                && rx.hashing.is_none()
                && rx.hash_queue.is_empty()
            {
                self.finish(&mut rx);
                return Ok(Outcome::Done);
            }
            // liveness: a vanished peer must not hang the loop forever
            if rx.peer.is_dead() {
                // frames may still be in the read loop: drain a little longer
                dead_since = match dead_since {
                    None => Some(std::time::Instant::now()),
                    Some(t) if t.elapsed() > DEAD_GRACE => {
                        eprintln!("connection lost");
                        return Err(self.keep_snapshot(&mut rx, ErrorCode::IceFailed));
                    }
                    some => some,
                };
            } else {
                dead_since = None;
            }
            let busy =
                rx.hashing.is_some() || !rx.finalizing.is_empty() || !rx.hash_queue.is_empty();
            if busy {
                last_frame = std::time::Instant::now();
            }
            if handled == 0
                && !busy
                && !everything_paused(&rx.session)
                && last_frame.elapsed() > RECEIVER_IDLE_TIMEOUT
            {
                eprintln!("no data from the peer for 120 s");
                return Err(self.keep_snapshot(&mut rx, ErrorCode::IceFailed));
            }
            if handled == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    /// Clean completion: the snapshot has served its purpose.
    fn finish(&self, rx: &mut Receiver) {
        self.store.delete_session(&rx.sid);
        self.out
            .json(serde_json::json!({"type": "done", "ok": true}));
    }

    /// Connection lost mid-transfer: keep what the resume needs (snapshot
    /// at its latest state, `.fjpart` files untouched).
    fn keep_snapshot(&self, rx: &mut Receiver, code: ErrorCode) -> ErrorCode {
        self.store
            .save_session(&rx.sid, "recv", &rx.session.snapshot())
            .ok();
        code
    }

    async fn p3_responder(
        &self,
        peer: &Arc<PeerHandle>,
        session: &mut Session,
        channels: usize,
        limiter: &mut AttemptLimiter,
        relay: Option<&RelayHandle>,
    ) -> Result<(), ErrorCode> {
        let blob3 = match relay {
            Some(rc) => rc.recv_blob().await.map_err(|_| ErrorCode::IceFailed)?,
            None => read_blob_field(self.out.mode, "blob3")?,
        };
        let offer = session
            .responder_private_offer(&blob3, limiter)
            .map_err(|e| {
                eprintln!("[{}] {}", e.code(), e.msg());
                e.code()
            })?;
        let answer = peer
            .accept_offer(&offer, channels)
            .await
            .map_err(|_| ErrorCode::IceFailed)?;
        let blob4 = session
            .responder_private_blob4(&answer)
            .map_err(|e| e.code())?;
        if let Some(rc) = relay {
            let _ = rc.send_blob(&blob4);
            self.log_step("blob-4 sent through relay");
            return Ok(());
        }
        match self.out.mode {
            Mode::Json => self
                .out
                .json(serde_json::json!({"type": "blob4", "blob4": blob4})),
            Mode::Human => {
                eprintln!("blob-4 (paste back to the sender):");
                println!("{blob4}");
                let _ = std::io::stdout().flush();
            }
        }
        Ok(())
    }

    fn emit_blob2(&self, relay: Option<&RelayHandle>, blob2: &str) {
        if let Some(rc) = relay {
            let _ = rc.send_blob(blob2);
            self.log_step("blob-2 sent through relay");
            return;
        }
        match self.out.mode {
            Mode::Json => self
                .out
                .json(serde_json::json!({"type": "joined", "blob2": blob2})),
            Mode::Human => {
                eprintln!("blob-2 (paste back to the sender):");
                println!("{blob2}");
                let _ = std::io::stdout().flush();
            }
        }
    }

    /// Route one receiver action; `Ok(true)` = clean session completion.
    async fn route_receiver(
        &self,
        rx: &mut Receiver,
        out_dir: &Path,
        a: Action,
    ) -> Result<bool, ErrorCode> {
        match a {
            Action::Send(bytes) => {
                // control replies (HELO/BITMAP/RECEIPT/ERROR) ride channel 0
                // only; broadcasting duplicates them per channel
                rx.peer
                    .send_backpressured(0, bytes)
                    .await
                    .map_err(|_| ErrorCode::IceFailed)?;
                Ok(false)
            }
            Action::SaveChunk { file, index, data } => {
                self.save_chunk(rx, out_dir, file, index, &data)?;
                Ok(false)
            }
            Action::HashFeed { file } => {
                // the re-read runs on its own thread (see pump_jobs)
                rx.hash_queue.push_back(file);
                Ok(false)
            }
            other => self.route_notice(rx, other).await,
        }
    }

    /// Notification actions (no I/O recursion).
    async fn route_notice(&self, rx: &mut Receiver, a: Action) -> Result<bool, ErrorCode> {
        match a {
            Action::Progress {
                file,
                done,
                total,
                wire_bytes,
                resumed,
            } => {
                let name = rx
                    .session
                    .manifest()
                    .and_then(|m| m.file(file).map(|f| f.name.clone()))
                    .unwrap_or_default();
                match self.out.mode {
                    Mode::Json => self.out.json(serde_json::json!({
                        "type": "progress", "file": file, "name": name, "done": done,
                        "total": total, "wire_bytes": wire_bytes, "resumed": resumed,
                    })),
                    Mode::Human => self.out.progress(&name, done, total, wire_bytes, ""),
                }
                Ok(false)
            }
            Action::FileDone {
                file,
                sha256,
                verified,
            } => {
                self.out.progress_end();
                if !rx.done_reported.insert(file) {
                    return Ok(false);
                }
                // routed after the rename: this is the final path
                let path = rx
                    .files
                    .get(&file)
                    .map(|t| t.final_path.display().to_string());
                match self.out.mode {
                    Mode::Json => {
                        let mut ev = serde_json::json!({
                            "type": "fileDone", "file": file, "sha256": hex::encode(sha256),
                            "verified": verified,
                        });
                        if let Some(p) = path {
                            ev["path"] = serde_json::Value::String(p);
                        }
                        self.out.json(ev);
                    }
                    Mode::Human => {
                        eprintln!("file {file}: received verified={verified}");
                        eprintln!("verified: sha256 {}", hex::encode(sha256));
                        if let Some(p) = path {
                            eprintln!("saved: {p}");
                        }
                    }
                }
                Ok(false)
            }
            Action::Receipt(r) => {
                // the core re-sends receipts after a resume: persisting is
                // idempotent (one file per sid+file), reporting happens once
                let first = rx.receipt_reported.insert(r.file);
                let path = rx.files.get(&r.file).map(|t| t.final_path.clone());
                if first {
                    self.save_receipt(&r, path.as_deref());
                } else {
                    self.store.save_receipt(&r).ok();
                }
                Ok(false)
            }
            Action::Fail { code, msg } => {
                if matches!(code, ErrorCode::HashMismatch | ErrorCode::PeerCancel) {
                    self.remove_parts(rx);
                }
                Err(self.fail_event(code, &msg))
            }
            Action::SaveState => {
                // no snapshot before consent: a refused transfer leaves
                // nothing a later resume could skip the prompt with
                if rx.consented && rx.pending_consent.is_none() {
                    self.store
                        .save_session(&rx.sid, "recv", &rx.session.snapshot())
                        .ok();
                }
                Ok(false)
            }
            Action::EmitText(t) => {
                self.out
                    .stderr_line(&format!("text: {}", ui::sanitize_line(&t)));
                Ok(false)
            }
            // the entries wait for the consent flow (see receive)
            Action::FilesAdded(entries) => {
                rx.pending_consent = Some(entries);
                Ok(false)
            }
            Action::FileRemoved { file } => {
                match self.out.mode {
                    Mode::Json => self.out.json(serde_json::json!({
                        "type": "fileRemoved", "file": file,
                    })),
                    Mode::Human => self
                        .out
                        .stderr_line(&format!("file {file} removed on the sender")),
                }
                Ok(false)
            }
            Action::SessionDone => Ok(true),
            _ => Ok(false),
        }
    }

    fn emit_files_added(&self, entries: &[FileEntry]) {
        match self.out.mode {
            Mode::Json => self.out.json(serde_json::json!({
                "type": "filesAdded", "count": entries.len(),
            })),
            Mode::Human => self
                .out
                .stderr_line(&format!("{} file(s) added to the share", entries.len())),
        }
    }

    /// Resolve a manifest entry to its path inside out_dir, rejecting any
    /// symlink in the walked components (F5: never writes outside out_dir).
    fn resolve_within(
        out_dir: &Path,
        entry: &fj_protocol::manifest::FileEntry,
    ) -> Result<PathBuf, ErrorCode> {
        let mut cur = out_dir.to_path_buf();
        for comp in rel_path(&entry.path, &entry.name).split('/') {
            cur.push(comp);
            if let Ok(md) = std::fs::symlink_metadata(&cur)
                && md.file_type().is_symlink()
            {
                return Err(ErrorCode::PathRejected);
            }
        }
        Ok(cur)
    }

    /// F4/C4: informed consent before anything of `entries` is written. The
    /// peer is paused first (PAUSE FILE_ALL) so it stops pushing while the
    /// user reads the list; consent resumes it, a refusal cancels the whole
    /// session with PATH_REJECTED, no snapshot and no partial file left.
    async fn consent(
        &self,
        rx: &mut Receiver,
        out_dir: &Path,
        entries: &[FileEntry],
        appended: bool,
        cancel: &Arc<AtomicBool>,
    ) -> Result<(), ErrorCode> {
        for a in rx.session.pause(FILE_ALL) {
            if self.route_receiver(rx, out_dir, a).await? {
                return Ok(());
            }
        }
        let listing = build_listing(rx.resumed, out_dir, entries);
        if let Some(rel) = &listing.rejected {
            self.refuse(rx).await;
            return Err(self.fail_event(
                ErrorCode::PathRejected,
                &format!("path rejected: {rel} (a component is a symlink)"),
            ));
        }
        eprint!("{}", listing.render(appended));
        let prompt = if appended {
            "accept these added files?"
        } else {
            "accept and write these files?"
        };
        let accepted = match self.ask_consent(prompt, cancel).await {
            Ok(accepted) => accepted,
            Err(code) => {
                self.refuse(rx).await;
                return Err(code);
            }
        };
        if !accepted {
            self.refuse(rx).await;
            return Err(self.fail_event(
                ErrorCode::PathRejected,
                "transfer declined: nothing was written",
            ));
        }
        if !appended {
            rx.consented = true;
        }
        for a in rx.session.resume(FILE_ALL) {
            if self.route_receiver(rx, out_dir, a).await? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// `--yes` accepts; otherwise an explicit `y` is read from stdin. EOF or
    /// any other answer refuses (a script that pipes nothing must never
    /// write files silently). SIGINT at the prompt refuses at once.
    async fn ask_consent(&self, prompt: &str, cancel: &Arc<AtomicBool>) -> Result<bool, ErrorCode> {
        if self.yes {
            return Ok(true);
        }
        eprint!("{prompt} [y/N] ");
        let _ = std::io::stderr().flush();
        let read = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            line
        });
        tokio::pin!(read);
        let line = loop {
            tokio::select! {
                r = &mut read => break r.unwrap_or_default(),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if cancel.load(Ordering::SeqCst) {
                        return Err(ErrorCode::PeerCancel);
                    }
                }
            }
        };
        if line.trim().is_empty() {
            return Err(self.fail_event(
                ErrorCode::PathRejected,
                "no answer on stdin: re-run with --yes to accept the file list non-interactively",
            ));
        }
        Ok(consent_given(&line))
    }

    /// Refusal: CANCEL to the peer, then every partial file goes.
    async fn refuse(&self, rx: &mut Receiver) {
        for a in rx.session.cancel(FILE_ALL) {
            if let Action::Send(bytes) = a {
                let _ = rx.peer.send_backpressured(0, bytes).await;
            }
        }
        // let the CANCEL reach the peer before we exit
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.remove_parts(rx);
    }

    /// Progress the off-thread work (re-hash reader, fsync + rename).
    /// `Ok(true)` = the session finished cleanly.
    async fn pump_jobs(&self, rx: &mut Receiver, out_dir: &Path) -> Result<bool, ErrorCode> {
        // a landed rename releases the actions that came with FileDone
        while rx.finalizing.front().is_some_and(|j| j.done.is_finished()) {
            let job = rx.finalizing.pop_front().expect("front checked");
            job.done
                .await
                .map_err(|_| ErrorCode::StorageFailed)?
                .map_err(|_| ErrorCode::StorageFailed)?;
            if self.settle(rx, out_dir, job.after).await? {
                return Ok(true);
            }
        }
        // start the next reader (one thread at a time); empty files
        // finalize inline
        while rx.hashing.is_none()
            && let Some(file) = rx.hash_queue.pop_front()
        {
            self.ensure_target(rx, out_dir, file)?;
            if entry_of(&rx.session, file)?.size == 0 {
                let actions = rx.session.hash_feed(file, &[]).map_err(|e| e.code())?;
                if self.settle(rx, out_dir, actions).await? {
                    return Ok(true);
                }
            } else {
                rx.hashing = Some(self.start_hash_job(rx, out_dir, file)?);
            }
        }
        let Some(job) = rx.hashing.as_mut() else {
            return Ok(false);
        };
        let mut actions = Vec::new();
        loop {
            match job.slices.try_recv() {
                Ok(buf) => {
                    actions.extend(rx.session.hash_feed(job.file, &buf).map_err(|e| e.code())?);
                }
                Err(tokio_mpsc::error::TryRecvError::Empty) => break,
                Err(tokio_mpsc::error::TryRecvError::Disconnected) => {
                    let job = rx.hashing.take().expect("hashing");
                    job.reader
                        .await
                        .map_err(|_| ErrorCode::StorageFailed)?
                        .map_err(|_| ErrorCode::StorageFailed)?;
                    break;
                }
            }
        }
        self.settle(rx, out_dir, actions).await
    }

    /// Route the actions of a finished (or still running) re-hash: a
    /// verified file is renamed first and its actions — the RECEIPT above
    /// all — follow once the rename landed.
    async fn settle(
        &self,
        rx: &mut Receiver,
        out_dir: &Path,
        actions: Vec<Action>,
    ) -> Result<bool, ErrorCode> {
        let verified = actions.iter().find_map(|a| match a {
            Action::FileDone {
                file,
                verified: true,
                ..
            } => Some(*file),
            _ => None,
        });
        if let Some(file) = verified
            && self.start_finalize(rx, file)
        {
            rx.finalizing.back_mut().expect("just pushed").after = actions;
            return Ok(false);
        }
        for a in actions {
            if self.route_receiver(rx, out_dir, a).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// fsync + rename of a verified `.fjpart` on a blocking thread; the
    /// accompanying actions wait in the job (`after`). False when the file
    /// has no open partial (already finalized): the caller routes the
    /// actions directly.
    fn start_finalize(&self, rx: &mut Receiver, file: u16) -> bool {
        let Some(target) = rx.files.get_mut(&file) else {
            return false;
        };
        let Some(f) = target.handle.take() else {
            return false;
        };
        let (part, final_path) = (target.part_path.clone(), target.final_path.clone());
        let done = tokio::task::spawn_blocking(move || {
            f.sync_all()?;
            std::fs::rename(&part, &final_path)?;
            Ok::<(), std::io::Error>(())
        });
        rx.finalizing.push_back(FinalizeJob {
            done,
            after: vec![],
        });
        true
    }

    /// Files the snapshot marks verified whose rename never landed (crash
    /// between verification and rename): renamed now, only when the content
    /// still hashes to the manifest entry.
    async fn finalize_leftovers(&self, rx: &mut Receiver, out_dir: &Path) -> Result<(), ErrorCode> {
        let Some(m) = rx.session.manifest() else {
            return Ok(());
        };
        let mut leftovers = Vec::new();
        for e in &m.files {
            if !rx.session.file_done(e.id) {
                continue;
            }
            let final_path = Self::resolve_within(out_dir, e)?;
            let rel = format!("{}{PART_SUFFIX}", rel_path(&e.path, &e.name));
            let part = part_path_of(&final_path);
            if std::fs::symlink_metadata(&final_path).is_err()
                && std::fs::symlink_metadata(&part).is_ok()
            {
                leftovers.push((e.clone(), final_path, part, rel));
            }
        }
        for (e, final_path, part, rel) in leftovers {
            let f = open_part_read(out_dir, &rel)?;
            let want = e.sha256.clone();
            tokio::task::spawn_blocking(move || {
                if sha256_reader(&mut &f)? != want {
                    return Ok::<bool, std::io::Error>(false);
                }
                f.sync_all()?;
                std::fs::rename(&part, &final_path)?;
                Ok(true)
            })
            .await
            .map_err(|_| ErrorCode::StorageFailed)?
            .map_err(|_| ErrorCode::StorageFailed)?;
        }
        Ok(())
    }

    /// Open (create if missing) the `.fjpart` of a manifest entry once, so
    /// chunks are written by offset into it. A stale longer partial cannot
    /// leak a tail into the hash: the length is fixed to the entry size when
    /// it differs. Overwrite consent is settled by `consent` beforehand.
    fn ensure_target(&self, rx: &mut Receiver, out_dir: &Path, file: u16) -> Result<(), ErrorCode> {
        if rx.files.get(&file).is_some_and(|t| t.handle.is_some()) {
            return Ok(());
        }
        let entry = rx
            .session
            .manifest()
            .and_then(|m| m.file(file).cloned())
            .ok_or(ErrorCode::ProtoMalformed)?;
        let final_path = Self::resolve_within(out_dir, &entry)?;
        let part_path = part_path_of(&final_path);
        let rel = format!("{}{PART_SUFFIX}", rel_path(&entry.path, &entry.name));
        let f = open_part_write(out_dir, &rel)?;
        fix_len(&f, entry.size)?;
        rx.files.insert(
            file,
            Target {
                final_path,
                part_path,
                handle: Some(f),
            },
        );
        Ok(())
    }

    fn save_chunk(
        &self,
        rx: &mut Receiver,
        out_dir: &Path,
        file: u16,
        index: u64,
        data: &[u8],
    ) -> Result<(), ErrorCode> {
        self.ensure_target(rx, out_dir, file)?;
        let chunk_size = entry_of(&rx.session, file)?.chunk_size as u64;
        let handle = rx
            .files
            .get_mut(&file)
            .and_then(|t| t.handle.as_mut())
            .ok_or(ErrorCode::StorageFailed)?;
        handle
            .write_at(data, index * chunk_size)
            .map_err(|_| ErrorCode::StorageFailed)?;
        Ok(())
    }

    /// Reader thread for the whole-file re-hash: the `.fjpart` is read in
    /// 1 MiB slices into a small channel, so the main loop keeps draining
    /// frames while the digest is computed.
    fn start_hash_job(
        &self,
        rx: &mut Receiver,
        out_dir: &Path,
        file: u16,
    ) -> Result<HashJob, ErrorCode> {
        self.ensure_target(rx, out_dir, file)?;
        let entry = entry_of(&rx.session, file)?;
        let rel = format!("{}{PART_SUFFIX}", rel_path(&entry.path, &entry.name));
        let f = open_part_read(out_dir, &rel)?;
        let size = entry.size;
        let (tx, slices) = tokio_mpsc::channel::<Vec<u8>>(2);
        let reader = tokio::task::spawn_blocking(move || {
            let mut f = f;
            let mut remaining = size;
            let mut buf = vec![0u8; HASH_SLICE];
            while remaining > 0 {
                let n = remaining.min(HASH_SLICE as u64) as usize;
                f.read_exact(&mut buf[..n])?;
                // the consumer is gone: stop reading
                if tx.blocking_send(buf[..n].to_vec()).is_err() {
                    return Ok(());
                }
                remaining -= n as u64;
            }
            Ok(())
        });
        Ok(HashJob {
            file,
            slices,
            reader,
        })
    }

    /// Delete every not-yet-finalized `.fjpart` (CANCEL, hash mismatch,
    /// refusal). A lost connection keeps them: resume continues into them.
    fn remove_parts(&self, rx: &mut Receiver) {
        for t in rx.files.values_mut() {
            t.handle = None;
            let _ = std::fs::remove_file(&t.part_path);
        }
    }
}

// ---------------------------------------------------------------------------
// receiver plumbing
// ---------------------------------------------------------------------------

/// One file being received: chunks are written to `part_path`
/// (`<final>.fjpart`); the rename to `final_path` happens on
/// `FileDone { verified: true }`.
struct Target {
    final_path: PathBuf,
    part_path: PathBuf,
    /// write handle to the partial file; None once it was renamed
    handle: Option<std::fs::File>,
}

/// Whole-file re-hash running on a blocking thread.
struct HashJob {
    file: u16,
    slices: tokio_mpsc::Receiver<Vec<u8>>,
    reader: tokio::task::JoinHandle<std::io::Result<()>>,
}

/// fsync + rename of a verified file on a blocking thread; the actions that
/// came with `FileDone` (the RECEIPT above all) are routed once it landed.
struct FinalizeJob {
    done: tokio::task::JoinHandle<std::io::Result<()>>,
    after: Vec<Action>,
}

struct Receiver {
    session: Session,
    peer: Arc<PeerHandle>,
    sid: String,
    files: HashMap<u16, Target>,
    /// consent for the initial manifest was given (no snapshot before)
    consented: bool,
    /// entries of a live APPEND waiting for the consent flow
    pending_consent: Option<Vec<FileEntry>>,
    /// resumed session: its own `.fjpart` files are not collisions
    resumed: bool,
    frames: tokio_mpsc::Receiver<Vec<u8>>,
    hash_queue: VecDeque<u16>,
    hashing: Option<HashJob>,
    finalizing: VecDeque<FinalizeJob>,
    /// files whose FileDone / receipt were already reported
    done_reported: HashSet<u16>,
    receipt_reported: HashSet<u16>,
    /// signaling relay (relay mode); kept alive through the transfer loop
    /// (pairing is over, nothing is read from it any more)
    #[allow(dead_code)]
    relay: Option<RelayHandle>,
}

impl Receiver {
    fn needs_consent(&self) -> bool {
        self.pending_consent.is_some() || (!self.consented && self.session.manifest().is_some())
    }
}

/// Relative output path of an entry ("path/name").
fn rel_path(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// `<final>.fjpart`: the in-progress file next to its final name.
fn part_path_of(final_path: &Path) -> PathBuf {
    let mut s = final_path.as_os_str().to_os_string();
    s.push(PART_SUFFIX);
    PathBuf::from(s)
}

/// Manifest entry `file` (PROTO_MALFORMED when the core asks for an
/// unknown id).
fn entry_of(session: &Session, file: u16) -> Result<FileEntry, ErrorCode> {
    session
        .manifest()
        .and_then(|m| m.file(file).cloned())
        .ok_or(ErrorCode::ProtoMalformed)
}

/// True while the peer paused every file of the manifest.
fn everything_paused(session: &Session) -> bool {
    session
        .manifest()
        .is_some_and(|m| m.files.iter().all(|f| session.is_paused(f.id)))
}

/// The consent prompt accepts exactly `y` (case-insensitive).
fn consent_given(line: &str) -> bool {
    line.trim().eq_ignore_ascii_case("y")
}

/// Fix the partial file's length to the entry size, only when it differs
/// (a resumed partial keeps its content; a stale longer one loses its tail).
fn fix_len(f: &std::fs::File, size: u64) -> Result<(), ErrorCode> {
    let have = f.metadata().map_err(|_| ErrorCode::StorageFailed)?.len();
    if have != size {
        f.set_len(size).map_err(|_| ErrorCode::StorageFailed)?;
    }
    Ok(())
}

/// An entry whose name or any path component starts with '.'.
fn is_hidden(entry: &FileEntry) -> bool {
    entry
        .path
        .split('/')
        .chain(std::iter::once(entry.name.as_str()))
        .any(|c| c.starts_with('.'))
}

/// What the user is asked to accept before anything is written.
struct Listing {
    out_dir: PathBuf,
    total: u64,
    /// (relative path, size, flags)
    rows: Vec<(String, u64, Vec<&'static str>)>,
    free_bytes: Option<u64>,
    /// first entry whose target path contains a symlink (never written)
    rejected: Option<String>,
}

/// Inspect every target: existing final files and (on a fresh session)
/// stale `.fjpart` files are collisions, hidden entries are flagged, and a
/// symlinked component fails the transfer instead of dropping the entry.
fn build_listing(resumed: bool, out_dir: &Path, entries: &[FileEntry]) -> Listing {
    let mut rows = Vec::with_capacity(entries.len());
    let mut total = 0u64;
    let mut rejected = None;
    for e in entries {
        let rel = rel_path(&e.path, &e.name);
        let Ok(final_path) = Engine::resolve_within(out_dir, e) else {
            if rejected.is_none() {
                rejected = Some(rel);
            }
            continue;
        };
        let mut flags: Vec<&'static str> = Vec::new();
        if is_hidden(e) {
            flags.push("hidden");
        }
        if std::fs::symlink_metadata(&final_path).is_ok() {
            flags.push("exists: replaced");
        }
        // a resumed session continues into its own partials
        if !resumed && std::fs::symlink_metadata(part_path_of(&final_path)).is_ok() {
            flags.push("stale .fjpart: replaced");
        }
        total += e.size;
        rows.push((rel, e.size, flags));
    }
    Listing {
        out_dir: out_dir.to_path_buf(),
        total,
        rows,
        free_bytes: free_bytes(out_dir),
        rejected,
    }
}

impl Listing {
    fn render(&self, added: bool) -> String {
        let mut s = String::new();
        let noun = if added { "file(s) added" } else { "file(s)" };
        s.push_str(&format!(
            "{} {noun}, total {} → {}\n",
            self.rows.len(),
            ui::mib_pub(self.total),
            self.out_dir.display()
        ));
        for (rel, size, flags) in self.rows.iter().take(LISTING_MAX_NAMES) {
            s.push_str(&format!("  {}  {}", ui::sanitize(rel), ui::mib_pub(*size)));
            if !flags.is_empty() {
                s.push_str(&format!("  ({})", flags.join(", ")));
            }
            s.push('\n');
        }
        let more = self.rows.len().saturating_sub(LISTING_MAX_NAMES);
        if more > 0 {
            s.push_str(&format!("… and {more} more\n"));
        }
        if let Some(free) = self.free_bytes
            && free < self.total
        {
            s.push_str(&format!(
                "warning: only {} free in {}, the transfer needs {}\n",
                ui::mib_pub(free),
                self.out_dir.display(),
                ui::mib_pub(self.total)
            ));
        }
        s
    }
}

/// Bytes available to this user on the output directory's filesystem.
#[cfg(unix)]
fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs only writes into the zeroed struct
    let mut st = unsafe { std::mem::zeroed::<libc::statvfs>() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let unit = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    } as u64;
    Some(st.f_bavail as u64 * unit)
}

#[cfg(not(unix))]
fn free_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// Create the output directory if needed (the user's own path: symlinks
/// along it are the user's choice).
#[cfg(unix)]
fn prepare_out_dir(out_dir: &Path) -> Result<(), ErrorCode> {
    std::fs::create_dir_all(out_dir).map_err(|_| ErrorCode::StorageFailed)
}

/// Open `rel` (a validated "path/name.fjpart") under `out_dir` without
/// ever following a symlink: every directory component is opened relative
/// to its parent with O_NOFOLLOW (created with mkdirat when missing, then
/// opened with O_NOFOLLOW as well) and the final component likewise.
/// ELOOP (and ENOTDIR: a file where a directory is needed) = PATH_REJECTED.
#[cfg(unix)]
fn open_within(
    out_dir: &Path,
    rel: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Result<std::fs::File, ErrorCode> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;

    const DIR_FLAGS: libc::c_int =
        libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_RDONLY;
    let map = |e: std::io::Error| match e.raw_os_error() {
        Some(libc::ELOOP) | Some(libc::ENOTDIR) => ErrorCode::PathRejected,
        _ => ErrorCode::StorageFailed,
    };
    // the core validates components; "." / ".." / NUL are refused here too
    let component = |comp: &str| -> Result<CString, ErrorCode> {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(ErrorCode::PathRejected);
        }
        CString::new(comp).map_err(|_| ErrorCode::PathRejected)
    };
    // the user's directory itself may be reached through symlinks
    let mut dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(out_dir)
        .map_err(|_| ErrorCode::StorageFailed)?;
    let comps: Vec<&str> = rel.split('/').collect();
    let (name, dirs) = comps.split_last().expect("non-empty relative path");
    for comp in dirs {
        let c = component(comp)?;
        // SAFETY: openat/mkdirat only act on the path below the open directory
        unsafe {
            let mut fd = libc::openat(dir.as_raw_fd(), c.as_ptr(), DIR_FLAGS);
            if fd < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(map(e));
                }
                // created, then opened with O_NOFOLLOW like everything
                // else: a symlink that appears in between is refused, not
                // followed
                if libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), 0o777) != 0 {
                    return Err(map(std::io::Error::last_os_error()));
                }
                fd = libc::openat(dir.as_raw_fd(), c.as_ptr(), DIR_FLAGS);
                if fd < 0 {
                    return Err(map(std::io::Error::last_os_error()));
                }
            }
            dir = std::fs::File::from_raw_fd(fd);
        }
    }
    let c = component(name)?;
    // SAFETY: as above; the final component gets the caller's flags
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            libc::O_NOFOLLOW | libc::O_CLOEXEC | flags,
            mode,
        )
    };
    if fd < 0 {
        return Err(map(std::io::Error::last_os_error()));
    }
    // SAFETY: fd is a fresh, owned descriptor
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Open the `.fjpart` at `rel` for writing (created when missing), never
/// following a symlink (see `open_within`).
#[cfg(unix)]
fn open_part_write(out_dir: &Path, rel: &str) -> Result<std::fs::File, ErrorCode> {
    prepare_out_dir(out_dir)?;
    open_within(out_dir, rel, libc::O_CREAT | libc::O_WRONLY, 0o644)
}

/// Open it for reading (the re-hash) without following a symlink.
#[cfg(unix)]
fn open_part_read(out_dir: &Path, rel: &str) -> Result<std::fs::File, ErrorCode> {
    open_within(out_dir, rel, libc::O_RDONLY, 0)
}

#[cfg(not(unix))]
fn open_part_write(out_dir: &Path, rel: &str) -> Result<std::fs::File, ErrorCode> {
    let path = out_dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| ErrorCode::StorageFailed)?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|_| ErrorCode::StorageFailed)
}

#[cfg(not(unix))]
fn open_part_read(out_dir: &Path, rel: &str) -> Result<std::fs::File, ErrorCode> {
    std::fs::File::open(out_dir.join(rel)).map_err(|_| ErrorCode::StorageFailed)
}

// ---------------------------------------------------------------------------
// signaling relay
// ---------------------------------------------------------------------------

/// Signaling-relay transport for the pairing blobs (Wormhole-style):
/// both sides derive the same room id from the passphrase and exchange the
/// opaque blobs through a fj-relay server. The relay sees the room id
/// (a hash of the passphrase) and ciphertext only.
pub struct RelayHandle {
    inbound: std_mpsc::Receiver<RelayEvent>,
    outbound: std_mpsc::Sender<String>,
    /// set once every pairing blob went through: the forwarder stops
    /// queueing whatever the relay sends afterwards
    pairing_complete: Arc<AtomicBool>,
}

/// One-line pairing code (Wormhole style): `fj-<room8>-<passphrase>`.
/// The receiver joins the room and runs PAKE with the passphrase —
/// typing this single string is enough to connect.
pub fn pairing_code(room: &str, passphrase: &str) -> String {
    format!("fj-{room}-{passphrase}")
}

/// Split a pasted pairing code into (room, passphrase). Returns None
/// when the input has no `<8 hex>-` prefix (bare passphrase input).
pub fn parse_pairing_code(input: &str) -> Option<(String, String)> {
    let t = input.trim().strip_prefix("fj-").unwrap_or(input.trim());
    let (room, rest) = t.split_once('-')?;
    if room.len() == 8 && room.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some((room.to_ascii_lowercase(), rest.trim().to_string()))
    } else {
        None
    }
}

/// Relay URL policy, the same as the web client's: `wss://` everywhere;
/// plaintext `ws://` only to loopback (local development). Checked before
/// any socket is opened. Parsed with the very `Uri` tungstenite will use,
/// so the host decided here is the host that gets connected to.
fn check_relay_url(url: &str) -> Result<(), ErrorCode> {
    use tokio_tungstenite::tungstenite::http::Uri;
    let err = |why: &str| {
        eprintln!("relay url must use wss:// (ws:// only for localhost): {why}");
        ErrorCode::IceFailed
    };
    let uri: Uri = url.parse().map_err(|_| err("not a valid url"))?;
    // userinfo is refused outright: two parsers must never disagree on the host
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err(err("userinfo is not allowed"));
    }
    let host = uri.host().unwrap_or("").to_ascii_lowercase();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    match uri.scheme_str() {
        Some("wss") => Ok(()),
        Some("ws") if local => Ok(()),
        _ => Err(err("plaintext ws:// to a non-local host")),
    }
}

/// Caps for the relay socket. A hostile relay could otherwise make the CLI
/// buffer a whole message before `envelope::inflate` rejects it; pairing
/// blobs are at most 512 KiB, so 1 MiB leaves room for the JSON wrapper.
fn relay_ws_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
        max_message_size: Some(1 << 20),
        max_frame_size: Some(1 << 20),
        ..Default::default()
    }
}

#[derive(Debug)]
pub enum RelayEvent {
    PeerJoined,
    Blob(String),
    Gone,
}

impl RelayHandle {
    /// Room id derived from the typed passphrase (Argon2id then SHA-256,
    /// first 8 hex — 4.3e9 ids make collisions among a relay's live rooms
    /// negligible). Deterministic so both sides (and resumes) meet in the
    /// same room; the memory-hard KDF blocks offline dictionary attacks on
    /// user-chosen passphrases. See SECURITY.md.
    pub fn room_from_passphrase(passphrase: &str) -> String {
        fj_protocol::pake::room_from_passphrase(passphrase)
    }

    /// Connect to the relay and join the room derived from the passphrase.
    pub async fn connect(url: &str, room: &str) -> Result<RelayHandle, ErrorCode> {
        use futures_util::{SinkExt, StreamExt};
        check_relay_url(url)?;
        let (ws, _) =
            tokio_tungstenite::connect_async_with_config(url, Some(relay_ws_config()), false)
                .await
                .map_err(|e| {
                    eprintln!("relay connect failed: {e}");
                    ErrorCode::IceFailed
                })?;
        let (mut sink, mut stream) = ws.split();
        // serde escapes: the join is always exactly one JSON object
        sink.send(tungstenite_text(
            &serde_json::json!({ "t": "join", "room": room }).to_string(),
        ))
        .await
        .map_err(|_| ErrorCode::IceFailed)?;
        let (blob_tx, blob_rx) = std_mpsc::sync_channel::<RelayEvent>(RELAY_QUEUE);
        let (out_tx, out_rx) = std_mpsc::channel::<String>();
        // drive the websocket with two forwarders: inbound → blob_rx (a
        // bounded queue, so a flooding relay only loses its own flood, and
        // nothing is forwarded once pairing is complete), outbound ← out_rx
        // (std channels; no select needed)
        let in_tx = blob_tx.clone();
        let pairing_complete = Arc::new(AtomicBool::new(false));
        let complete = pairing_complete.clone();
        tokio::spawn(async move {
            while let Some(Ok(m)) = stream.next().await {
                let tokio_tungstenite::tungstenite::Message::Text(line) = m else {
                    continue;
                };
                if complete.load(Ordering::SeqCst) {
                    continue;
                }
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                    continue;
                };
                let event = match v.get("t").and_then(|t| t.as_str()) {
                    Some("msg") => v
                        .get("data")
                        .and_then(|d| d.as_str())
                        .map(|d| RelayEvent::Blob(d.to_string())),
                    Some("peer-joined") => Some(RelayEvent::PeerJoined),
                    Some("peer-left") | Some("error") => Some(RelayEvent::Gone),
                    _ => None,
                };
                if let Some(ev) = event {
                    let _ = in_tx.try_send(ev);
                }
            }
        });
        tokio::spawn(async move {
            while let Ok(line) = out_rx.recv() {
                if sink
                    .send(tokio_tungstenite::tungstenite::Message::Text(line))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(RelayHandle {
            inbound: blob_rx,
            outbound: out_tx,
            pairing_complete,
        })
    }

    /// Pairing is over: stop forwarding relay messages to the queue.
    pub fn pairing_complete(&self) {
        self.pairing_complete.store(true, Ordering::SeqCst);
    }

    /// Wait until the peer joined (sender must wait before sending blob-1).
    pub async fn wait_peer(&self) -> Result<(), ErrorCode> {
        loop {
            match self.inbound.recv_timeout(Duration::from_secs(120)) {
                Ok(RelayEvent::PeerJoined) => return Ok(()),
                Ok(RelayEvent::Gone) => return Err(ErrorCode::IceFailed),
                Ok(_) => continue,
                Err(_) => return Err(ErrorCode::IceFailed),
            }
        }
    }

    pub fn send_blob(&self, blob: &str) -> Result<(), ErrorCode> {
        let line = serde_json::json!({ "t": "msg", "data": blob }).to_string();
        self.outbound.send(line).map_err(|_| ErrorCode::IceFailed)
    }

    /// Receive the next blob (timeout: dead relay / peer never sent).
    pub async fn recv_blob(&self) -> Result<String, ErrorCode> {
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        loop {
            if std::time::Instant::now() > deadline {
                return Err(ErrorCode::IceFailed);
            }
            match self.inbound.recv_timeout(Duration::from_millis(200)) {
                Ok(RelayEvent::Blob(b)) => return Ok(b),
                Ok(RelayEvent::Gone) => return Err(ErrorCode::IceFailed),
                Ok(_) => continue,
                Err(std_mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(ErrorCode::IceFailed);
                }
            }
        }
    }
}

fn tungstenite_text(line: &str) -> tokio_tungstenite::tungstenite::Message {
    tokio_tungstenite::tungstenite::Message::Text(line.to_string())
}

struct SendCtx {
    session: Session,
    peer: Arc<PeerHandle>,
    #[allow(dead_code)]
    passphrase: String,
    sid: String,
    frames: tokio_mpsc::Receiver<Vec<u8>>,
    /// channels actually negotiated for this context (resume-safe)
    channels: usize,
    /// files whose FileDone / receipt were already reported
    done_reported: HashSet<u16>,
    receipt_reported: HashSet<u16>,
}

/// Read one stdin line: in JSON mode the line is an NDJSON event and the
/// blob is extracted from `field` ("blob1"/"blob2"/"blob3"/"blob4"); in human
/// mode the line IS the blob.
fn read_blob_field(mode: Mode, field: &str) -> Result<String, ErrorCode> {
    // The cap must hold before buffering: a pasted multi-GB line must not be
    // materialized only to be rejected by envelope::inflate afterwards.
    let limit = fj_protocol::envelope::MAX_BLOB_INPUT;
    let mut line = String::new();
    let mut stdin = std::io::stdin().lock().take((limit as u64) + 4096);
    stdin
        .read_line(&mut line)
        .map_err(|_| ErrorCode::StorageFailed)?;
    if line.len() > limit {
        return Err(ErrorCode::ProtoMalformed);
    }
    let t = line.trim().to_string();
    if t.is_empty() {
        eprintln!("pairing input closed before the blob arrived (peer aborted?)");
        return Err(ErrorCode::SecPakeFailed);
    }
    if mode == Mode::Json
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&t)
        && let Some(b) = v[field].as_str()
    {
        return Ok(b.to_string());
    }
    Ok(t)
}

fn probe_gzip(path: &Path, size: u64) -> Result<bool, ErrorCode> {
    let take = (4 * fj_protocol::CHUNK_SIZE_DEFAULT as u64).min(size);
    let mut buf = vec![0u8; take as usize];
    let mut f = std::fs::File::open(path).map_err(|_| ErrorCode::StorageFailed)?;
    f.read_exact(&mut buf)
        .map_err(|_| ErrorCode::StorageFailed)?;
    let comp = fj_protocol::session::gzip_probe_bytes(&buf);
    Ok((comp as f64) < 0.9 * buf.len() as f64)
}

/// Sequential read helper: seeks + reads a chunk range.
struct TakeReader {
    f: std::fs::File,
}

impl TakeReader {
    fn new(f: std::fs::File) -> TakeReader {
        TakeReader { f }
    }

    fn read_range(&mut self, index: u64, chunk_size: u64, len: u32) -> Result<Vec<u8>, ErrorCode> {
        let mut buf = vec![0u8; len as usize];
        self.f
            .seek(SeekFrom::Start(index * chunk_size))
            .map_err(|_| ErrorCode::StorageFailed)?;
        self.f
            .read_exact(&mut buf)
            .map_err(|_| ErrorCode::StorageFailed)?;
        Ok(buf)
    }
}

#[cfg(test)]
mod code_tests {
    use super::{RelayHandle, check_relay_url, pairing_code, parse_pairing_code};
    use fj_protocol::ErrorCode;

    #[test]
    fn relay_url_requires_wss_except_for_loopback() {
        for ok in [
            "wss://relay.example.com/ws",
            "wss://relay.example.com",
            "wss://[2001:db8::1]:443/ws",
            "wss://127.0.0.1:8088/ws",
            "ws://127.0.0.1:8088/ws",
            "ws://localhost:8088/ws",
            "ws://LOCALHOST/ws",
            "ws://[::1]:8088/ws",
        ] {
            assert_eq!(check_relay_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "ws://relay.example.com/ws",
            "http://relay.example.com/ws",
            "https://relay.example.com/ws",
            "relay.example.com/ws",
            "ws://127.0.0.1.example.com/ws",
            "ws://[::1",
            "wss://",
            // userinfo: the host before the @ must not decide
            "ws://127.0.0.1@evil.example/ws",
            "ws://user:pass@127.0.0.1:8088/ws",
            "ws://127.0.0.1:8088@evil.example/ws",
        ] {
            assert_eq!(check_relay_url(bad), Err(ErrorCode::IceFailed), "{bad}");
        }
    }

    #[test]
    fn relay_socket_caps_messages_at_one_mib() {
        let config = super::relay_ws_config();
        assert_eq!(config.max_message_size, Some(1 << 20));
        assert_eq!(config.max_frame_size, Some(1 << 20));
    }

    #[test]
    fn code_roundtrip() {
        let room = RelayHandle::room_from_passphrase("word-one-word-two");
        let code = pairing_code(&room, "word-one-word-two");
        assert!(code.starts_with("fj-"));
        let (r, p) = parse_pairing_code(&code).expect("parses");
        assert_eq!(r, room);
        assert_eq!(p, "word-one-word-two");
    }

    #[test]
    fn code_parses_without_prefix_and_case_insensitive_room() {
        let (r, p) = parse_pairing_code("AB12CD34-word-one-word-two").unwrap();
        assert_eq!(r, "ab12cd34");
        assert_eq!(p, "word-one-word-two");
        assert_eq!(
            parse_pairing_code("fj-ab12cd34-x"),
            Some(("ab12cd34".into(), "x".into()))
        );
    }

    #[test]
    fn bare_passphrase_is_not_a_code() {
        // first word segment is not 8 hex -> None (fallback path)
        assert!(parse_pairing_code("word-one-word-two-word-three").is_none());
        assert!(parse_pairing_code("").is_none());
    }
}

#[cfg(all(test, unix))]
mod resolve_tests {
    use super::Engine;
    use fj_protocol::ErrorCode;
    use fj_protocol::manifest::FileEntry;

    #[test]
    fn collect_files_keeps_the_picked_directory() {
        let base = std::env::temp_dir().join(format!("fj-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("D/sub")).unwrap();
        std::fs::write(base.join("D/a.bin"), b"a").unwrap();
        std::fs::write(base.join("D/sub/s.bin"), b"s").unwrap();
        std::fs::write(base.join("top.bin"), b"t").unwrap();
        let entries = super::collect_files(&[base.join("D"), base.join("top.bin")]).unwrap();
        let mut got: Vec<(String, String)> = entries
            .iter()
            .map(|(_, name, path)| (path.clone(), name.clone()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                (String::new(), "top.bin".to_string()),
                ("D".to_string(), "a.bin".to_string()),
                ("D/sub".to_string(), "s.bin".to_string()),
            ],
            "a picked directory keeps its name; a plain file lands at the root"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    fn entry(path: &str, name: &str) -> FileEntry {
        FileEntry {
            id: 0,
            name: name.into(),
            path: path.into(),
            size: 1,
            chunks: 1,
            chunk_size: 16384,
            sha256: "a".repeat(64),
            supersedes: None,
        }
    }

    fn unique_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fj-resolve-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("tempdir");
        d
    }

    #[test]
    fn resolve_within_rejects_symlink_component() {
        let dir = unique_dir("sym");
        std::os::unix::fs::symlink("/tmp", dir.join("destino")).expect("symlink");
        let e = Engine::resolve_within(&dir, &entry("destino", "x.bin")).unwrap_err();
        assert_eq!(e, ErrorCode::PathRejected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_within_rejects_symlink_final_component() {
        let dir = unique_dir("final");
        std::os::unix::fs::symlink("/etc/passwd", dir.join("x.bin")).expect("symlink");
        let e = Engine::resolve_within(&dir, &entry("", "x.bin")).unwrap_err();
        assert_eq!(e, ErrorCode::PathRejected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_within_plain_path_ok() {
        let dir = unique_dir("plain");
        let p = Engine::resolve_within(&dir, &entry("sub/dir", "x.bin")).unwrap();
        assert_eq!(p, dir.join("sub/dir/x.bin"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod target_tests {
    use super::{
        build_listing, consent_given, fix_len, is_hidden, open_part_read, open_part_write,
        part_path_of,
    };
    use fj_protocol::ErrorCode;
    use fj_protocol::manifest::FileEntry;
    use std::io::Read;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};

    fn entry(path: &str, name: &str) -> FileEntry {
        FileEntry {
            id: 0,
            name: name.into(),
            path: path.into(),
            size: 1,
            chunks: 1,
            chunk_size: 16384,
            sha256: "a".repeat(64),
            supersedes: None,
        }
    }

    fn unique_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let d =
            std::env::temp_dir().join(format!("fj-target-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("tempdir");
        d
    }

    fn read_back(dir: &Path, rel: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        open_part_read(dir, rel)
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        buf
    }

    #[test]
    fn part_open_creates_missing_directories_and_sizes_only_on_difference() {
        let dir = unique_dir("create");
        let f = open_part_write(&dir, "sub/dir/x.bin.fjpart").expect("created");
        assert!(dir.join("sub/dir").is_dir(), "missing directories created");
        fix_len(&f, 10).unwrap();
        f.write_all_at(b"0123456789", 0).unwrap();
        drop(f);
        // reopened at the same size: content untouched (set_len skipped)
        let f = open_part_write(&dir, "sub/dir/x.bin.fjpart").unwrap();
        fix_len(&f, 10).unwrap();
        drop(f);
        assert_eq!(read_back(&dir, "sub/dir/x.bin.fjpart"), b"0123456789");
        // a different size truncates (a stale longer partial loses its tail)
        let f = open_part_write(&dir, "sub/dir/x.bin.fjpart").unwrap();
        fix_len(&f, 4).unwrap();
        drop(f);
        assert_eq!(read_back(&dir, "sub/dir/x.bin.fjpart"), b"0123");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn part_open_refuses_symlink_component_and_writes_nothing_outside() {
        let dir = unique_dir("symcomp");
        let outside = unique_dir("symcomp-outside");
        std::os::unix::fs::symlink(&outside, dir.join("destino")).expect("symlink");
        let e = open_part_write(&dir, "destino/x.bin.fjpart").unwrap_err();
        assert_eq!(e, ErrorCode::PathRejected);
        assert!(
            std::fs::read_dir(&outside).unwrap().next().is_none(),
            "nothing created through the symlink"
        );
        assert!(!dir.join("destino").join("x.bin.fjpart").exists());
        // the preflight listing rejects the same entry up front
        let e = super::Engine::resolve_within(&dir, &entry("destino", "x.bin")).unwrap_err();
        assert_eq!(e, ErrorCode::PathRejected);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn part_open_maps_eloop_on_symlink_target() {
        let dir = unique_dir("symfinal");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"original").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("x.bin.fjpart")).expect("symlink");
        let e = open_part_write(&dir, "x.bin.fjpart").unwrap_err();
        assert_eq!(e, ErrorCode::PathRejected, "ELOOP maps to PATH_REJECTED");
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"original",
            "the symlink target is untouched"
        );
        // a symlinked directory in the middle is refused as well
        std::os::unix::fs::symlink(&dir, dir.join("loop")).unwrap();
        assert_eq!(
            open_part_write(&dir, "loop/y.bin.fjpart").unwrap_err(),
            ErrorCode::PathRejected
        );
        assert!(!dir.join("y.bin.fjpart").exists());
        // a regular file where a directory is needed
        std::fs::write(dir.join("file.txt"), b"f").unwrap();
        assert_eq!(
            open_part_write(&dir, "file.txt/z.bin.fjpart").unwrap_err(),
            ErrorCode::PathRejected
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listing_flags_hidden_existing_and_stale_partials() {
        let dir = unique_dir("listing");
        std::fs::write(dir.join("exists.bin"), b"old").unwrap();
        std::fs::write(dir.join("stale.bin.fjpart"), b"junk").unwrap();
        let entries = vec![
            entry("", "fresh.bin"),
            entry("", "exists.bin"),
            entry("", "stale.bin"),
            entry(".config", "settings.toml"),
        ];
        let l = build_listing(false, &dir, &entries);
        assert!(l.rejected.is_none());
        assert_eq!(l.total, 4);
        assert_eq!(l.rows[0].2, Vec::<&str>::new());
        assert_eq!(l.rows[1].2, vec!["exists: replaced"]);
        assert_eq!(l.rows[2].2, vec!["stale .fjpart: replaced"]);
        assert_eq!(l.rows[3].2, vec!["hidden"]);
        assert_eq!(l.rows[3].0, ".config/settings.toml");
        let text = l.render(false);
        assert!(
            text.starts_with(&format!("4 file(s), total 4 B → {}\n", dir.display())),
            "{text}"
        );
        assert!(
            text.contains("  exists.bin  1 B  (exists: replaced)\n"),
            "{text}"
        );
        assert!(
            text.contains("  .config/settings.toml  1 B  (hidden)\n"),
            "{text}"
        );
        assert!(
            text.contains("  stale.bin  1 B  (stale .fjpart: replaced)\n"),
            "{text}"
        );
        // a resumed session continues into its own partials: no collision
        let l = build_listing(true, &dir, &entries);
        assert_eq!(l.rows[2].2, Vec::<&str>::new());
        assert!(
            l.render(false).contains("  stale.bin  1 B\n"),
            "{}",
            l.render(false)
        );
        // a symlinked entry fails the transfer instead of being dropped
        std::os::unix::fs::symlink("/tmp", dir.join("fresh.bin")).unwrap();
        let l = build_listing(false, &dir, &entries);
        assert_eq!(l.rejected.as_deref(), Some("fresh.bin"));
        assert_eq!(l.rows.len(), 3, "the rejected entry is not listed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listing_caps_names_at_twenty() {
        let dir = unique_dir("cap");
        let entries: Vec<FileEntry> = (0..25).map(|i| entry("", &format!("f{i}.bin"))).collect();
        let text = build_listing(false, &dir, &entries).render(false);
        assert!(text.starts_with("25 file(s), total 25 B → "), "{text}");
        assert!(text.contains("\n  f19.bin  1 B\n"), "{text}");
        assert!(!text.contains("f20.bin"), "{text}");
        assert!(text.contains("… and 5 more\n"), "{text}");
        let added = build_listing(false, &dir, &entries).render(true);
        assert!(added.starts_with("25 file(s) added, total"), "{added}");
    }

    #[test]
    fn consent_needs_exactly_y() {
        assert!(consent_given("y\n") && consent_given(" Y "));
        for other in ["", "\n", "n", "yes", "yes please", "ya"] {
            assert!(!consent_given(other), "{other:?}");
        }
    }

    #[test]
    fn hidden_entries_are_dot_components() {
        assert!(!is_hidden(&entry("a/b", "plain.txt")));
        assert!(is_hidden(&entry("", ".bashrc")));
        assert!(is_hidden(&entry(".config/app", "settings.toml")));
        assert!(is_hidden(&entry("a/.b", "c")));
        assert_eq!(
            part_path_of(Path::new("/x/y.bin")),
            PathBuf::from("/x/y.bin.fjpart")
        );
    }
}
