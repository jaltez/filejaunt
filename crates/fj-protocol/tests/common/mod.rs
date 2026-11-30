//! Shared test helpers: an in-memory loopback driver for `Session`.

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};

use fj_protocol::ErrorCode;
use fj_protocol::crypto::Dir;
use fj_protocol::frame::Frame;
use fj_protocol::session::{Action, Role, Session, SessionOpts};

pub const OFFER: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=filejaunt-test-offer\r\n";
pub const ANSWER: &str = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=filejaunt-test-answer\r\n";
/// SDPs of the resumed (epoch + 1) pairing.
pub const OFFER2: &str = "v=0\r\no=- 1 3 IN IP4 127.0.0.1\r\ns=filejaunt-test-offer-resumed\r\n";
pub const ANSWER2: &str = "v=0\r\no=- 2 4 IN IP4 127.0.0.1\r\ns=filejaunt-test-answer-resumed\r\n";

pub const SID: [u8; 16] = [9u8; 16];

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

/// Deterministic pseudo-random data (xorshift) so tests are reproducible.
pub fn prand(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x >> 24) as u8);
    }
    out
}

/// Frame type byte of a wire frame (the header travels in the clear).
pub fn frame_kind(wire: &[u8]) -> Option<u8> {
    wire.get(1).copied()
}

/// Plaintext payload length of a wire frame (the header's `length` field;
/// the ciphertext that follows the 12-byte header is 16 bytes longer).
pub fn payload_len(wire: &[u8]) -> usize {
    u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]) as usize
}

/// Encrypt `frame` with the epoch-0 key `from` holds for `dir`, so a test
/// can feed the peer arbitrary frames as if `from` had sent them.
pub fn craft_as(from: &Session, sid: &[u8; 16], dir: Dir, frame: &Frame, counter: u32) -> Vec<u8> {
    craft_as_epoch(from, sid, dir, 0, frame, counter)
}

/// Like `craft_as`, under the keys of `epoch` (a resumed pairing).
pub fn craft_as_epoch(
    from: &Session,
    sid: &[u8; 16],
    dir: Dir,
    epoch: u32,
    frame: &Frame,
    counter: u32,
) -> Vec<u8> {
    // `k_root_hex_for_test` IS K_root: feed it straight to the derivation
    let root = hex::decode(from.k_root_hex_for_test().expect("k_root")).expect("hex k_root");
    let root = fj_protocol::crypto::Key32::new(root.try_into().expect("32-byte k_root"));
    let key = fj_protocol::crypto::derive_dir_key(&root, sid, dir, epoch);
    let mut plain = Vec::new();
    frame.encode(&mut plain, counter);
    let mut header = [0u8; 12];
    header.copy_from_slice(&plain[..12]);
    let ct = fj_protocol::crypto::encrypt_frame(&key, epoch, dir, counter, &header, &plain[12..]);
    let mut wire = plain[..12].to_vec();
    wire.extend_from_slice(&ct);
    wire
}

/// An initiator -> responder frame of the paired `ini`.
pub fn craft_from_initiator(ini: &Session, sid: &[u8; 16], frame: &Frame, counter: u32) -> Vec<u8> {
    craft_as(ini, sid, Dir::InitiatorToResponder, frame, counter)
}

/// A responder -> initiator frame of the paired `rsp`.
pub fn craft_from_responder(rsp: &Session, sid: &[u8; 16], frame: &Frame, counter: u32) -> Vec<u8> {
    craft_as(rsp, sid, Dir::ResponderToInitiator, frame, counter)
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Progress {
        file: u16,
        done: u64,
        total: u64,
        wire_bytes: u64,
        resumed: bool,
    },
    FileDone {
        file: u16,
        verified: bool,
    },
    Receipt,
    Text(String),
    FilesAdded(usize),
    FileRemoved(u16),
    SessionDone,
    Fail {
        code: ErrorCode,
        msg: String,
    },
}

/// Frame filter deciding which frames are lost in flight (see `Loop::drop_fn`).
pub type DropFn = Box<dyn Fn(Role, &[u8]) -> bool>;

pub struct Loop {
    pub ini: Session,
    pub rsp: Session,
    ini_out: VecDeque<Vec<u8>>,
    rsp_out: VecDeque<Vec<u8>>,
    pub source: HashMap<u16, Vec<u8>>, // sender-side file contents
    pub written: HashMap<u16, Vec<Option<Vec<u8>>>>, // receiver chunk slots
    pub events_ini: Vec<Event>,
    pub events_rsp: Vec<Event>,
    pub receipts: Vec<fj_protocol::Receipt>,
    /// The session passphrase (a resume re-pairs with it).
    pub pass: String,
    /// Every frame handed to a session, in delivery order:
    /// (receiving role, wire bytes).
    pub tap: Vec<(Role, Vec<u8>)>,
    /// Frames for which this returns true are lost instead of delivered
    /// (`Role` = the session that was to receive them): models a link that
    /// dies with the frame in flight.
    pub drop_fn: Option<DropFn>,
    /// When false the receiver's `HashFeed` is parked in `pending_hash`
    /// instead of running: models a crash before the hash ran.
    pub auto_hash: bool,
    pub pending_hash: Vec<u16>,
}

impl Loop {
    /// Build a paired, channel-open pair of sessions with the given file
    /// contents (ids 0..n, all at the output root). Gzip off for
    /// determinism.
    pub fn new(files: &[(String, Vec<u8>)], private3: bool) -> Loop {
        Loop::new_mode(files, private3, false)
    }

    /// Like `new`, but marks the session as a live share when `live`.
    pub fn new_mode(files: &[(String, Vec<u8>)], private3: bool, live: bool) -> Loop {
        let placed: Vec<(String, String, Vec<u8>)> = files
            .iter()
            .map(|(name, data)| (name.clone(), String::new(), data.clone()))
            .collect();
        Loop::new_paths(&placed, private3, live)
    }

    /// Like `new_mode` with an explicit subdirectory `path` per file.
    pub fn new_paths(files: &[(String, String, Vec<u8>)], private3: bool, live: bool) -> Loop {
        let mut limiter = fj_protocol::pake::AttemptLimiter::new();
        let (mut ini, passphrase, blob1) = Session::initiator_new(SessionOpts {
            words: 6,
            private3,
            chunk_size: 16384,
            channels: 1,
            sid: Some(SID),
            offer_sdp: OFFER.to_string(),
            passphrase: None,
        })
        .expect("initiator");
        let (rsp, blob2, blob3, blob4) = if private3 {
            let (rsp, blob2) =
                Session::responder_join(&blob1, &passphrase, ANSWER, &mut limiter).expect("join");
            ini.initiator_accept(&blob2)
                .expect("accept (p3: keys only)");
            let blob3 = ini.initiator_private_blob3().expect("blob3");
            let (mut rsp, _blob4) = (rsp, String::new());
            let offer = rsp
                .responder_private_offer(&blob3, &mut limiter)
                .expect("offer decrypt");
            assert_eq!(offer, OFFER);
            // responder glue would create its answer now; we already know it
            let blob4 = rsp.responder_private_blob4(ANSWER).expect("blob4");
            ini.initiator_private_final(&blob4).expect("final");
            (rsp, blob2, blob3, blob4)
        } else {
            let (rsp, blob2) =
                Session::responder_join(&blob1, &passphrase, ANSWER, &mut limiter).expect("join");
            ini.initiator_accept(&blob2).expect("accept");
            (rsp, blob2, String::new(), String::new())
        };
        let _ = (blob2, blob3, blob4);

        // files
        let specs: Vec<fj_protocol::manifest::FileSpec> = files
            .iter()
            .map(|(name, path, data)| fj_protocol::manifest::FileSpec {
                name: name.clone(),
                path: path.clone(),
                size: data.len() as u64,
                sha256: sha256_hex(data),
                gzip: false,
                supersedes: None,
            })
            .collect();
        if live {
            ini.set_files_live(&specs, true).expect("set_files_live");
        } else {
            ini.set_files(&specs).expect("set_files");
        }
        let mut source = HashMap::new();
        for (i, (_, _, data)) in files.iter().enumerate() {
            source.insert(i as u16, data.clone());
        }

        let mut l = Loop {
            ini_out: Default::default(),
            rsp_out: Default::default(),
            ini,
            rsp,
            source,
            written: HashMap::new(),
            events_ini: vec![],
            events_rsp: vec![],
            receipts: vec![],
            pass: passphrase,
            tap: vec![],
            drop_fn: None,
            auto_hash: true,
            pending_hash: vec![],
        };
        l.open_channels();
        l
    }

    /// Call `on_channel_open` on both sessions (fresh pair or resume).
    pub fn open_channels(&mut self) {
        let a = self.ini.on_channel_open();
        let b = self.rsp.on_channel_open();
        self.apply(Role::Initiator, a);
        self.apply(Role::Responder, b);
    }

    /// Both sides restore from their current snapshots and re-pair
    /// (epoch + 1), then open the channel.
    pub fn resume(&mut self) {
        let snap_i = self.ini.snapshot();
        let snap_r = self.rsp.snapshot();
        self.restore_resume(&snap_i, &snap_r);
    }

    /// Like `resume`, from explicit snapshots (tests take them at
    /// different moments on each side). Receiver disk (`written`) and
    /// sender sources survive, as they would on real disks.
    pub fn restore_resume(&mut self, snap_i: &str, snap_r: &str) {
        let mut limiter = fj_protocol::pake::AttemptLimiter::new();
        let mut ini = Session::restore(snap_i).expect("restore initiator");
        let mut rsp = Session::restore(snap_r).expect("restore responder");
        let blob1 = ini
            .resume_initiator(&self.pass, OFFER2)
            .expect("resume_initiator");
        let blob2 = rsp
            .resume_responder(&blob1, &self.pass, ANSWER2, &mut limiter)
            .expect("resume_responder");
        ini.initiator_accept(&blob2).expect("accept");
        self.ini = ini;
        self.rsp = rsp;
        self.ini_out.clear();
        self.rsp_out.clear();
        self.pending_hash.clear();
        self.open_channels();
    }

    /// Forget recorded events and delivered frames (receipts are kept).
    pub fn clear_events(&mut self) {
        self.events_ini.clear();
        self.events_rsp.clear();
        self.tap.clear();
    }

    /// Frames of frame type `kind` delivered to `to` so far.
    pub fn count_sent(&self, to: Role, kind: u8) -> usize {
        self.tap
            .iter()
            .filter(|(role, w)| *role == to && frame_kind(w) == Some(kind))
            .count()
    }

    /// CHUNK frames delivered to the receiver for `file` so far.
    pub fn count_chunks_sent(&self, file: u16) -> usize {
        self.tap
            .iter()
            .filter(|(role, w)| {
                *role == Role::Responder
                    && frame_kind(w) == Some(fj_protocol::FrameType::Chunk as u8)
                    && u16::from_le_bytes([w[2], w[3]]) == file
            })
            .count()
    }

    /// Replace both sessions (a pair re-paired outside the loop) and forget
    /// everything queued for the previous ones.
    pub fn install(&mut self, ini: Session, rsp: Session) {
        self.ini = ini;
        self.rsp = rsp;
        self.ini_out.clear();
        self.rsp_out.clear();
        self.pending_hash.clear();
    }

    /// Frames still queued in both directions.
    pub fn queued(&self) -> usize {
        self.ini_out.len() + self.rsp_out.len()
    }

    pub fn apply(&mut self, role: Role, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Send(bytes) => match role {
                    Role::Initiator => self.ini_out.push_back(bytes),
                    Role::Responder => self.rsp_out.push_back(bytes),
                },
                Action::SaveState => {}
                Action::SaveChunk { file, index, data } => {
                    let slots = self.written.entry(file).or_default();
                    if slots.len() <= index as usize {
                        slots.resize(index as usize + 1, None);
                    }
                    slots[index as usize] = Some(data);
                }
                Action::HashFeed { .. } => {
                    // handled by run_receiver_hash() before apply()
                }
                Action::Progress {
                    file,
                    done,
                    total,
                    wire_bytes,
                    resumed,
                } => {
                    self.events(
                        role,
                        Event::Progress {
                            file,
                            done,
                            total,
                            wire_bytes,
                            resumed,
                        },
                    );
                }
                Action::FileDone { file, verified, .. } => {
                    self.events(role, Event::FileDone { file, verified });
                }
                Action::EmitText(t) => self.events(role, Event::Text(t)),
                Action::Receipt(r) => {
                    self.receipts.push(r);
                    self.events(role, Event::Receipt);
                }
                Action::SessionDone => self.events(role, Event::SessionDone),
                Action::FilesAdded(files) => {
                    self.events(role, Event::FilesAdded(files.len()));
                }
                Action::FileRemoved { file } => self.events(role, Event::FileRemoved(file)),
                Action::Fail { code, msg } => self.events(role, Event::Fail { code, msg }),
            }
        }
    }

    fn events(&mut self, role: Role, e: Event) {
        match role {
            Role::Initiator => self.events_ini.push(e),
            Role::Responder => self.events_rsp.push(e),
        }
    }

    /// Hand one wire frame to the session `to` (unless `drop_fn` loses
    /// it). The receiver's actions are applied in order, so a `HashFeed`
    /// runs (and whatever it sends is queued) exactly where the glue
    /// would run it.
    pub fn deliver(&mut self, to: Role, wire: &[u8]) {
        if let Some(drop) = &self.drop_fn
            && drop(to, wire)
        {
            return;
        }
        self.tap.push((to, wire.to_vec()));
        let fail = |e: fj_protocol::Error| Event::Fail {
            code: e.code(),
            msg: e.msg().to_string(),
        };
        match to {
            Role::Responder => match self.rsp.on_frame(wire) {
                Ok(actions) => {
                    for a in actions {
                        if matches!(a, Action::HashFeed { .. }) {
                            self.run_receiver_hash(std::slice::from_ref(&a));
                        } else {
                            self.apply(Role::Responder, vec![a]);
                        }
                    }
                }
                Err(e) => self.events_rsp.push(fail(e)),
            },
            Role::Initiator => match self.ini.on_frame(wire) {
                Ok(actions) => self.apply(Role::Initiator, actions),
                Err(e) => self.events_ini.push(fail(e)),
            },
        }
    }

    /// Deliver every queued frame in both directions. Returns how many
    /// frames were handed over (dropped frames count).
    fn drain(&mut self) -> usize {
        let mut moved = 0;
        while let Some(w) = self.ini_out.pop_front() {
            moved += 1;
            self.deliver(Role::Responder, &w);
        }
        while let Some(w) = self.rsp_out.pop_front() {
            moved += 1;
            self.deliver(Role::Initiator, &w);
        }
        moved
    }

    /// Deliver all queued frames in both directions; sender keeps pushing
    /// chunks whenever it can. Runs until quiescent.
    pub fn pump(&mut self) {
        loop {
            let moved = self.drain();
            let pushed = self.drive_sender();
            if moved == 0 && pushed == 0 {
                break;
            }
        }
    }

    pub fn run_receiver_hash(&mut self, actions: &[Action]) {
        for a in actions {
            if let Action::HashFeed { file } = a {
                if self.auto_hash {
                    self.hash_file(*file);
                } else {
                    self.pending_hash.push(*file);
                }
            }
        }
    }

    /// Re-read the receiver's stored bytes for `file` and feed the hash.
    pub fn hash_file(&mut self, file: u16) {
        let slots = self.written.get(&file).cloned().unwrap_or_default();
        let mut buf = Vec::new();
        for s in slots.iter().flatten() {
            buf.extend_from_slice(s);
        }
        let more = self.rsp.hash_feed(file, &buf).expect("hash_feed ok");
        self.apply(Role::Responder, more);
    }

    /// Run every hash parked by `auto_hash = false`.
    pub fn run_pending_hash(&mut self) {
        for file in std::mem::take(&mut self.pending_hash) {
            self.hash_file(file);
        }
    }

    /// Push at most one batch of pending chunks (all files, one chunk each
    /// round) so tests can stop mid-transfer.
    pub fn drive_sender(&mut self) -> usize {
        let ids = self.ini.file_ids();
        let mut pushed = 0usize;
        for id in ids {
            while let Some((index, len)) = self.ini.next_send_chunk(id) {
                let src = self.source[&id].clone();
                let start = (index * 16384) as usize;
                let end = start + len as usize;
                let bytes = src[start..end].to_vec();
                let (wire, actions) = self.ini.push_chunk_data(id, index, &bytes).expect("push");
                self.ini_out.push_back(wire);
                self.apply(Role::Initiator, actions);
                pushed += 1;
                if pushed >= 8 {
                    return pushed;
                }
            }
        }
        pushed
    }

    /// Push exactly `n` chunks total (for mid-transfer interruption tests).
    pub fn push_n_chunks(&mut self, n: usize) {
        let mut done = 0;
        self.drain();
        while done < n {
            let ids = self.ini.file_ids();
            let before = done;
            for id in ids {
                if done >= n {
                    break;
                }
                if let Some((index, len)) = self.ini.next_send_chunk(id) {
                    let src = self.source[&id].clone();
                    let start = (index * 16384) as usize;
                    let bytes = src[start..start + len as usize].to_vec();
                    let (wire, actions) =
                        self.ini.push_chunk_data(id, index, &bytes).expect("push");
                    self.ini_out.push_back(wire);
                    self.apply(Role::Initiator, actions);
                    done += 1;
                }
            }
            // deliver what we queued so the receiver advances
            self.drain();
            if done == before {
                break;
            }
        }
    }

    /// Register the byte source for a live-share appended file id.
    pub fn add_file_source(&mut self, id: u16, data: Vec<u8>) {
        self.source.insert(id, data);
    }

    pub fn received_file(&self, file: u16) -> Vec<u8> {
        let mut out = Vec::new();
        for s in self.written.get(&file).into_iter().flatten().flatten() {
            out.extend_from_slice(s);
        }
        out
    }

    pub fn has_fail(&self, code: ErrorCode) -> bool {
        self.events_ini
            .iter()
            .chain(self.events_rsp.iter())
            .any(|e| matches!(e, Event::Fail { code: c, .. } if *c == code))
    }
}

/// 1 MiB in exactly 64 chunks of 16384.
pub fn file_1mib() -> Vec<u8> {
    prand(0xF00D, 1 << 20)
}

/// 3 MiB (192 chunks).
pub fn file_3mib() -> Vec<u8> {
    prand(0xBEEF, 3 << 20)
}
