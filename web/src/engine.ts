// filejaunt engine: transport <-> WASM core <-> storage, with zero DOM access.
//
// This is the library surface other UIs build on. It owns the pairing state
// machine, the transfer pump, session persistence (IndexedDB snapshots) and
// receiver storage, and reports everything through `JauntEvents`. The bundled
// example (main.ts) is a minimal DOM adapter; filejaunt.com ships a richer one.
//
// Pairing (p2, default): sender creates the offer, then blob-1 (offer in
// clear); receiver answers, blob-2 carries the answer ENCRYPTED. The WASM
// facade does not expose the decrypted answer to JS, so the receiver appends
// its own clear answer below the blob (separator line "-----"); the HELO
// fingerprint (HMAC-SHA256 over offer+answer) still detects any SDP
// substitution, so this keeps p2's authentication guarantees.

import { E2E, Hasher, newFjCore, parsePairingCode, roomFromPassphrase, type FjCore, type FjActionJson } from './wasm';
import { Transport, doctorProbe, type DoctorResult, type IceConfig, type PathInfo } from './transport';
import { ReceiverStore, type FjDirHandle, type Sink } from './storage';
import type { Bytes } from './storage';
import { RelayChannel } from './relay';

const CHUNK = 16384;
const HASH_FEED_SLICE = 1 << 20;
/** `file` value meaning every file in PAUSE/RESUME/CANCEL (fj-protocol FILE_ALL). */
const FILE_ALL = 0xffff;
/** Private directories of finished sessions linger this long for downloads. */
const RETENTION_MS = 24 * 60 * 60 * 1000;
const SESSION_DIR = 'filejaunt-';

/** Receiver flow control, in bytes of frames the transport delivered but
 *  the pipeline has not processed yet: the peer is asked to stop above the
 *  high mark and may go on below the low one (256 and 64 chunks of 16 KiB).
 *  The browser keeps delivering whatever a slow disk or a consent prompt
 *  holds up, so this is the bound on the receiver's heap. */
const QUEUE_HIGH_BYTES = 256 * CHUNK;
const QUEUE_LOW_BYTES = 64 * CHUNK;
/** `paired` becomes `failed` when no data channel opened by then: without
 *  TURN a symmetric NAT or blocked UDP simply never connects. */
const CONNECT_TIMEOUT_MS = 60_000;
/** An unfinished session nobody resumed for this long is a leftover too. */
const INCOMPLETE_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

type Expect = 'none' | 'sender-blob2' | 'sender-blob4' | 'recv-blob1' | 'recv-blob3';
export type JauntState = 'idle' | 'pairing' | 'paired' | 'transferring' | 'done' | 'failed';
export type JauntRole = 'sender' | 'receiver';

/** One manifest file as the UI should render it. */
export interface FileView {
  id: number;
  name: string;
  /** Folder path ("photos/2024"); empty for top-level files. */
  path: string;
  size: number;
  progress: number; // 0..100
  wireBytes: number;
  sha256?: string;
  verified?: boolean;
  paused?: boolean;
  /** Live share: the sender removed this file; the receiver keeps its copy. */
  removed?: boolean;
  /** A picked folder is the destination: the file already sits on disk there. */
  onDisk?: boolean;
  sinkLabel?: string;
}

/** Everything the engine reports to its host UI. All callbacks are optional. */
export interface JauntEvents {
  log(line: string): void;
  step(text: string): void;
  state(state: JauntState): void;
  passphrase(text: string): void;
  /** Relay pairing: the one-line `fj-<room8>-<words>` code to hand to the peer. */
  pairingCode(code: string): void;
  /** Relay pairing: "XXXX XXXX" — must match on both screens, else the
   *  signaling channel is MITM'd. Paste mode never emits this. */
  checksum(sum: string): void;
  blobOut(blob: string): void;
  files(files: FileView[]): void;
  /** Live share: the peer appended files (entries carry `supersedes` when a
   *  previously synced file was replaced). */
  filesAdded?(entries: ManifestFileJson[]): void;
  text(text: string): void;
  path(info: PathInfo | null): void;
  download(name: string, blob: Blob): void;
  doctor(result: DoctorResult): void;
  /** New session state: the UI should clear its per-session views. */
  reset(): void;
  /** Folder mode: nothing is written into the picked directory before the
   *  host consents to each batch of targets. `collisions` would replace
   *  files already there; `hidden` have a dot-prefixed name or folder.
   *  Resolve false — or omit the hook — to refuse: the session fails
   *  without writing. Targets this session already wrote are never asked
   *  about again (live sync replaces them without a new prompt). */
  confirmReceive?(info: ReceiveInfo): Promise<boolean>;
}

/** What the host is asked to confirm before a write into a picked folder. */
export interface ReceiveInfo {
  files: number;
  totalBytes: number;
  collisions: string[];
  hidden: string[];
}

/** Minimal streaming player contract (media.ts StreamPlayer satisfies it). */
export interface JauntPlayer {
  considerHead(index: number, data: Bytes, size: number): void;
  push(index: number, data: Bytes): void;
  finish(): void;
  isActive(): boolean;
  /** Session teardown (reset, failure, destroy): release whatever the
   *  player holds (media.ts revokes its MediaSource object URL). */
  dispose?(): void;
}

export interface JauntOptions {
  events?: Partial<JauntEvents>;
  /** ICE servers for each new peer connection (defaults to none = LAN only). */
  getIce?: () => IceConfig;
  /** Signaling relay URL (wss://…) for one-line-code pairing; null/empty
   *  keeps the paste (blob) flow — the default. Self-hosted fj-relay only;
   *  the relay sees the room id and the blobs, never keys or the
   *  passphrase. The offer SDP rides in clear inside blob-1 unless
   *  `privatePairing` is set. */
  getRelay?: () => string | null;
  /** Streaming playback of a received mp4. Asked whenever the receiver
   *  holds a media file whose first chunk has not arrived yet and no
   *  player exists: when the manifest loads, on every later manifest
   *  refresh (live appends) and after each received frame until that first
   *  chunk is in. So a host may answer null now — the user has not opted
   *  in — and a player later, and the opt-in still works. Once the first
   *  chunk went by unobserved the engine stops asking: a player created
   *  then could never start (its head is gone) and the transfer simply
   *  goes on to the download. A player that fails never fails the
   *  transfer. */
  createPlayer?: () => JauntPlayer | null;
  /** How long `paired` may stay without an open data channel before the
   *  session fails (default 60 s). The first channel open cancels it. */
  connectTimeoutMs?: number;
}

export interface SendOptions {
  words?: number;
  privatePairing?: boolean;
  channels?: number;
  gzip?: 'auto' | 'on' | 'off';
  ice?: IceConfig;
  /** Live share: keep the session open after the files settle, allow
   *  appends and chat until either side leaves (needs a peer that
   *  advertises the capability; old peers fall back to one-shot). */
  live?: boolean;
}

/** A file with an explicit folder path, so several directory picks can
 *  share one session ("photos/2024/img.jpg"). Plain File objects keep
 *  their webkitRelativePath. */
export interface ShareEntry {
  file: File;
  path: string;
  /** Live edit: id of the sender-side record this file replaces (same
   *  name+path). The core retires the old id and the receiver drops it. */
  supersedes?: number;
}

export interface SenderStartResult {
  sid: string;
  passphrase: string;
  blob1: string;
}

interface FileRec {
  id: number;
  name: string;
  path: string;
  size: number;
  chunks: number;
  chunkSize: number;
  sha256?: string;
  verified?: boolean;
  progress: number;
  wireBytes: number;
  source?: File;
  sink?: Sink;
  sinkLabel?: string;
  paused?: boolean;
  /** Live share: removed on the sender (bytes are kept locally). */
  removed?: boolean;
  /** Receiver: chunk 0 arrived while no player was attached, so a streaming
   *  player created later could never start (its head is gone). */
  headGone?: boolean;
}

/** One manifest entry as JSON (mirrors the core's FileEntry). */
export interface ManifestFileJson {
  id: number;
  name: string;
  path: string;
  size: number;
  chunks: number;
  chunk_size: number;
  /** hex SHA-256 of the whole file, as announced by the sender. */
  sha256: string;
  supersedes?: number;
}

/** A folder whose changes the sender mirrors into a live session. */
interface WatchedRoot {
  /** First path component ("photos"). */
  name: string;
  /** File System Access root (Chromium); absent for input-picked roots. */
  handle?: FileSystemDirectoryHandle;
  /** Set when the page must re-request read permission (lost on reload). */
  needsGrant?: boolean;
  /** Baseline snapshot: subpath (after the root) -> file metadata. */
  files: Map<string, { file: File; mtime: number; size: number }>;
}

/** Mirrors the debug state exposed as `window.__fj` by the example app. */
export interface JauntHook {
  state: JauntState;
  lastActions: FjActionJson[];
  files: { name: string; sha256?: string; verified?: boolean; progress: number; wireBytes: number }[];
  resumedChunks: number;
  wireBytes: number;
  /** Receiver: bytes of frames the transport delivered and the pipeline
   *  has not processed yet (flow control acts above 4 MiB). */
  queuedBytes: number;
  path: string;
  sid: string;
  passphrase: string;
  /** Relay pairing: the one-line `fj-<room8>-<words>` code ('' in paste mode). */
  code: string;
  /** Relay pairing: "XXXX XXXX" verification checksum ('' until paired). */
  checksum: string;
  blob1: string;
  log: string[];
  receipts: unknown[];
  doctor: { klass: string; detail: string } | null;
}

// ---------------------------------------------------------------------------
// IndexedDB session snapshots (db "filejaunt", store "sessions", key sid)
// ---------------------------------------------------------------------------

function idb(): Promise<IDBDatabase> {
  const { promise, resolve, reject } = Promise.withResolvers<IDBDatabase>();
  const req = indexedDB.open('filejaunt', 1);
  req.onupgradeneeded = () => {
    if (!req.result.objectStoreNames.contains('sessions')) req.result.createObjectStore('sessions');
  };
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
  return promise;
}

async function idbPut(key: string, value: string): Promise<void> {
  const db = await idb();
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  const tx = db.transaction('sessions', 'readwrite');
  tx.objectStore('sessions').put(value, key);
  tx.oncomplete = () => resolve();
  tx.onerror = () => reject(tx.error);
  await promise;
  db.close();
}

async function idbGet(key: string): Promise<string | undefined> {
  const db = await idb();
  const { promise, resolve, reject } = Promise.withResolvers<string | undefined>();
  const tx = db.transaction('sessions', 'readonly');
  const req = tx.objectStore('sessions').get(key);
  req.onsuccess = () => resolve(req.result as string | undefined);
  req.onerror = () => reject(req.error);
  const out = await promise;
  db.close();
  return out;
}

async function idbDelete(key: string): Promise<void> {
  const db = await idb();
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  const tx = db.transaction('sessions', 'readwrite');
  tx.objectStore('sessions').delete(key);
  tx.oncomplete = () => resolve();
  tx.onerror = () => reject(tx.error);
  try {
    await promise;
  } finally {
    db.close();
  }
}

/** One stored session: the core snapshot plus what retention needs to know. */
interface SessionRecord {
  savedAt: number;
  /** Every file verified: only downloads may still depend on it. */
  completed: boolean;
  /** The session failed for good and its unverified bytes were dropped:
   *  `snapshot` is empty and a resume of the sid is refused. */
  failed?: boolean;
  snapshot: string;
}

/** Values written before the wrapper existed are bare core snapshots. */
function parseRecord(raw: string | undefined): SessionRecord | null {
  if (raw === undefined) return null;
  try {
    const v = JSON.parse(raw) as Partial<SessionRecord> | null;
    if (v && typeof v.snapshot === 'string') {
      return { savedAt: v.savedAt ?? 0, completed: v.completed === true, failed: v.failed === true, snapshot: v.snapshot };
    }
  } catch {
    /* not JSON: a snapshot the core will refuse to restore anyway */
  }
  return { savedAt: 0, completed: false, snapshot: raw };
}

// ---------------------------------------------------------------------------
// Envelope-1 inflation (browser side, needed for the clear offer + sid).
// Envelope = "FJ1." + base64url_nopad(gzip(JSON)). No fetch: blob streams +
// DecompressionStream only (CSP default-src 'none').
// ---------------------------------------------------------------------------

interface Envelope1 {
  v: number;
  sid: string;
  pake: string;
  sdp?: string;
  ep: number;
  mode: 'p2' | 'p3';
  ch?: number;
}

async function inflateBlob1(raw: string): Promise<Envelope1> {
  const text = raw.trim();
  // F12: mirror of MAX_BLOB_INPUT in fj-protocol — reject before any
  // base64/gzip work (memory-exhaustion guard)
  if (text.length > 512 * 1024) throw new Error('PROTO_MALFORMED: blob input too large');
  if (!text.startsWith('FJ1.')) throw new Error('PROTO_MALFORMED: not a filejaunt blob (missing FJ1. prefix)');
  let b64 = text.slice(4).replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  let bin: string;
  try {
    bin = atob(b64);
  } catch {
    throw new Error('PROTO_MALFORMED: bad base64 in blob');
  }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const DS: typeof DecompressionStream | undefined = globalThis.DecompressionStream;
  if (!DS) throw new Error('PROTO_MALFORMED: DecompressionStream unavailable');
  const stream = new Blob([bytes]).stream().pipeThrough(new DS('gzip'));
  let json: string;
  try {
    // hard cap mirrored from the core (64 KiB decompressed)
    const reader = stream.getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.length;
        if (total > 64 * 1024) {
          void reader.cancel();
          throw new Error('PROTO_MALFORMED: envelope decompressed exceeds 64 KiB');
        }
        parts.push(value);
      }
    }
    const merged = new Uint8Array(new ArrayBuffer(total));
    let o = 0;
    for (const p of parts) {
      merged.set(p, o);
      o += p.length;
    }
    json = new TextDecoder().decode(merged);
  } catch (e) {
    if (String(e).includes('PROTO_MALFORMED')) throw e;
    throw new Error('PROTO_MALFORMED: bad gzip in blob');
  }
  try {
    return JSON.parse(json) as Envelope1;
  } catch {
    throw new Error('PROTO_MALFORMED: bad JSON in blob');
  }
}

/** Structural check of an inflated envelope-1. The core validates what it
 *  reads; the engine reads `sid`, `ep`, `ch`, `sdp` and `mode` first, so
 *  none of them may be missing or of another type (a JSON `null` included). */
function validEnvelope1(v: unknown): v is Envelope1 {
  if (!v || typeof v !== 'object') return false;
  const e = v as Record<string, unknown>;
  return (
    typeof e.sid === 'string' &&
    typeof e.pake === 'string' &&
    (e.mode === 'p2' || e.mode === 'p3') &&
    typeof e.ep === 'number' &&
    Number.isInteger(e.ep) &&
    e.ep >= 0 &&
    e.ep <= 0xffffffff &&
    (e.sdp === undefined || typeof e.sdp === 'string') &&
    (e.ch === undefined || (typeof e.ch === 'number' && Number.isInteger(e.ch)))
  );
}

const NO_EVENTS: JauntEvents = {
  log: () => {},
  step: () => {},
  state: () => {},
  passphrase: () => {},
  pairingCode: () => {},
  checksum: () => {},
  blobOut: () => {},
  files: () => {},
  text: () => {},
  path: () => {},
  download: () => {},
  doctor: () => {},
  reset: () => {},
};

// ---------------------------------------------------------------------------
// Jaunt
// ---------------------------------------------------------------------------

export class Jaunt {
  /** Live state for debugging and e2e (the example assigns it to window.__fj). */
  readonly hook: JauntHook;

  private readonly events: JauntEvents;
  private readonly getIce: () => IceConfig;
  private readonly getRelay: (() => string | null) | undefined;
  private readonly createPlayer: (() => JauntPlayer | null) | undefined;

  private core: FjCore | null = null;
  private transport: Transport | null = null;
  private store: ReceiverStore | null = null;
  private player: JauntPlayer | null = null;
  private playerFileId: number | null = null;
  private pickedDir: FjDirHandle | null = null;
  private roleValue: JauntRole | null = null;
  private expect: Expect = 'none';
  private privatePairing = false;
  private passphrase = '';
  private channelCount = 1;
  private gzipMode: 'auto' | 'on' | 'off' = 'auto';
  private manifestLoaded = false;
  /** Per-file counters of a restored snapshot, for rows the resume does not replay. */
  private restored = new Map<number, { wireBytes: number }>();
  private chain: Promise<void> = Promise.resolve();
  private relayMode = false;
  private relay: RelayChannel | null = null;
  /** Pairing generation: bumped whenever the current pairing is superseded
   *  (new session, restart, failure, destroy). Every async pairing path
   *  captures it on entry and stops before touching state once it changed. */
  private gen = 0;
  /** One pairing at a time: send/process wait for the in-flight one. */
  private pairing: Promise<void> = Promise.resolve();
  /** Open receiver sinks still being closed (previous session's teardown). */
  private sinkChain: Promise<void> = Promise.resolve();
  /** Removal of a finished session's stored bytes; must settle before the
   *  same private directory can be created again. */
  private cleanup: Promise<void> = Promise.resolve();
  /** Download links still being created from this session's files. */
  private downloads: Promise<void> = Promise.resolve();
  /** Every file verified: nothing here is resumable anymore. */
  private sessionCompleted = false;
  /** the last session ended in fail(): its tombstone must outlive the discard */
  private lastFailed = false;
  /** The last sender start: a completed share restarted for a new receiver
   *  re-runs these with the same passphrase (same code/room, new sid). */
  private senderEntries: (File | ShareEntry)[] = [];
  private senderOpts: SendOptions = {};
  private senderSpecs: { name: string; path: string; size: number; sha256: string; gzip: boolean }[] = [];
  /** The last retired relay channel's departure (its room slot released). */
  private relayGone: Promise<void> = Promise.resolve();
  private pumpGen = 0;
  private badgeTimer = 0;
  private connectTimer: number | null = null;
  private readonly connectTimeoutMs: number;
  /** Receiver flow control: whether the peer is currently asked to stop
   *  (the queued bytes live in the hook, see QUEUE_HIGH_BYTES). */
  private flowPaused = false;
  /** A resumed session re-states its flow control once its manifest is
   *  back: the sender's pause state survived the drop. */
  private flowSyncPending = false;
  /** Folder mode: the receiver's open-time HELO, held until the host
   *  consented to the manifest — the sender streams only after our HELO. */
  private heldOpen: FjActionJson[] | null = null;
  private lastIce: IceConfig = { stunUrls: [] };
  private readonly recs: FileRec[] = [];
  /** Live folder sync (M4): watched roots and their polling loop. */
  private watched: WatchedRoot[] = [];
  private watchTimer: number | null = null;
  /** Serializes root scans (poll, manual re-scan, picks) to one flight. */
  private scanChain: Promise<void> = Promise.resolve();
  private readonly onVisibility = (): void => {
    if (typeof document !== 'undefined' && document.visibilityState === 'visible') void this.rescan();
  };
  private readonly onFocus = (): void => {
    if (this.isLive) void this.rescan();
  };

  private constructor(opts: JauntOptions) {
    this.events = { ...NO_EVENTS, ...opts.events };
    this.getIce = opts.getIce ?? (() => ({ stunUrls: [] }));
    this.getRelay = opts.getRelay;
    this.createPlayer = opts.createPlayer;
    const timeout = opts.connectTimeoutMs;
    this.connectTimeoutMs = typeof timeout === 'number' && timeout > 0 ? timeout : CONNECT_TIMEOUT_MS;
    this.hook = {
      state: 'idle',
      lastActions: [],
      files: [],
      resumedChunks: 0,
      wireBytes: 0,
      queuedBytes: 0,
      path: '',
      sid: '',
      passphrase: '',
      code: '',
      checksum: '',
      blob1: '',
      log: [],
      receipts: [],
      doctor: null,
    };
  }

  /** Create the engine and warm the WASM module. */
  static async create(opts: JauntOptions = {}): Promise<Jaunt> {
    const jaunt = new Jaunt(opts);
    void newFjCore(); // warm the WASM module
    void jaunt.sweep().catch((e) => jaunt.log(`sweep failed: ${e}`));
    return jaunt;
  }

  /** Current role (set by the UI before calling send/process). */
  get role(): JauntRole | null {
    return this.roleValue;
  }

  setRole(role: JauntRole): void {
    this.roleValue = role;
    this.expect = role === 'sender' ? 'none' : 'recv-blob1';
    this.log(`role: ${role}`);
  }

  /** Pick files (sender side) and start a new session. Entries may carry
   *  an explicit folder path so several directory picks share one session. */
  async send(entries: (File | ShareEntry)[], opts: SendOptions = {}): Promise<void> {
    this.roleValue = 'sender';
    await this.exclusive(() => this.startSender(entries, opts));
  }

  /** Feed the engine the blob pasted from the other side (state machine). */
  async process(blob: string, passphrase: string): Promise<void> {
    await this.exclusive(() => this.onProcess(blob.trim(), passphrase.trim(), false));
  }

  /** Relay pairing: paste the peer's one-line code (`fj-<room8>-<words>`,
   *  or a bare passphrase — the room is derived from it). The blobs cross
   *  through a self-hosted fj-relay room; nothing is pasted by hand. Needs
   *  JauntOptions.getRelay to return a URL, else it fails with a step hint. */
  async pair(code: string): Promise<void> {
    const url = this.getRelay?.() || null;
    if (!url) {
      this.events.step('no relay configured — pair by pasting blobs instead');
      this.log('relay pairing requested but getRelay() is empty');
      return;
    }
    // a new pairing attempt: whatever pairing was in flight is stale now
    this.gen++;
    this.retireRelay();
    const gen = this.gen;
    this.roleValue = 'receiver';
    this.expect = 'recv-blob1';
    if (!this.core) this.core = await newFjCore();
    if (gen !== this.gen) return;
    const parsed = await parsePairingCode(code);
    if (gen !== this.gen) return;
    const pass = parsed ? parsed.passphrase : code.trim();
    const room = parsed ? parsed.room : await roomFromPassphrase(pass);
    if (gen !== this.gen) return;
    this.relayMode = true;
    this.setState('pairing');
    await this.slotReleased();
    if (gen !== this.gen) return;
    let rc: RelayChannel;
    try {
      rc = await RelayChannel.connect(url, room);
    } catch (e) {
      if (gen === this.gen) this.fail(`relay connect failed: ${e}`);
      return;
    }
    if (gen !== this.gen) {
      rc.close();
      return;
    }
    this.relay = rc;
    // no onGone fail-fast (see senderRelayExchange): pending nextBlob
    // waits reject on their own; leaving after our reply is not an error
    this.log(`relay pairing: room ${room}`);
    // receiverJoin resets the session (bumping the generation) while this
    // exchange still owns the room: follow that bump instead of unwinding
    let cur = this.gen;
    try {
      this.events.step('waiting for the sender…');
      const blob1 = await rc.nextBlob();
      if (cur !== this.gen) return;
      const blob2 = await this.onProcess(blob1, pass, true);
      cur = this.gen;
      if (blob2) rc.send(blob2);
      if ((this.expect as Expect) === 'recv-blob3') {
        const blob3 = await rc.nextBlob();
        if (cur !== this.gen) return;
        const blob4 = await this.onProcess(blob3, '', false);
        if (blob4 && cur === this.gen) rc.send(blob4);
      }
    } catch (e) {
      if (cur === this.gen && this.hook.state !== 'failed') this.fail(`relay exchange failed: ${e}`);
    } finally {
      // grace close: give the sender time to consume our reply before the
      // room broadcasts peer-left (it raced applyAnswer behind proxies); a
      // channel someone else retired meanwhile is already closing
      if (this.relay === rc) {
        this.relayGone = graceClose(rc);
        this.relay = null;
      }
    }
  }

  /** Re-pair the same session with a receiver after a drop (same passphrase). */
  async restart(): Promise<void> {
    // A completed share has nothing to resume: a new receiver would wait for
    // bytes the sender already counts as done. Start a fresh session with the
    // same passphrase instead (same code and room, new sid).
    // only a share that delivered everything restarts fresh: a failed or
    // running transfer keeps resuming (its remaining acks are still useful)
    const settled = this.recs.length > 0 && this.recs.every((r) => r.verified);
    if (this.senderEntries.length && (settled || (this.sessionCompleted && !this.lastFailed))) {
      await this.exclusive(() => this.startSender(this.senderEntries, this.senderOpts, true));
      return;
    }
    await this.restartSender();
  }

  /** Send a text message over the open channel. Returns false if not paired. */
  async sendText(text: string): Promise<boolean> {
    if (!text || !this.core || !this.transport) return false;
    try {
      await this.transport.sendBackpressured(0, this.core.sendText(text));
      return true;
    } catch (e) {
      this.log(`text send failed: ${e}`);
      return false;
    }
  }

  /** True while this is a live share both sides keep open (chat and
   *  appends allowed until someone leaves). */
  get isLive(): boolean {
    return this.hook.state !== 'done' && this.hook.state !== 'failed' && (this.core?.isLive() ?? false);
  }

  /** Live share: add files to the running session. Hashes first, then
   *  hands the specs to the core, which emits the APPEND frame. An entry
   *  with `supersedes` replaces that record (same name+path). */
  async appendFiles(entries: (File | ShareEntry)[]): Promise<boolean> {
    const items = entries.map(normalizeEntry);
    if (!items.length || !this.core || !this.transport) return false;
    const specs: { name: string; path: string; size: number; sha256: string; gzip: boolean; supersedes?: number }[] = [];
    for (const { file, path, supersedes } of items) {
      const spec: { name: string; path: string; size: number; sha256: string; gzip: boolean; supersedes?: number } = {
        name: file.name,
        path,
        size: file.size,
        sha256: await this.sha256Hex(file),
        gzip: this.gzipMode === 'on',
      };
      if (supersedes !== undefined) spec.supersedes = supersedes;
      specs.push(spec);
    }
    try {
      // ids continue the manifest, not the local rec list (superseded
      // receiver records are dropped, so recs.length can lag) — read the
      // current ids BEFORE the core extends the manifest
      const ids = this.core.fileIds();
      const base = ids.length ? ids[ids.length - 1] + 1 : 0;
      this.core.appendFiles(JSON.stringify(specs));
      // flush APPEND before the pump can see the new ids: the pump only
      // plans records that exist, and those are created after this await
      await this.applyActions(this.take());
      specs.forEach((s, i) =>
        this.recs.push({
          id: base + i,
          name: s.name,
          path: s.path,
          size: s.size,
          chunks: Math.ceil(s.size / CHUNK),
          chunkSize: CHUNK,
          progress: 0,
          wireBytes: 0,
          source: items[i].file,
        }),
      );
      if (this.gzipMode === 'auto') {
        for (let i = 0; i < items.length; i++) {
          const f = items[i].file;
          const samples: Uint8Array[] = [];
          for (let c = 0; c < 4; c++) {
            const s = new Uint8Array(await f.slice(c * CHUNK, Math.min((c + 1) * CHUNK, f.size)).arrayBuffer());
            if (s.length) samples.push(s);
          }
          this.core.resolveGzipAuto(base + i, samples);
        }
      }
      this.emitFiles();
      this.log(`appended ${items.length} file(s)`);
      return true;
    } catch (e) {
      this.log(`append failed: ${e}`);
      this.events.step(String(e));
      return false;
    }
  }

  /** Live folder sync: mirror an FSA directory into the session. Reads the
   *  tree now, registers a watched root and returns the entries it staged
   *  (pre-start callers start the share with them; an active live session
   *  gets an APPEND/REMOVE diff directly). Re-picking the same directory
   *  (a fresh handle object) merges into the existing root; a different
   *  directory with the same base name is refused because both would share
   *  the same output folder. */
  async watchFolder(handle: FileSystemDirectoryHandle): Promise<ShareEntry[]> {
    if (this.freshPick() && (this.recs.length || this.watched.length)) this.clearStalePicks();
    let root = this.watched.find((r) => r.name === handle.name && r.handle === handle);
    if (!root) {
      for (const r of this.watched) {
        if (r.name !== handle.name || !r.handle) continue;
        if (await r.handle.isSameEntry(handle)) {
          root = r;
          r.handle = handle;
          break;
        }
      }
    }
    if (!root) {
      if (this.watched.some((r) => r.name === handle.name)) {
        this.events.step(`a different folder named ${handle.name} is already watched; rename one`);
        return [];
      }
      root = { name: handle.name, handle, files: new Map() };
      this.watched.push(root);
    }
    const watched = root;
    const entries = await this.enqueueScan(() => this.syncRoot(watched), []);
    if (this.hook.state === 'transferring') this.startWatchPolling();
    return entries;
  }

  /** Live folder sync for webkitdirectory inputs (Firefox/Safari fallback):
   *  group by first path component, register/refresh each root's baseline,
   *  and diff it against the session. Re-picking the folder is the manual
   *  sync step where FSA handles are unavailable. */
  async addFolderPick(files: File[]): Promise<ShareEntry[]> {
    if (this.freshPick() && (this.recs.length || this.watched.length)) this.clearStalePicks();
    interface PickedFile {
      file: File;
      mtime: number;
    }
    const groups = new Map<string, Map<string, PickedFile>>();
    for (const file of files) {
      const rel = (file.webkitRelativePath ?? '').replace(/^\/+/, '');
      const slash = rel.indexOf('/');
      if (slash < 0) continue; // not a directory pick: nothing to watch
      const rootName = rel.slice(0, slash);
      const sub = rel.slice(slash + 1);
      let group = groups.get(rootName);
      if (!group) groups.set(rootName, (group = new Map()));
      group.set(sub, { file, mtime: file.lastModified });
    }
    const entries: ShareEntry[] = [];
    for (const [rootName, group] of groups) {
      let root = this.watched.find((r) => r.name === rootName && !r.handle);
      if (!root) {
        root = { name: rootName, files: new Map() };
        this.watched.push(root);
      }
      const watched = root;
      const next = new Map<string, { file: File; mtime: number; size: number }>();
      for (const [sub, picked] of group) next.set(sub, { file: picked.file, mtime: picked.mtime, size: picked.file.size });
      entries.push(...(await this.enqueueScan(() => this.applyRootDiff(watched, next), [])));
    }
    return entries;
  }

  /** Live folder sync: re-read every FSA-backed root now (the manual
   *  Re-scan affordance; the ~3 s poll calls this while visible). */
  async rescan(): Promise<void> {
    await this.enqueueScan(async () => {
      for (const root of this.watched) {
        if (root.handle) await this.syncRoot(root);
      }
    }, undefined);
  }

  /** Re-request read access for a watched root (must run from a click:
   *  permission prompts need a user gesture). */
  async grantRoot(name: string): Promise<void> {
    const root = this.watched.find((r) => r.name === name && r.handle);
    if (!root?.handle) return;
    const h = root.handle;
    if (h.requestPermission) {
      const state = await h.requestPermission({ mode: 'read' });
      if (state !== 'granted') {
        this.events.step(`access to ${name} was not granted`);
        return;
      }
    }
    root.needsGrant = false;
    const watched = root;
    await this.enqueueScan(() => this.syncRoot(watched), []);
    this.events.step(`re-granted access to ${name}; watching again`);
  }

  /** Live share: leave cleanly (BYE to the peer, session ends). */
  endSession(): void {
    if (!this.core) return;
    try {
      this.core.endSession();
      void this.applyActions(this.take());
    } catch (e) {
      this.log(`end failed: ${e}`);
    }
  }

  async togglePause(id: number): Promise<void> {
    const rec = this.recById(id);
    if (!rec || !this.core) return;
    rec.paused = !rec.paused;
    if (rec.paused) this.core.pause(rec.id);
    else this.core.resume(rec.id);
    await this.applyActions(this.take());
    this.emitFiles();
  }

  async cancel(id: number): Promise<void> {
    const rec = this.recById(id);
    if (!rec || !this.core) return;
    this.core.cancel(rec.id);
    await this.applyActions(this.take());
    this.log(`cancelled ${rec.name}`);
    this.emitFiles();
  }

  /** Sync destination: files land in this folder tree as they cross. Takes
   *  effect immediately — files already streaming keep their open sinks,
   *  everything that arrives next (live appends included) opens in the new
   *  folder. */
  async setDir(dir: FjDirHandle | null): Promise<void> {
    this.pickedDir = dir;
    if (this.store && this.hook.sid) {
      this.store = await ReceiverStore.create(this.hook.sid, dir);
      this.log(
        dir
          ? `saving into ${dir.name}/ from now on; earlier arrivals keep their open files`
          : 'new arrivals go to this browser\'s private storage',
      );
    }
  }

  async diagnose(stunUrls: string[]): Promise<DoctorResult> {
    const result = await doctorProbe(stunUrls);
    this.hook.doctor = result;
    this.events.doctor(result);
    this.log(result.detail);
    return result;
  }

  async pathInfo(): Promise<PathInfo | null> {
    return this.transport ? this.transport.pathInfo() : null;
  }

  /** True when the current pairing runs over a signaling relay. */
  get isRelay(): boolean {
    return this.relayMode;
  }

  /** Close transport and timers, and drop this session's stored bytes and
   *  snapshot. The engine is unusable afterwards; a session that was still
   *  resumable no longer is. */
  destroy(): void {
    this.pumpGen++;
    this.gen++;
    this.clearConnectDeadline();
    this.stopBadgeLoop();
    this.stopWatchPolling();
    this.retireRelay();
    this.transport?.close();
    this.transport = null;
    this.takeHeldOpen();
    this.player?.dispose?.();
    this.player = null;
    // unverified bytes go with the session; discardSession drops the rest
    void this.closeSinks(true);
    void this.discardSession(this.store, this.hook.sid);
    // nothing of the session stays reachable: the core zeroizes its keys
    // on drop, and the pairing secrets and blobs leave the hook with it
    this.core = null;
    this.passphrase = '';
    this.recs.length = 0;
    this.senderEntries = [];
    this.senderSpecs = [];
    this.senderOpts = {};
    this.restored.clear();
    this.watched = [];
    this.pickedDir = null;
    this.store = null;
    this.heldOpen = null;
    this.flowPaused = false;
    this.flowSyncPending = false;
    const hook = this.hook;
    hook.sid = '';
    hook.passphrase = '';
    hook.code = '';
    hook.blob1 = '';
    hook.checksum = '';
    hook.files = [];
    hook.lastActions = [];
    hook.receipts = [];
    hook.wireBytes = 0;
    hook.resumedChunks = 0;
    hook.queuedBytes = 0;
  }

  // -- internals --------------------------------------------------------------

  private recById(id: number): FileRec | undefined {
    return this.recs.find((r) => r.id === id);
  }

  private setState(s: JauntState): void {
    this.hook.state = s;
    this.events.state(s);
    if (s === 'transferring') this.startWatchPolling();
    if (s === 'done' || s === 'failed') this.stopWatchPolling();
  }

  private log(line: string): void {
    this.hook.log.push(line);
    if (this.hook.log.length > 500) this.hook.log.splice(0, this.hook.log.length - 500);
    this.events.log(line);
  }

  private syncFilesHook(): void {
    this.hook.files = this.recs.map((r) => ({
      name: r.name,
      sha256: r.sha256,
      verified: r.verified,
      progress: r.progress,
      wireBytes: r.wireBytes,
    }));
    this.hook.wireBytes = this.recs.reduce((n, r) => n + r.wireBytes, 0);
  }

  private emitFiles(): void {
    this.syncFilesHook();
    this.events.files(
      this.recs.map((r) => ({
        id: r.id,
        name: r.name,
        path: r.path,
        size: r.size,
        progress: r.progress,
        wireBytes: r.wireBytes,
        sha256: r.sha256,
        verified: r.verified,
        paused: r.paused,
        removed: r.removed,
        onDisk: this.store?.mode === 'fsa' || undefined,
        sinkLabel: r.sinkLabel,
      })),
    );
  }

  private take(): FjActionJson[] {
    if (!this.core) return [];
    return this.core.takeActions() as FjActionJson[];
  }

  // -- live folder sync internals ---------------------------------------------

  /** Run `fn` after every previously queued scan: concurrent diffs of the
   *  same root would append the same files twice. */
  private enqueueScan<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
    const run = this.scanChain.then(fn, fn);
    this.scanChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run.catch((e) => {
      this.log(`scan failed: ${e}`);
      return fallback;
    });
  }

  /** No session owns records right now: picks stage a brand-new share. */
  private freshPick(): boolean {
    const s = this.hook.state;
    return s === 'idle' || s === 'done' || s === 'failed';
  }

  private clearStalePicks(): void {
    if (this.recs.length) {
      this.recs.length = 0;
      this.emitFiles();
    }
    for (const root of this.watched) root.files.clear();
  }

  /** True once HELO finished (core Active); guards the first live tick, when
   *  the wrapper already reports "transferring" but appends would fail. */
  private coreActive(): boolean {
    return this.core !== null && coreDebug(this.core).phase === 'active';
  }

  private startWatchPolling(): void {
    if (this.watchTimer !== null || typeof document === 'undefined') return;
    this.watchTimer = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState === 'visible' && this.isLive) {
        void this.rescan();
      }
    }, 3000);
    document.addEventListener('visibilitychange', this.onVisibility);
    if (typeof window !== 'undefined') window.addEventListener('focus', this.onFocus);
  }

  private stopWatchPolling(): void {
    if (this.watchTimer !== null) {
      clearInterval(this.watchTimer);
      this.watchTimer = null;
    }
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', this.onVisibility);
    if (typeof window !== 'undefined') window.removeEventListener('focus', this.onFocus);
  }

  /** Read a root and diff it against the session. The read is attempted
   *  unconditionally: a fresh picker grant must not depend on
   *  queryPermission's answer, which is not reliably 'granted' right after
   *  showDirectoryPicker. Lost access is detected from the read itself. */
  private async syncRoot(root: WatchedRoot): Promise<ShareEntry[]> {
    const handle = root.handle;
    if (!handle) return [];
    let next: Map<string, { file: File; mtime: number; size: number }>;
    try {
      next = await this.readHandleTree(handle);
    } catch (e) {
      if (await this.permissionLost(root)) return [];
      this.log(`scan ${root.name} failed: ${e}`);
      return [];
    }
    return this.applyRootDiff(root, next);
  }

  /** True when the read failed because FSA access was withdrawn (lost on
   *  reload or revoked): hint once so the chip's Re-grant can fix it. */
  private async permissionLost(root: WatchedRoot): Promise<boolean> {
    const handle = root.handle;
    if (!handle?.queryPermission) return false;
    const state = await handle.queryPermission({ mode: 'read' });
    if (state === 'granted') return false;
    if (!root.needsGrant) this.events.step(`re-grant access to ${root.name} to keep it syncing`);
    root.needsGrant = true;
    return true;
  }

  /** Recursive directory listing: subpath (after the root) -> file metadata. */
  private async readHandleTree(
    dir: FileSystemDirectoryHandle,
    prefix = '',
  ): Promise<Map<string, { file: File; mtime: number; size: number }>> {
    const out = new Map<string, { file: File; mtime: number; size: number }>();
    for await (const entry of dir.values()) {
      const sub = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.kind === 'directory') {
        for (const [k, v] of await this.readHandleTree(entry as FileSystemDirectoryHandle, sub)) out.set(k, v);
      } else {
        const file = await (entry as FileSystemFileHandle).getFile();
        out.set(sub, { file, mtime: file.lastModified, size: file.size });
      }
    }
    return out;
  }

  /** Diff one root against the live session and perform the wire actions:
   *  new subpath = append, missing subpath = REMOVE, changed metadata =
   *  append with `supersedes`. Failed removals (old peer, cancelled target)
   *  are logged and not retried so they cannot rebuild the same diff every
   *  poll; a rejected append is retried per entry so one unsyncable file
   *  cannot wedge the root. */
  private async applyRootDiff(
    root: WatchedRoot,
    next: Map<string, { file: File; mtime: number; size: number }>,
  ): Promise<ShareEntry[]> {
    const entries: ShareEntry[] = [];
    const removals: number[] = [];
    const live = this.hook.state === 'transferring' && !!this.transport && this.coreActive();
    for (const [sub, wf] of next) {
      // the newest record of a path owns it — live, or retired by a REMOVE
      const owner = this.recForRootPath(root.name, sub);
      const rec = owner?.removed ? undefined : owner;
      const old = root.files.get(sub);
      const changed = !!old && (old.size !== wf.size || old.mtime !== wf.mtime);
      if (!rec) {
        // pre-start: only files seen for the first time (or edited since
        // the last pick) are staged, so re-picking the same folder is a no-op
        if (live || !old || changed) {
          const entry: ShareEntry = { file: wf.file, path: shareDir(root.name, sub) };
          // a path that left the share and came back takes over its retired
          // id: the manifest refuses two live entries with the same name
          if (owner) entry.supersedes = owner.id;
          entries.push(entry);
        }
      } else if (changed) {
        entries.push({ file: wf.file, path: shareDir(root.name, sub), supersedes: rec.id });
      }
    }
    for (const sub of root.files.keys()) {
      if (next.has(sub)) continue;
      const rec = this.recForRootPath(root.name, sub);
      if (rec && !rec.removed) removals.push(rec.id);
    }
    if (live) {
      let removed = 0;
      for (const id of removals) {
        try {
          this.core!.removeFile(id);
          const rec = this.recById(id);
          if (rec) rec.removed = true;
          removed++;
        } catch (e) {
          this.log(`remove failed for ${root.name}: ${e}`);
        }
      }
      if (removed) {
        await this.applyActions(this.take());
        this.emitFiles();
        this.log(`${root.name}: removed ${removed} file(s) on the sender`);
      }
      if (entries.length) {
        if (!(await this.appendFiles(entries))) {
          // a cancelled supersede target or an invalid name rejects the
          // whole batch: retry alone so the other files still sync
          for (const entry of entries) {
            if (!(await this.appendFiles([entry]))) {
              this.log(`dropping unsyncable file ${entry.path}/${entry.file.name}`);
            }
          }
        }
        this.log(`${root.name}: synced ${entries.length} file(s)`);
      }
    }
    // Pre-start staging (no session yet) advances the baseline so a re-pick
    // only stages new/changed files. Once a session exists but is not live
    // (pairing), keep the old baseline: the entries were not applied, so a
    // later scan/re-pick must still see them. Live cycles always advance:
    // failures above were isolated/dropped on purpose.
    if (live || !this.core) root.files = next;
    return entries;
  }

  /** Newest record for a root-relative subpath: the one that owns the path
   *  (older same-path records were superseded). Removed when a REMOVE took
   *  it out of the share. */
  private recForRootPath(rootName: string, sub: string): FileRec | undefined {
    const slash = sub.lastIndexOf('/');
    const path = slash < 0 ? rootName : `${rootName}/${sub.slice(0, slash)}`;
    const name = slash < 0 ? sub : sub.slice(slash + 1);
    return this.recs.findLast((r) => r.path === path && r.name === name);
  }

  /** The session is over for good (protocol, storage, consent, peer): the
   *  unverified bytes go, and the snapshot must not outlive them — a resume
   *  of this sid is refused from here on. A lost link is the exception
   *  (`linkLost`): that session stays exactly as a page death leaves it. */
  private fail(msg: string): void {
    this.lastFailed = true;
    this.linkLost(msg, false, true);
    this.sessionCompleted = true;
    this.retireSnapshot();
  }

  /** Stand-in for the snapshot of a failed session: nothing in it to
   *  resume, and a later blob-1 for the sid learns why instead of starting
   *  half-way into files that could never verify. */
  private retireSnapshot(): void {
    const sid = this.store?.sid;
    if (!sid) return;
    const record: SessionRecord = { savedAt: Date.now(), completed: true, failed: true, snapshot: '' };
    void idbPut(sid, JSON.stringify(record)).catch((e) => this.log(`snapshot not replaced: ${e}`));
  }

  /** The link is gone, or never came up: the session fails, but what it
   *  received stays — the peer may re-pair with the same passphrase and
   *  resume. `hint`: surface the reason as the user's next step. */
  private linkLost(msg: string, hint: boolean, discard = false): void {
    this.clearConnectDeadline();
    this.stopBadgeLoop();
    this.setState('failed');
    this.pumpGen++;
    this.gen++;
    this.log(`error: ${msg}`);
    if (hint) this.events.step(msg);
    this.retireRelay();
    this.transport?.close();
    this.takeHeldOpen();
    this.player?.dispose?.();
    this.player = null;
    void this.closeSinks(discard);
  }

  /** Close the current relay channel right away; the next exchange into
   *  the room waits until its slot is released. */
  private retireRelay(): void {
    const rc = this.relay;
    if (!rc) return;
    this.relay = null;
    rc.close();
    this.relayGone = rc.closed;
  }

  /** Bounded wait for the last retired channel's departure. */
  private async slotReleased(): Promise<void> {
    const { promise, resolve } = Promise.withResolvers<void>();
    const timer = setTimeout(resolve, 2_000);
    try {
      await Promise.race([this.relayGone, promise]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** Pairing runs one at a time: a second send/process waits for the one
   *  in flight (hashing included). */
  private async exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.pairing.then(fn, fn);
    this.pairing = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /** Fail the session and tell the peer to stop (CANCEL all): a receiver
   *  that cannot store must not let the sender stream on. */
  private async abortPeer(msg: string): Promise<void> {
    const t = this.transport;
    if (t && this.core && t.isOpen()) {
      try {
        // folder mode may still hold our HELO (consent refused): it goes
        // first, so the CANCEL below reads as the refusal it is and not as
        // a frame before HELO
        for (const a of this.takeHeldOpen()) {
          if (a.t === 'send') t.sendAll(new Uint8Array((a.bytes as number[]) ?? []));
        }
        this.core.cancel(FILE_ALL);
        for (const a of this.take()) {
          if (a.t === 'send') await t.sendBackpressured(0, new Uint8Array((a.bytes as number[]) ?? []));
        }
      } catch {
        /* unreachable peer: the failure below stands on its own */
      }
    }
    this.fail(msg);
  }

  /** Open a receiver file's sink. Folder mode: a target this session has not
   *  written yet needs the host's consent first (refusal fails the session
   *  and throws). */
  private async openSink(rec: FileRec): Promise<Sink> {
    if (this.store?.mode === 'fsa' && !this.store.isWritten(rec) && !(await this.confirmReceive([rec]))) {
      throw new Error('receive refused');
    }
    const sink = await this.store!.sink(rec);
    rec.sinkLabel = sink.describe();
    return sink;
  }

  /** Folder mode: the host consents to every target this session has not
   *  written yet. No hook, or false, fails the session without a write.
   *  Returns false once the session was failed or superseded meanwhile. */
  private async confirmReceive(entries: { name: string; path: string; size: number }[]): Promise<boolean> {
    const store = this.store;
    if (!store || store.mode !== 'fsa') return true;
    const fresh = entries.filter((e) => !store.isWritten(e));
    if (!fresh.length) return true;
    const gen = this.gen;
    const hook = this.events.confirmReceive;
    const info: ReceiveInfo = {
      files: fresh.length,
      totalBytes: fresh.reduce((n, e) => n + e.size, 0),
      collisions: [],
      hidden: [],
    };
    try {
      const check = await store.inspect(fresh);
      info.collisions = check.collisions;
      info.hidden = check.hidden;
    } catch (e) {
      await this.abortPeer(`cannot inspect the destination folder: ${e}`);
      return false;
    }
    if (gen !== this.gen) return false;
    if (!hook) {
      await this.abortPeer('receive refused: writing into a picked folder needs a confirmReceive hook (the host must consent)');
      return false;
    }
    let ok: boolean;
    try {
      ok = (await hook(info)) === true;
    } catch (e) {
      await this.abortPeer(`receive refused: ${e}`);
      return false;
    }
    if (gen !== this.gen) return false;
    if (!ok) {
      const what = [
        info.collisions.length ? `would overwrite: ${info.collisions.join(', ')}` : '',
        info.hidden.length ? `hidden entries: ${info.hidden.join(', ')}` : '',
      ].filter(Boolean).join('; ');
      await this.abortPeer(`receive refused by the host: ${info.files} file(s) not written${what ? ` (${what})` : ''}`);
      return false;
    }
    store.markWritten(fresh);
    return true;
  }

  /** Private storage: fail before the first byte when the manifest cannot
   *  fit in what is left of the origin's quota (bytes a resumed session
   *  already holds are counted in the usage). Returns false once the
   *  session was failed or superseded meanwhile. */
  private async quotaOk(files: ManifestFileJson[]): Promise<boolean> {
    const gen = this.gen;
    let free: number | null = null;
    try {
      const est = await navigator.storage.estimate();
      if (typeof est.quota === 'number' && typeof est.usage === 'number') free = est.quota - est.usage;
    } catch {
      /* no estimate available here: the writes decide */
    }
    if (gen !== this.gen) return false;
    if (free === null || !this.core) return true;
    const need = files.reduce((n, f) => n + f.size, 0) - receivedBytes(this.core, files);
    if (free >= need) return true;
    await this.abortPeer(
      `STORAGE_QUOTA: not enough private storage: ${(need / (1 << 20)).toFixed(1)} MiB to receive, ${(free / (1 << 20)).toFixed(1)} MiB free`,
    );
    return false;
  }

  /** Commit every open sink so a snapshot never claims bytes that are not
   *  on disk. */
  private async flushSinks(): Promise<void> {
    await Promise.all(this.recs.flatMap((r) => (r.sink ? [r.sink.flush()] : [])));
  }

  /** Commit and release every open sink (teardown, best effort); the chain
   *  lets the next session wait for the closes of the previous one.
   *  `discard`: the session is over for good — the staged `.fjpart` of
   *  every file the hash did not verify is removed once its sink closed. */
  private closeSinks(discard = false): Promise<void> {
    // a second teardown (fail after a lost link) must not race the first:
    // removing a staging file while its writable is still closing fails
    const run = this.sinkChain.then(() =>
      Promise.all(
        this.recs.flatMap((r) => {
          const sink = r.sink;
          if (!sink) return [];
          const closed = sink.close().catch((e) => this.log(`close failed: ${e}`));
          return [
            discard && !r.verified
              ? closed.then(() => sink.discard()).catch((e) => this.log(`discard failed: ${e}`))
              : closed,
          ];
        }),
      ),
    );
    this.sinkChain = run.then(
      () => undefined,
      () => undefined,
    );
    return this.sinkChain;
  }

  /** Retention: drop a session's private directory and snapshot — once no
   *  download is being created and no sink is still closing. */
  private async discardSession(store: ReceiverStore | null, sid: string, keepRecord = false): Promise<void> {
    await Promise.all([this.downloads, this.sinkChain]);
    if (store) await store.remove();
    if (sid && !keepRecord) await idbDelete(sid).catch((e) => this.log(`snapshot not removed: ${e}`));
  }

  /** Retention sweep at start: a private directory that cannot be resumed
   *  anymore — no snapshot, or a session nobody resumed for a month — or
   *  whose session finished over a day ago is a leftover; only download
   *  links ever needed it. A directory without a record goes only once
   *  nothing in it changed for a month: a crash before the first save
   *  leaves exactly that, and recent bytes may still be resumable. */
  private async sweep(): Promise<void> {
    let root: FileSystemDirectoryHandle;
    try {
      root = await navigator.storage.getDirectory();
    } catch {
      return; // no private storage here: nothing to sweep
    }
    // list first, then remove: deleting while iterating a directory is unsafe
    const leftovers: string[] = [];
    for await (const entry of root.values()) {
      if (entry.kind === 'directory' && entry.name.startsWith(SESSION_DIR) && entry.name !== `${SESSION_DIR}${this.store?.sid}`) {
        leftovers.push(entry.name);
      }
    }
    const now = Date.now();
    for (const name of leftovers) {
      const sid = name.slice(SESSION_DIR.length);
      let record: SessionRecord | null;
      try {
        record = parseRecord(await idbGet(sid));
      } catch {
        continue; // cannot tell what it was: keep it
      }
      if (!record) {
        // no record: resumable data as long as it is recent
        const changed = await newestChange(root, name).catch(() => null);
        if (changed !== null && now - changed > INCOMPLETE_RETENTION_MS) {
          await root.removeEntry(name, { recursive: true }).catch(() => {});
        }
        continue;
      }
      // a record without a date predates the wrapper: its age is unknown
      if (record.savedAt <= 0) continue;
      const limit = record.completed ? RETENTION_MS : INCOMPLETE_RETENTION_MS;
      if (now - record.savedAt <= limit) continue;
      // the snapshot goes with its bytes: a resume must never find have-bits
      // for chunks that were deleted
      await root.removeEntry(name, { recursive: true }).catch(() => {});
      await idbDelete(sid).catch(() => {});
    }
  }

  private wireTransport(t: Transport): void {
    // callbacks from a transport that was since replaced are noise, not news
    t.onFrame = (bytes) => {
      if (this.transport === t) this.handleWire(bytes);
    };
    t.onFirstOpen = () => void this.onFirstOpen(t);
    t.onClosed = () => {
      // `paired` covers the whole ICE/DTLS establishment: a connection that
      // dies there is as final as one lost mid-transfer
      if (this.transport !== t || (this.hook.state !== 'transferring' && this.hook.state !== 'paired')) return;
      this.linkLost('connection lost', true);
    };
  }

  private startBadgeLoop(): void {
    this.stopBadgeLoop();
    const tick = async () => {
      if (!this.transport) return;
      const info = await this.transport.pathInfo();
      if (!info) return;
      this.hook.path = info.detail;
      this.events.path(info);
    };
    void tick();
    this.badgeTimer = setInterval(tick, 1000);
  }

  private stopBadgeLoop(): void {
    clearInterval(this.badgeTimer);
    this.badgeTimer = 0;
  }

  /** `paired` without an open data channel for this long will not connect
   *  (symmetric NAT, blocked UDP): fail with the hint instead of sitting on
   *  "connecting…" forever. The first channel open cancels it
   *  (onFirstOpen); so does a new pairing or teardown, so a deliberate
   *  reset never trips it. */
  private armConnectDeadline(): void {
    this.clearConnectDeadline();
    const gen = this.gen;
    this.connectTimer = setTimeout(() => {
      this.connectTimer = null;
      if (gen === this.gen && this.hook.state === 'paired') {
        this.linkLost('connection timed out — same network or TURN needed', true);
      }
    }, this.connectTimeoutMs);
  }

  private clearConnectDeadline(): void {
    if (this.connectTimer !== null) {
      clearTimeout(this.connectTimer);
      this.connectTimer = null;
    }
  }

  // -- actions ----------------------------------------------------------------

  private async applyActions(actions: FjActionJson[], announce = false): Promise<void> {
    const gen = this.gen;
    for (const a of actions) {
      // actions queued for a pairing that was since replaced (or that just
      // failed above) must not touch the live one
      if (gen !== this.gen) return;
      // metadata only: chunk data and chat text are the user's, not debug state
      const { bytes: _bytes, data: _data, text: _text, ...meta } = a;
      this.hook.lastActions.push(meta as FjActionJson);
      if (this.hook.lastActions.length > 50) this.hook.lastActions.splice(0, this.hook.lastActions.length - 50);
      switch (a.t) {
        case 'send': {
          const bytes = new Uint8Array((a.bytes as number[]) ?? []);
          if (!this.transport) break;
          if (announce) this.transport.sendAll(bytes);
          else await this.transport.sendBackpressured(0, bytes);
          break;
        }
        case 'saveChunk': {
          const id = a.file as number;
          const rec = this.recById(id);
          const data = new Uint8Array((a.data as number[]) ?? []);
          // a removed record keeps its bytes; late chunks for it are stale
          if (rec && !rec.removed) {
            try {
              const sink = (rec.sink ??= await this.openSink(rec));
              await sink.writeChunk(a.index as number, rec.chunkSize, data);
            } catch (e) {
              // bytes that did not land cannot be verified later: stop here
              // and now, before the peer sends more
              if (gen === this.gen) await this.abortPeer(`storage error writing ${rec.name}: ${e}`);
              return;
            }
            // a host that opted in while this write was pending still gets
            // the head: ask once more before deciding it went by unobserved
            this.ensurePlayer();
            if (this.player && rec.id === this.playerFileId) {
              this.player.considerHead(a.index as number, data, rec.size);
              this.player.push(a.index as number, data);
            } else if (a.index === 0) {
              // no player saw the head go by: one created later could never start
              rec.headGone = true;
            }
          }
          break;
        }
        case 'saveState': {
          if (this.core && this.hook.sid) {
            // the snapshot's have-bits must never run ahead of the disk: a
            // resumed session trusts them and the peer skips those chunks
            try {
              await this.flushSinks();
            } catch (e) {
              if (gen === this.gen) await this.abortPeer(`storage error committing received bytes: ${e}`);
              return;
            }
            // the session ended while the sinks flushed: a snapshot saved
            // now could outrun the teardown that drops its bytes
            if (gen !== this.gen) return;
            const record: SessionRecord = {
              savedAt: Date.now(),
              completed: this.recs.length > 0 && this.recs.every((r) => r.verified),
              snapshot: this.core.snapshot(),
            };
            // a snapshot that cannot be stored costs resume, not the transfer
            await idbPut(this.hook.sid, JSON.stringify(record)).catch((e) => this.log(`snapshot not saved: ${e}`));
          }
          break;
        }
        case 'progress': {
          const rec = this.recById(a.file as number);
          if (rec) {
            const total = (a.total as number) || rec.size || 1;
            rec.progress = Math.min(100, Math.floor(((a.done as number) / total) * 100));
            rec.wireBytes = (a.wireBytes as number) ?? rec.wireBytes;
            if (a.resumed) this.hook.resumedChunks++;
          }
          this.emitFiles();
          break;
        }
        case 'hashFeed': {
          try {
            await this.hashFeedFile(a.file as number);
          } catch (e) {
            if (gen === this.gen) await this.abortPeer(`storage error verifying ${this.recById(a.file as number)?.name ?? a.file}: ${e}`);
            return;
          }
          break;
        }
        case 'fileDone': {
          const rec = this.recById(a.file as number);
          if (rec) {
            rec.sha256 = a.sha256 as string;
            rec.verified = a.verified as boolean;
            rec.progress = 100;
            try {
              await rec.sink?.close();
              // the hash decided: only a verified file keeps — or takes — its
              // final name; anything else loses its staged bytes
              if (rec.verified) await rec.sink?.commit();
              else await rec.sink?.discard();
            } catch (e) {
              if (gen === this.gen) await this.abortPeer(`storage error committing ${rec.name}: ${e}`);
              return;
            }
            if (rec.verified) this.log(`file done: ${rec.name} sha256 ${rec.sha256} verified`);
            else this.log(`file done: ${rec.name} sha256 ${rec.sha256} NOT verified`);
            this.finalizeFile(rec);
          }
          this.emitFiles();
          break;
        }
        case 'receipt': {
          this.hook.receipts.push(a.receipt);
          this.log('receipt stored');
          break;
        }
        case 'filesAdded': {
          // live share: the peer appended files; create receiver records and
          // drop any record the entry supersedes (same name+path re-sent)
          const added = (a.files ?? []) as ManifestFileJson[];
          // folder mode: targets not yet written by this session need consent
          if (!(await this.confirmReceive(added))) return;
          for (const f of added) {
            if (f.supersedes !== undefined) {
              const idx = this.recs.findIndex((r) => r.id === f.supersedes);
              if (idx >= 0) {
                const old = this.recs[idx];
                try {
                  await old.sink?.close();
                } catch (e) {
                  if (gen === this.gen) await this.abortPeer(`storage error committing ${old.name}: ${e}`);
                  return;
                }
                this.recs.splice(idx, 1);
              }
            }
            if (this.recById(f.id)) continue;
            this.recs.push({
              id: f.id,
              name: f.name,
              path: f.path,
              size: f.size,
              chunks: f.chunks,
              chunkSize: f.chunk_size,
              progress: 0,
              wireBytes: 0,
            });
          }
          this.events.filesAdded?.(added);
          this.emitFiles();
          this.log(`peer appended ${added.length} file(s)`);
          // a pause in force covers the ids present when it arrived: the new
          // ones need it too, or the sender streams them right away
          if (this.flowPaused) await this.sendFlowControl(true);
          break;
        }
        case 'fileRemoved': {
          // live share: removed on the sender; the local copy is kept
          const rec = this.recById(a.file as number);
          if (rec) {
            rec.removed = true;
            try {
              await rec.sink?.close();
            } catch (e) {
              if (gen === this.gen) await this.abortPeer(`storage error committing ${rec.name}: ${e}`);
              return;
            }
            this.log(`peer removed ${rec.name}; kept locally`);
          }
          this.emitFiles();
          break;
        }
        case 'text': {
          this.events.text(a.text as string);
          this.log('text received');
          break;
        }
        case 'done': {
          this.sessionCompleted = true;
          this.lastFailed = false;
          // every file verified: nothing is left to resume, but the record is
          // kept (marked completed) so a later visit can sweep the files after
          // the retention window; deleting the record here made completed
          // sessions invisible to the sweep (and raced a reload's resume).
          if (this.core && this.hook.sid) {
            const record: SessionRecord = {
              savedAt: Date.now(),
              completed: true,
              snapshot: this.core.snapshot(),
            };
            await idbPut(this.hook.sid, JSON.stringify(record)).catch((e) =>
              this.log(`snapshot not saved: ${e}`),
            );
          }
          this.clearConnectDeadline();
          this.stopBadgeLoop();
          this.setState('done');
          this.pumpGen++;
          this.log('session complete');
          this.emitFiles();
          this.transport?.close();
          // every file settled: one still unverified (cancelled, cut off by
          // BYE) never completes — its staged bytes go
          void this.closeSinks(true);
          break;
        }
        case 'fail': {
          this.fail(`${a.code}: ${a.msg}`);
          return;
        }
      }
    }
  }

  private finalizeFile(rec: FileRec): void {
    if (this.player && rec.id === this.playerFileId) this.player.finish();
    if (rec.verified && rec.sink && this.store?.mode !== 'fsa') {
      // private storage (OPFS/memory) is origin-private: the download event
      // is the only way out. With a picked folder the file is already on
      // disk in place — no per-file hand-saving.
      const sink = rec.sink;
      const gen = this.gen;
      // created one after another: teardown waits for this chain before it
      // may delete the files the links stream from
      this.downloads = this.downloads
        .then(() => sink.downloadBlob())
        .then((blob) => {
          if (gen !== this.gen) return;
          this.events.download(rec.name, blob);
          this.log(`download ready: ${rec.name} (${rec.sinkLabel ?? 'memory'})`);
        })
        .catch((e) => this.log(`download failed: ${e}`));
    } else if (rec.sinkLabel) {
      this.log(`saved to ${rec.sinkLabel}`);
    }
  }

  private async hashFeedFile(id: number): Promise<void> {
    const rec = this.recById(id);
    if (!rec || !this.core) return;
    if (rec.size === 0 && !rec.sink && this.store) {
      // zero-chunk files never get saveChunk: create and truncate the target
      // (a superseded old version must not linger) before hashing it empty
      rec.sink = await this.openSink(rec);
      await rec.sink.writeChunk(0, rec.chunkSize || CHUNK, new Uint8Array(0));
    }
    const sink = rec.sink;
    if (!sink) return;
    await sink.close();
    if (rec.size === 0) {
      this.core.hashFeed(id, new Uint8Array(0));
      await this.applyActions(this.take());
      return;
    }
    // stream the re-read in bounded slices: multi-GB files never sit in RAM
    for (let o = 0; o < rec.size; o += HASH_FEED_SLICE) {
      const slice = await sink.readSlice(o, Math.min(HASH_FEED_SLICE, rec.size - o));
      this.core.hashFeed(id, slice);
      await this.applyActions(this.take());
    }
  }

  // -- frame pipeline ---------------------------------------------------------

  private handleWire(bytes: Uint8Array): void {
    const core = this.core;
    const gen = this.gen;
    // The browser keeps delivering messages whatever the pipeline is waiting
    // on (a slow write, a pending consent): bound what may pile up in memory
    // by asking the peer to stop at the high-water mark and to go on again
    // once drained to the low-water mark. Sent at once, outside the chain —
    // the link that is stuck may be the one holding it.
    this.hook.queuedBytes += bytes.length;
    if (this.roleValue === 'receiver' && !this.flowPaused && !this.heldOpen && this.hook.queuedBytes >= QUEUE_HIGH_BYTES) {
      void this.sendFlowControl(true);
    }
    this.chain = this.chain
      .catch((e) => {
        // one throwing link must not poison every later frame
        this.log(`frame pipeline error: ${e}`);
      })
      .then(async () => {
      // frames queued before a reset belong to the session that was replaced
      if (!core || this.core !== core || gen !== this.gen) return;
      this.hook.queuedBytes -= bytes.length;
      if (core.isFailed() || core.isDone()) return;
      try {
        core.onFrame(bytes);
      } catch (e) {
        this.fail(String(e));
        return;
      }
      try {
        await this.applyActions(this.take());
      } catch (e) {
        this.log(`action error: ${e}`);
      }
      await this.refreshManifest();
      if (this.flowPaused && this.hook.queuedBytes <= QUEUE_LOW_BYTES) await this.sendFlowControl(false);
    });
  }

  private async refreshManifest(): Promise<void> {
    if (!this.core || this.roleValue !== 'receiver') return;
    if (!this.manifestLoaded) {
      const raw = this.core.manifestJson();
      if (!raw) return;
      const m = JSON.parse(raw) as { sid: string; files: ManifestFileJson[] };
      if (this.store) {
        // before the first byte: a picked folder needs the host's consent for
        // every target, private storage needs room for the whole manifest
        const ok = this.store.mode === 'fsa' ? await this.confirmReceive(m.files) : await this.quotaOk(m.files);
        if (!ok) return;
      }
      this.manifestLoaded = true;
      this.hook.sid = m.sid;
      // A resumed session restores a manifest that still lists retired ids:
      // drop superseded entries (their replacement is the row) and mark
      // REMOVE-retired records as removed instead of showing them as pending.
      const debug = coreDebug(this.core);
      const retired = new Set<number>(
        Array.isArray(debug.retired) ? debug.retired.filter((x): x is number => typeof x === 'number') : [],
      );
      // files the core verified before a resume: it replays neither their
      // chunks nor their fileDone, so the rows are seeded from its state
      const done = new Set<number>();
      for (const c of debugFiles(this.core)) {
        if (c.fileDone) done.add(c.id);
      }
      const superseded = new Set<number>();
      for (const f of m.files) if (f.supersedes !== undefined) superseded.add(f.supersedes);
      for (const f of m.files) {
        if (superseded.has(f.id)) continue;
        this.recs.push({
          id: f.id,
          name: f.name,
          path: f.path,
          size: f.size,
          chunks: f.chunks,
          chunkSize: f.chunk_size,
          progress: done.has(f.id) ? 100 : 0,
          wireBytes: this.restored.get(f.id)?.wireBytes ?? 0,
          sha256: done.has(f.id) ? f.sha256 : undefined,
          verified: done.has(f.id) ? true : undefined,
          removed: retired.has(f.id) ? true : undefined,
        });
      }
      this.emitFiles();
      this.log(`manifest: ${m.files.length} file(s)`);
      // consent is in: our HELO may go (folder mode held it back), and a
      // resumed sender learns whether we are back-pressured before streaming
      await this.releaseHeldOpen();
      if (this.flowSyncPending) {
        this.flowSyncPending = false;
        await this.sendFlowControl(this.flowPaused);
      }
      // the download links of those files went with the page too
      for (const id of done) {
        const rec = this.recById(id);
        if (!rec || rec.removed || !this.store) continue;
        try {
          rec.sink ??= await this.openSink(rec);
          this.finalizeFile(rec);
        } catch (e) {
          this.log(`download link for ${rec.name} failed: ${e}`);
        }
      }
    }
    // the host may opt into playback only after pairing: keep asking while
    // a media file still has its head (JauntOptions.createPlayer)
    this.ensurePlayer();
  }

  /** Folder mode: the receiver's open-time HELO was held back until the
   *  host consented to the manifest (onFirstOpen); the sender streams only
   *  once it holds that HELO, so nothing crossed before consent. */
  private async releaseHeldOpen(): Promise<void> {
    if (!this.manifestLoaded) return;
    const held = this.takeHeldOpen();
    if (held.length) await this.applyActions(held, true);
  }

  private takeHeldOpen(): FjActionJson[] {
    const held = this.heldOpen ?? [];
    this.heldOpen = null;
    return held;
  }

  /** Ask the host for a streaming player while a media file still has its
   *  head and no player exists (JauntOptions.createPlayer). */
  private ensurePlayer(): void {
    if (this.player || !this.createPlayer) return;
    const video = this.recs.find((r) => r.name.toLowerCase().endsWith('.mp4') && !r.headGone && !r.removed && !r.verified);
    if (!video) return;
    this.player = this.createPlayer();
    this.playerFileId = this.player ? video.id : null;
  }

  /** Receiver flow control: ask the peer to stop (PAUSE) or go on (RESUME)
   *  for every file. Only the frame goes out: the core's snapshot action
   *  that follows needs sink flushes a stuck pipeline link may be holding. */
  private async sendFlowControl(paused: boolean): Promise<void> {
    const core = this.core;
    const t = this.transport;
    if (!core || !t || !t.isOpen()) return;
    this.flowPaused = paused;
    try {
      if (paused) core.pause(FILE_ALL);
      else core.resume(FILE_ALL);
      for (const a of this.take()) {
        if (a.t === 'send') await t.sendBackpressured(0, new Uint8Array((a.bytes as number[]) ?? []));
      }
    } catch (e) {
      this.log(`flow control failed: ${e}`);
    }
  }

  private async onFirstOpen(t: Transport): Promise<void> {
    if (this.transport !== t || !this.core) return;
    // a channel is up: the connection deadline did its job
    this.clearConnectDeadline();
    const gen = this.gen;
    await t.waitAllOpen();
    this.chain = this.chain
      .catch((e) => {
        // one throwing link must not poison every later frame
        this.log(`frame pipeline error: ${e}`);
      })
      .then(async () => {
      // the transport was replaced or torn down while its channels opened
      if (this.transport !== t || !this.core || gen !== this.gen) return;
      if (this.hook.state !== 'failed' && this.hook.state !== 'done') this.setState('transferring');
      let open: FjActionJson[];
      try {
        this.core.onChannelOpen();
        open = this.take();
      } catch (e) {
        this.fail(String(e));
        return;
      }
      if (this.roleValue === 'receiver' && this.store?.mode === 'fsa') {
        // The sender streams only once it holds our HELO: keep that frame
        // until the host consented to the manifest (refreshManifest
        // releases it), so nothing is written into the picked folder on a
        // refusal. Anything else the open produced goes out now.
        this.heldOpen = open.filter((a) => a.t === 'send');
        await this.applyActions(open.filter((a) => a.t !== 'send'));
        // the manifest may have been consented to before this link ran
        await this.releaseHeldOpen();
      } else {
        // HELO (+MANIFEST) go out on every channel so per-channel ordering
        // puts them ahead of chunks regardless of cross-channel arrival
        // order.
        await this.applyActions(open, true);
      }
      this.startBadgeLoop();
      if (this.roleValue === 'sender') void this.pump(++this.pumpGen);
    });
  }

  private async pump(gen: number): Promise<void> {
    const t = this.transport;
    if (!t || !this.core) return;
    for (;;) {
      if (gen !== this.pumpGen || this.core.isDone() || this.core.isFailed() || !t.isOpen()) return;
      const next = this.nextChunkPlan();
      if (!next) {
        // nothing ready yet: HELO may still be in flight, or everything is
        // sent and we are waiting for receipts/done
        const wait = Promise.withResolvers<void>();
        setTimeout(wait.resolve, 25);
        await wait.promise;
        continue;
      }
      const [id, index, len] = next;
      const rec = this.recById(id)!;
      let buf: Uint8Array<ArrayBuffer>;
      try {
        buf = new Uint8Array(await rec.source!.slice(index * CHUNK, index * CHUNK + len).arrayBuffer());
      } catch (e) {
        // the file changed or vanished underneath the send
        await this.abortPeer(`cannot read ${rec.name}: ${e}`);
        return;
      }
      if (gen !== this.pumpGen) return;
      // the plan can change while the slice is read (a rescan may REMOVE or
      // supersede this file, an ack may cover the chunk): never push for an
      // id that is no longer next
      if (this.core.nextSendChunk(id)?.[0] !== index) continue;
      let wire: Uint8Array<ArrayBuffer>;
      try {
        wire = this.core.pushChunkData(id, index, buf);
      } catch (e) {
        this.fail(String(e));
        return;
      }
      try {
        await t.sendBackpressured(index % this.channelCount, wire);
      } catch (e) {
        // the channel went away mid-send: the same link loss onClosed reports
        if (gen === this.pumpGen) this.linkLost(`send failed: ${e}`, false);
        return;
      }
      if (gen !== this.pumpGen) return;
      try {
        await this.applyActions(this.take());
      } catch (e) {
        this.log(`action error: ${e}`);
      }
    }
  }

  /** First pending (file, index, len) from the core's send plan, if any. */
  private nextChunkPlan(): [number, number, number] | null {
    if (!this.core) return null;
    for (const id of this.core.fileIds()) {
      const rec = this.recById(id);
      if (!rec?.source) continue;
      const next = this.core.nextSendChunk(id);
      if (next) return [id, Number(next[0]), Number(next[1])];
    }
    return null;
  }

  // -- sender setup -----------------------------------------------------------

  private async sha256Hex(file: File): Promise<string> {
    // incremental hashing: never materialize a whole multi-GB file in JS memory
    const h = new Hasher();
    const step = 4 << 20;
    for (let o = 0; o < file.size; o += step) {
      const buf = new Uint8Array(await file.slice(o, Math.min(o + step, file.size)).arrayBuffer());
      h.update(buf);
    }
    return h.finish();
  }

  /** Watched roots whose baseline overlaps the files being sent survive a
   *  new session: the pre-start pick registered them, and the live diff
   *  must compare against exactly those bytes afterwards. */
  private carryWatchedRoots(items: { file: File; path: string }[]): WatchedRoot[] {
    const sent = new Set(items.map(({ file, path }) => (path ? `${path}/${file.name}` : file.name)));
    return this.watched.filter((root) => {
      for (const sub of root.files.keys()) {
        if (sent.has(`${root.name}/${sub}`)) return true;
      }
      return false;
    });
  }

  /** Fresh session state: a second pairing in the same tab must not inherit
   *  the previous run's files, player, storage handles or pairing step.
   *  `keepRelay`: a relay exchange is driving this reset (receiverJoin) and
   *  still needs its room. */
  private resetSession(keepRelay: boolean): void {
    this.gen++;
    this.pumpGen++;
    // the deadline of the pairing being replaced must not fire into this one
    this.clearConnectDeadline();
    this.stopBadgeLoop();
    // a finished session's bytes only served downloads that go with the reset
    const finished = this.sessionCompleted;
    const failed = this.lastFailed;
    const store = this.store;
    const sid = this.hook.sid;
    this.sessionCompleted = false;
    this.lastFailed = false;
    void this.closeSinks();
    // a failed session keeps its tombstone: it is what refuses a resume
    // against bytes the failure discarded
    if (finished) this.cleanup = this.discardSession(store, sid, failed);
    if (!keepRelay) this.retireRelay();
    this.transport?.close();
    this.transport = null;
    this.player?.dispose?.();
    this.player = null;
    this.playerFileId = null;
    this.store = null;
    this.heldOpen = null;
    this.flowPaused = false;
    this.flowSyncPending = false;
    this.hook.queuedBytes = 0;
    this.manifestLoaded = false;
    this.expect = 'none';
    this.chain = Promise.resolve();
    this.recs.length = 0;
    this.stopWatchPolling();
    this.watched = [];
    this.hook.files = [];
    this.hook.resumedChunks = 0;
    this.restored = new Map();
    this.hook.wireBytes = 0;
    this.hook.path = '';
    this.hook.blob1 = '';
    this.hook.code = '';
    this.hook.checksum = '';
    this.hook.receipts = [];
    this.events.reset();
    this.events.blobOut('');
    this.emitFiles();
  }

  private async startSender(entries: (File | ShareEntry)[], opts: SendOptions, reuse = false): Promise<void> {
    const items = entries.map(normalizeEntry);
    if (!items.length) return;
    if (!reuse) {
      this.senderEntries = entries;
      this.senderOpts = opts;
    }
    const carriedRoots = this.carryWatchedRoots(items);
    this.resetSession(false);
    const gen = this.gen;
    this.setState('pairing');
    this.events.step('hashing files…');
    this.log(`sending ${items.length} file(s)`);
    this.privatePairing = !!opts.privatePairing;
    this.channelCount = Math.max(1, Math.min(4, opts.channels ?? 1));
    const words = Math.min(12, Math.max(4, opts.words ?? 6));
    this.gzipMode = opts.gzip ?? 'auto';
    const gzipMode = this.gzipMode;
    this.lastIce = opts.ice ?? this.getIce();

    // a snapshot restart reuses the hashes of the files it is re-offering
    // (same File objects, immutable); live folders may have changed on disk
    const specs: { name: string; path: string; size: number; sha256: string; gzip: boolean }[] = reuse && !this.senderOpts.live
      ? [...this.senderSpecs]
      : [];
    if (!specs.length) {
      for (const { file, path } of items) {
        // hashing can take minutes: a pairing started since then wins
        if (gen !== this.gen) return;
        specs.push({ name: file.name, path, size: file.size, sha256: await this.sha256Hex(file), gzip: gzipMode === 'on' });
      }
      if (gen !== this.gen) return;
      this.senderSpecs = specs;
    }

    this.events.step('gathering ICE candidates…');
    let t: Transport;
    try {
      t = await Transport.offerer(this.lastIce, this.channelCount);
    } catch (e) {
      if (gen === this.gen) this.fail(`cannot set up the connection: ${e}`);
      return;
    }
    if (gen !== this.gen) {
      t.close();
      return;
    }
    this.core = await newFjCore();
    if (gen !== this.gen) {
      t.close();
      return;
    }
    // wired before anything else can fail: a stale exit from here on leaves
    // no connection behind (resetSession/destroy close this.transport)
    this.transport = t;
    this.wireTransport(t);
    let started: SenderStartResult;
    try {
      started = (reuse
        ? this.core.senderRestart(this.passphrase!, this.privatePairing, t.offerSdp, this.channelCount)
        : this.core.senderStart(words, this.privatePairing, t.offerSdp, this.channelCount)) as SenderStartResult;
      this.core.setFilesLive(JSON.stringify(specs), opts.live === true);
    } catch (e) {
      this.fail(String(e));
      return;
    }
    this.passphrase = started.passphrase;
    this.hook.sid = started.sid;
    if (E2E) this.hook.passphrase = this.passphrase;
    this.hook.blob1 = started.blob1;
    this.recs.length = 0;
    specs.forEach((s, i) =>
      this.recs.push({
        id: i,
        name: s.name,
        path: s.path,
        size: s.size,
        chunks: Math.ceil(s.size / CHUNK),
        chunkSize: CHUNK,
        progress: 0,
        wireBytes: 0,
        source: items[i].file,
      }),
    );
    this.watched = carriedRoots;
    this.manifestLoaded = true;
    if (gzipMode === 'auto') {
      for (let i = 0; i < items.length; i++) {
        if (gen !== this.gen) return;
        const f = items[i].file;
        const samples: Uint8Array[] = [];
        for (let c = 0; c < 4; c++) {
          const s = new Uint8Array(await f.slice(c * CHUNK, Math.min((c + 1) * CHUNK, f.size)).arrayBuffer());
          if (s.length) samples.push(s);
        }
        if (gen !== this.gen) return;
        this.core.resolveGzipAuto(i, samples);
      }
    }
    this.emitFiles();
    this.events.passphrase(this.passphrase);
    const relayUrl = this.getRelay?.() || null;
    this.relayMode = !!relayUrl;
    if (relayUrl) {
      const room = await roomFromPassphrase(this.passphrase);
      if (gen !== this.gen) return;
      const code = `fj-${room}-${this.passphrase}`;
      // room + passphrase: debug state only where the e2e harness reads it
      this.hook.code = E2E ? code : '';
      this.events.pairingCode(code);
      this.events.step(
        reuse ? 'resend the one-line code; pairing finishes by itself' : 'send the one-line code; pairing finishes by itself',
      );
      this.expect = 'sender-blob2';
      this.log(`pairing ready (mode ${this.privatePairing ? 'p3' : 'p2'}, channels ${this.channelCount}, sid ${this.hook.sid}, relay room ${room})`);
      void this.senderRelayExchange(relayUrl, room);
      return;
    }
    this.hook.code = '';
    this.events.blobOut(started.blob1);
    this.events.step('paste blob-1 into the receiver, then paste its blob-2 here');
    this.expect = 'sender-blob2';
    this.log(`pairing ready (mode ${this.privatePairing ? 'p3' : 'p2'}, channels ${this.channelCount}, sid ${this.hook.sid}${reuse ? ', fresh session' : ''})`);
  }

  /** Relay pairing (sender side): exchange blob-1/2 (and 3/4 for p3) through
   *  the relay room instead of pasting. Runs on after send() resolves; the
   *  initiator speaks first, and only once the receiver joined the room. */
  private async senderRelayExchange(url: string, room: string): Promise<void> {
    const gen = this.gen;
    await this.slotReleased();
    if (gen !== this.gen) return;
    let rc: RelayChannel;
    try {
      rc = await RelayChannel.connect(url, room);
    } catch (e) {
      if (gen === this.gen) this.fail(`relay connect failed: ${e}`);
      return;
    }
    if (gen !== this.gen) {
      rc.close();
      return;
    }
    this.relay = rc;
    // no onGone fail-fast: RelayChannel.bye() already rejects any pending
    // waitPeer/nextBlob, so a REAL mid-exchange death still fails the
    // session — while the peer leaving after we hold everything must not
    // (the receiver closes the room as soon as it replied blob-2)
    try {
      this.events.step('waiting for the receiver…');
      await rc.waitPeer();
      if (gen !== this.gen) return;
      rc.send(this.hook.blob1);
      const blob2 = await rc.nextBlob();
      if (gen !== this.gen) return;
      const blob3 = await this.onProcess(blob2, '', false);
      if (gen !== this.gen) return;
      if (this.privatePairing) {
        if (!blob3) throw new Error('blob-3 missing after initiator accept');
        rc.send(blob3);
        const blob4 = await rc.nextBlob();
        if (gen !== this.gen) return;
        await this.onProcess(blob4, '', false);
      }
    } catch (e) {
      // a superseded exchange (restart, new session, teardown) is not a
      // failure of whatever pairing is live now
      if (gen === this.gen && this.hook.state !== 'failed') this.fail(`relay exchange failed: ${e}`);
    } finally {
      // grace close: the peer may still be digesting our last blob (its
      // peer-left broadcast used to race applyAnswer behind proxies); a
      // channel someone else retired meanwhile is already closing
      if (this.relay === rc) {
        this.relayGone = graceClose(rc);
        this.relay = null;
      }
    }
  }

  private async restartSender(): Promise<void> {
    if (!this.core || !this.passphrase) return;
    // a new offer: the previous pairing attempt (and its relay exchange) is stale
    this.gen++;
    this.pumpGen++;
    // the deadline of the pairing being replaced must not fire into this one
    this.clearConnectDeadline();
    this.stopBadgeLoop();
    const gen = this.gen;
    this.retireRelay();
    this.transport?.close();
    this.transport = null;
    this.setState('pairing');
    this.events.step('gathering ICE candidates…');
    let t: Transport;
    try {
      t = await Transport.offerer(this.lastIce, this.channelCount);
    } catch (e) {
      if (gen === this.gen) this.fail(`cannot set up the connection: ${e}`);
      return;
    }
    if (gen !== this.gen) {
      t.close();
      return;
    }
    let blob1: string;
    try {
      this.dropPeerPauses();
      blob1 = this.core.resumeInitiator(this.passphrase, t.offerSdp);
    } catch (e) {
      t.close();
      this.fail(`resume failed: ${e}`);
      return;
    }
    this.transport = t;
    this.wireTransport(t);
    this.hook.blob1 = blob1;
    if (this.relayMode) {
      const url = this.getRelay?.() || null;
      const room = url ? await roomFromPassphrase(this.passphrase) : null;
      if (gen !== this.gen) return;
      if (url && room) {
        const code = `fj-${room}-${this.passphrase}`;
        this.hook.code = E2E ? code : '';
        this.events.pairingCode(code);
        this.events.step('resend the one-line code; pairing finishes by itself');
        this.expect = 'sender-blob2';
        this.log('resume pairing: same room (same passphrase)');
        void this.senderRelayExchange(url, room);
        return;
      }
    }
    this.events.blobOut(blob1);
    this.events.step('paste the new blob-1 into the receiver, then paste its blob-2 here');
    this.expect = 'sender-blob2';
    this.log('resume pairing: new blob-1 ready (same passphrase)');
  }

  /** Before a re-pair: the receiver's flow-control pauses died with the
   *  link (its queue is gone), so only the user's own pauses may survive
   *  the epoch reset. The frames this emits reach nobody before a channel
   *  exists and are dropped; the reset below also restarts the counter. */
  private dropPeerPauses(): void {
    const core = this.core!;
    core.resume(FILE_ALL);
    for (const r of this.recs) if (r.paused) core.pause(r.id);
    this.take();
  }

  // -- receiver setup ---------------------------------------------------------

  /** Returns the outbound blob for the peer (blob-2), or null on failure.
   *  `keepRelay`: a relay exchange drove this join and still needs its room. */
  private async receiverJoin(blob1: string, pass: string, keepRelay: boolean): Promise<string | null> {
    this.resetSession(keepRelay);
    const gen = this.gen;
    this.setState('pairing');
    let env: Envelope1;
    let record: SessionRecord | null;
    try {
      env = await inflateBlob1(blob1);
      // every field read below must exist with its type: a JSON null or a
      // missing sid would throw past this guard and strand the pairing
      if (!validEnvelope1(env)) throw new Error('PROTO_MALFORMED: bad envelope-1');
      // F13: validate the sid BEFORE it keys any OPFS/IDB storage — a hostile
      // blob must not litter arbitrary names into the origin's storage
      if (!/^[0-9a-f]{32}$/.test(env.sid)) throw new Error('PROTO_MALFORMED: bad sid');
      record = parseRecord(await idbGet(env.sid));
    } catch (e) {
      if (gen === this.gen) this.fail(String(e));
      return null;
    }
    if (gen !== this.gen) return null;
    if (record?.failed) {
      if (env.ep > 0) {
        // its unverified bytes were dropped when it failed: a resume could
        // only end in files that never verify
        this.fail(`cannot resume session ${env.sid}: its last attempt failed — start a new session on the sender`);
        return null;
      }
      // a fresh pairing (a new attempt of the same session) starts over;
      // the refusal only protects a resume against bytes that are gone
      await idbDelete(env.sid).catch((e) => this.log(`failed session not cleared: ${e}`));
      record = null;
    }
    const snapshot = record?.snapshot;
    if (!this.core) this.core = await newFjCore();
    if (gen !== this.gen) return null;
    const resuming = snapshot !== undefined;
    if (resuming) {
      try {
        this.core.restore(snapshot!);
        this.restored = restoredStats(snapshot!);
        this.log(`restored session ${env.sid} (epoch +1 resume)`);
      } catch (e) {
        this.log(`snapshot restore failed: ${e}`);
        this.restored = new Map();
        this.core = await newFjCore();
        if (gen !== this.gen) return null;
        if (env.ep > 0) {
          // the sender resumes with what it holds acks for and skips the
          // rest; from zero here that can only end in a file that never
          // verifies. A fresh pairing (ep 0) simply starts over.
          this.fail(`cannot resume session ${env.sid}: its snapshot cannot be restored (${e})`);
          return null;
        }
      }
    }
    // the previous session's sinks are closed and, if it had finished, its
    // directory removed before this one writes anything
    await Promise.all([this.sinkChain, this.cleanup]);
    if (gen !== this.gen) return null;
    try {
      this.store = await ReceiverStore.create(env.sid, this.pickedDir);
    } catch (e) {
      if (gen === this.gen) this.fail(`cannot open the storage for session ${env.sid}: ${e}`);
      return null;
    }
    if (gen !== this.gen) return null;
    this.log(`storage: ${this.store.mode}${resuming ? ' (resumed session)' : ''}`);
    this.channelCount = env.ch && env.ch > 1 ? env.ch : 1;
    // the sender kept the flow-control pauses of the dropped link: state
    // ours again once its manifest is back
    this.flowSyncPending = resuming;

    if (env.mode === 'p3') {
      let blob2: string;
      try {
        blob2 = resuming ? this.core.resumeResponder(blob1, pass, '') : this.core.receiverJoin(blob1, pass, '');
      } catch (e) {
        this.fail(String(e));
        return null;
      }
      this.hook.sid = env.sid;
      if (E2E) this.hook.passphrase = pass;
      this.events.blobOut(blob2);
      this.events.step(
        this.relayMode ? 'private pairing: exchanging blobs via the relay…' : 'paste blob-2 into the sender, then paste its blob-3 here',
      );
      this.expect = 'recv-blob3';
      this.log('private pairing: blob-2 ready (PAKE only, no SDP in clear)');
      return blob2;
    }

    this.events.step('gathering ICE candidates…');
    let t: Transport;
    try {
      t = await Transport.answerer(this.getIce(), env.sdp ?? '', this.channelCount);
    } catch (e) {
      if (gen === this.gen) this.fail(`cannot set up the connection: ${e}`);
      return null;
    }
    if (gen !== this.gen) {
      t.close();
      return null;
    }
    let blob2: string;
    try {
      blob2 = resuming ? this.core.resumeResponder(blob1, pass, t.answerSdp) : this.core.receiverJoin(blob1, pass, t.answerSdp);
    } catch (e) {
      t.close();
      this.fail(String(e));
      return null;
    }
    if (gen !== this.gen) {
      t.close();
      return null;
    }
    this.transport = t;
    this.wireTransport(t);
    this.hook.sid = env.sid;
    if (E2E) this.hook.passphrase = pass;
    this.events.blobOut(blob2);
    this.events.step(
      this.relayMode ? 'pairing complete; connecting' : 'paste blob-2 into the sender; transfer starts when it connects',
    );
    this.expect = 'none';
    this.setState('paired');
    this.armConnectDeadline();
    this.emitChecksum();
    this.log(`joined session ${env.sid}${resuming ? ' (resume)' : ''}`);
    return blob2;
  }

  /** Returns the outbound blob for the peer (blob-4), or null on failure. */
  private async receiverBlob3(blob3: string): Promise<string | null> {
    if (!this.core) return null;
    const gen = this.gen;
    let offer: string;
    try {
      offer = this.core.responderPrivateOffer(blob3);
    } catch (e) {
      this.fail(String(e));
      return null;
    }
    this.events.step('gathering ICE candidates…');
    let t: Transport;
    try {
      t = await Transport.answerer(this.getIce(), offer, this.channelCount);
    } catch (e) {
      if (gen === this.gen) this.fail(`cannot set up the connection: ${e}`);
      return null;
    }
    if (gen !== this.gen) {
      t.close();
      return null;
    }
    let blob4: string;
    try {
      blob4 = this.core.responderPrivateBlob4(t.answerSdp);
    } catch (e) {
      t.close();
      this.fail(String(e));
      return null;
    }
    if (gen !== this.gen) {
      t.close();
      return null;
    }
    this.transport = t;
    this.wireTransport(t);
    this.events.blobOut(blob4);
    this.events.step(this.relayMode ? 'pairing complete; connecting' : 'paste blob-4 into the sender');
    this.expect = 'none';
    this.setState('paired');
    this.armConnectDeadline();
    this.emitChecksum();
    this.log('private pairing: blob-4 ready');
    return blob4;
  }

  // -- #process -----------------------------------------------------------------

  /** CRLF line endings and a final terminator (libwebrtc rejects a bare last line). */
  private normalizeSdp(sdp: string): string {
    const crlf = sdp.replace(/\r?\n/g, '\r\n');
    return crlf.endsWith('\r\n') ? crlf : `${crlf}\r\n`;
  }

  /** Drive one inbound blob through the pairing state machine. Returns the
   *  outbound blob it produced for the peer (blob-2/3/4), or null — the
   *  relay exchange sends that straight to the room instead of a paste.
   *  `keepRelay`: a relay exchange is driving this and still needs its room. */
  private async onProcess(blob: string, pass: string, keepRelay: boolean): Promise<string | null> {
    if (!blob) return null;
    if (this.roleValue === 'receiver' && this.expect === 'recv-blob1') {
      return this.receiverJoin(blob, pass, keepRelay);
    }
    if (this.roleValue === 'receiver' && this.expect === 'recv-blob3') {
      return this.receiverBlob3(blob);
    }
    if (this.roleValue === 'sender' && this.expect === 'sender-blob2' && this.core) {
      try {
        this.core.initiatorAccept(blob);
      } catch (e) {
        this.fail(String(e));
        return null;
      }
      if (this.privatePairing) {
        const blob3 = this.core.initiatorPrivateBlob3();
        this.events.blobOut(blob3);
        this.events.step(this.relayMode ? 'private pairing: exchanging blobs via the relay…' : 'paste blob-3 into the receiver, then paste its blob-4 here');
        this.expect = 'sender-blob4';
        this.log('private pairing: blob-3 ready');
        return blob3;
      }
      await this.senderFinishPairing();
      return null;
    }
    if (this.roleValue === 'sender' && this.expect === 'sender-blob4' && this.core) {
      try {
        this.core.initiatorPrivateFinal(blob);
      } catch (e) {
        this.fail(String(e));
        return null;
      }
      await this.senderFinishPairing();
    }
    return null;
  }

  private async senderFinishPairing(): Promise<void> {
    if (!this.core || !this.transport) return;
    const gen = this.gen;
    const answer = this.normalizeSdp(this.core.answerSdp());
    try {
      await this.transport.applyAnswer(answer);
    } catch (e) {
      this.fail(`bad answer SDP: ${e}`);
      return;
    }
    // the answer landed on a transport that was since replaced
    if (gen !== this.gen) return;
    this.expect = 'none';
    this.setState('paired');
    this.armConnectDeadline();
    this.emitChecksum();
    this.events.step('connecting…');
    this.log('pairing complete; connecting');
  }

  /** Relay pairing only: surface the "XXXX XXXX" checksum both peers must
   *  compare (a mismatch = MITM in the signaling path). */
  private emitChecksum(): void {
    if (!this.relayMode || !this.core) return;
    const sum = this.core.verifyChecksum();
    if (!sum) return;
    this.hook.checksum = sum;
    this.events.checksum(sum);
    this.log(`verification checksum: ${sum} — compare on both screens`);
  }
}

/** Newest modification time (ms) of anything below a private session
 *  directory; null when it holds no file at all — nothing to date it by. */
async function newestChange(root: FileSystemDirectoryHandle, name: string): Promise<number | null> {
  let newest: number | null = null;
  const walk = async (dir: FileSystemDirectoryHandle): Promise<void> => {
    for await (const entry of dir.values()) {
      if (entry.kind === 'directory') await walk(entry as FileSystemDirectoryHandle);
      else newest = Math.max(newest ?? 0, (await (entry as FileSystemFileHandle).getFile()).lastModified);
    }
  };
  await walk(await root.getDirectoryHandle(name));
  return newest;
}

/** Best-effort parse of `FjCore.debugJson()` (our own Rust output, still
 *  never trusted blindly): only the fields the engine reads are surfaced. */
function coreDebug(core: FjCore): { phase?: unknown; retired?: unknown; files?: unknown } {
  try {
    const value: unknown = JSON.parse(core.debugJson());
    if (!value || typeof value !== 'object') return {};
    const record = value as Record<string, unknown>;
    return { phase: record.phase, retired: record.retired, files: record.files };
  } catch {
    return {};
  }
}

/** Per-file counters of `FjCore.debugJson()`, validated: anything not shaped
 *  as expected is dropped rather than trusted. */
function debugFiles(core: FjCore): { id: number; have: number; fileDone: boolean }[] {
  const raw = coreDebug(core).files;
  if (!Array.isArray(raw)) return [];
  const out: { id: number; have: number; fileDone: boolean }[] = [];
  for (const c of raw as unknown[]) {
    if (!c || typeof c !== 'object' || !('id' in c) || typeof c.id !== 'number') continue;
    out.push({
      id: c.id,
      have: 'have' in c && typeof c.have === 'number' ? c.have : 0,
      fileDone: 'fileDone' in c && c.fileDone === true,
    });
  }
  return out;
}

/** Bytes a receiver already holds: the core's per-file chunk counters times
 *  the chunk size (a resume need not fit the whole manifest again). */
function receivedBytes(core: FjCore, files: ManifestFileJson[]): number {
  const counters = debugFiles(core);
  let bytes = 0;
  for (const f of files) bytes += (counters.find((c) => c.id === f.id)?.have ?? 0) * f.chunk_size;
  return bytes;
}

/** Per-file receiver counters a restored snapshot carries (best effort: a
 *  snapshot we cannot read leaves every row at zero). */
function restoredStats(snapshot: string): Map<number, { wireBytes: number }> {
  const out = new Map<number, { wireBytes: number }>();
  let parsed: unknown;
  try {
    parsed = JSON.parse(snapshot);
  } catch {
    return out;
  }
  if (!parsed || typeof parsed !== 'object' || !('files' in parsed) || !Array.isArray(parsed.files)) return out;
  for (const f of parsed.files as unknown[]) {
    if (!f || typeof f !== 'object' || !('id' in f) || typeof f.id !== 'number') continue;
    if (!('wire_bytes' in f) || typeof f.wire_bytes !== 'number') continue;
    out.set(f.id, { wireBytes: f.wire_bytes });
  }
  return out;
}

/** Close a relay channel once the peer had time to consume our last blob;
 *  resolves when it has left the room. */
function graceClose(rc: RelayChannel): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(() => {
    rc.close();
    void rc.closed.then(resolve, resolve);
  }, 750);
  return promise;
}

/** File or {file, path} entry to its (file, folder-path) pair. */
function normalizeEntry(e: File | ShareEntry): { file: File; path: string; supersedes?: number } {
  if ('file' in e) return { file: e.file, path: e.path.replace(/^\/+|\/+$/g, ''), supersedes: e.supersedes };
  const parts = (e.webkitRelativePath ?? '').split('/').filter(Boolean);
  parts.pop(); // last component is the name itself
  return { file: e, path: parts.join('/') };
}

/** Folder path for a root + root-relative subpath ("photos" + "a/x.jpg" ->
 *  "photos/a"). */
function shareDir(root: string, sub: string): string {
  const slash = sub.lastIndexOf('/');
  return slash < 0 ? root : `${root}/${sub.slice(0, slash)}`;
}
