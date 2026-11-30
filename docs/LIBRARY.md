# Web library

`web/dist/fj.js` is the browser build: an ES module with the WASM core,
transport, storage and pairing state machine inlined. It never fetches
anything at runtime, so it works under `default-src 'none'` with
`script-src 'self' 'wasm-unsafe-eval'`.

The library owns no DOM. A host page renders files, blobs, logs and badges;
the library reports through callbacks and accepts commands. The reference
implementation is [`web/src/main.ts`](../web/src/main.ts) on top of
[`web/index.html`](../web/index.html); a full custom UI lives at
`filejaunt.com` (`app/app.js`).

## Use

```js
import { Jaunt } from './fj.js';

const jaunt = await Jaunt.create({
  getIce: () => ({ stunUrls: ['stun:stun.example:19302'] }),
  events: {
    log: (line) => console.log(line),
    step: (text) => setStatus(text),
    passphrase: (text) => showPassphrase(text),
    blobOut: (blob) => showBlob(blob),
    files: (files) => renderFiles(files),
    text: (line) => appendText(line),
    path: (info) => setBadge(info),
    download: (name, blob) => offerDownload(name, blob),
    confirmReceive: (info) => askUser(info),
    doctor: (result) => showDoctor(result.detail),
    reset: () => clearSessionViews(),
  },
});

jaunt.setRole('sender');
await jaunt.send(fileList, { words: 6, channels: 1, gzip: 'auto' });
// jaunt.hook.blob1 is the blob to paste into the receiver.

// receiver side
jaunt.setRole('receiver');
await jaunt.process(pastedBlob, spokenPassphrase);
// the answer is delivered through events.blobOut
```

### Relay pairing (one-line code, optional)

Give `Jaunt.create` a `getRelay()` returning a self-hosted
[`fj-relay`](../crates/fj-relay) WebSocket URL and pairing collapses to a
single `fj-<room8>-<words>` code: the sender gets it through the
`pairingCode` event (and `jaunt.pair(code)` accepts it on the receiver);
the blobs cross through the relay room automatically. The room id is the
first 8 hex of SHA-256(Argon2id(canonical passphrase, fixed salt)), so a
leaked room id is a slowed-down (memory-hard) verifier, not a cheap one. The
relay sees the room id and the opaque pairing blobs: with `privatePairing`
they are ciphertext, while the default mode carries the offer SDP in clear
inside blob-1. The transfer frames themselves are always AES-GCM under
SPAKE2-derived keys. After pairing both sides receive a `checksum`
event (`"XXXX XXXX"` from K_confirm): matching values rule out a MITM in
the signaling path, so surface them next to each other. An empty/absent
`getRelay` keeps the paste-blob flow exactly as above.

```js
const jaunt = await Jaunt.create({
  getIce,
  getRelay: () => userRelayUrlOrNull, // wss://your-host/ws
  events: { pairingCode: (code) => showCode(code), checksum: (s) => showChecksum(s), ... },
});
// sender: after send() → events.pairingCode('fj-9f3a2b41-word-one-…')
// receiver: await jaunt.pair('fj-9f3a2b41-word-one-…'); // bare passphrase works too
```

Host pages need `connect-src wss:` in their CSP for the relay socket.

A secure context is required (HTTPS, or `localhost`). WebRTC and
`crypto.subtle` are unavailable on plain HTTP origins.

## Commands

| Method | Purpose |
| --- | --- |
| `Jaunt.create(opts)` | Load WASM once; returns the engine. |
| `setRole('sender' \| 'receiver')` | Sets the pairing state machine's expected blob. |
| `send(files, opts?)` | Start a session from `File[]`; returns after blob-1 exists. |
| `process(blob, passphrase)` | Advance the state machine with the peer's blob. |
| `pair(code)` | Relay pairing: consume the one-line code (or a bare passphrase). |
| `restart()` | Re-pair on the same passphrase. After a drop mid-transfer it resumes (already-verified files are kept); after a share that delivered everything it starts a fresh session with the same passphrase and code, so a different receiver gets the whole case. |
| `sendText(text)` | Send one text message; resolves `false` if not connected. |
| `togglePause(id)`, `cancel(id)` | Per-file queue control (sender). |
| `setDir(handle)` | Receive into a `FileSystemDirectoryHandle`. The host must provide `events.confirmReceive`: collisions and hidden entries need explicit consent, and without the hook nothing is written (the session fails). Bytes are staged as `<name>.fjpart` and renamed to the final name only after the hash verifies. |
| `diagnose(stunUrls)` | STUN probe; also reported via the `doctor` event. |
| `pathInfo()` | `{ kind, text, detail }` for the current link. |
| `destroy()` | Close the transport and timers, drop this tab's private-storage session data, and wipe the in-memory passphrase, code and hook state. |
| `hook` | Live debug state (`state`, `files`, `sid`, `receipts`, ...). |

`SendOptions`: `words` (4–12), `privatePairing` (4-paste mode, no clear SDP),
`channels` (1 or 4), `gzip` (`'auto' | 'on' | 'off'`), `ice` (override
`getIce` for one session).

`JauntOptions.connectTimeoutMs` (default 60 s): how long the session may
stay in `paired` without an open data channel before it fails with
`connection timed out — same network or TURN needed`. The first channel
open cancels it. Pass `0` to disable (not recommended: symmetric NAT and
blocked UDP are common).

## Events

| Event | Payload |
| --- | --- |
| `log` | One human-readable line. |
| `step` | The next action for the user. |
| `state` | `idle`, `pairing`, `paired`, `transferring`, `done`, `failed`. |
| `passphrase` | The generated passphrase (sender only). |
| `blobOut` | Blob to hand to the other machine, or `''` on reset. |
| `pairingCode` | The one-line `fj-<room8>-<words>` code (relay sender). |
| `checksum` | `"XXXX XXXX"` verification checksum (relay pairing, both sides). |
| `files` | `FileView[]`: name, size, progress, wire bytes, verified, paused. |
| `confirmReceive` | Folder receive consent: `{ files, totalBytes, collisions, hidden }` → `Promise<boolean>`, called before the first byte is written (once for the manifest, again per appended batch; targets this session already wrote are not asked about again). `false` (or a missing hook) fails the session and writes nothing. The receiver's HELO is held until the answer, so the sender does not stream before consent. |
| `text` | A text message received from the peer. |
| `path` | Connection path info, updated about once a second. |
| `download` | A verified file is ready as a `Blob`. The event carries the name only — no id or path. Hosts that file the blob themselves must consume downloads in the order the `files` events report verification; with two files of the same name, guessing by name can swap them. |
| `doctor` | NAT probe result. |
| `reset` | A new session started; clear per-session views. |

## Host contract for receiving

Two ways to land files on disk:

- `setDir(handle)` lets the library write: `.fjpart` staging, consent for
  collisions and hidden entries, rename after the hash verifies. Use it
  unless you need per-file control.
- Receive into the browser's private storage and file `download` blobs
  yourself (what filejaunt.com's pad does). Then you own the equivalent
  guarantees: ask before overwriting, list hidden entries, and never write
  a blob you cannot tie to an entry (see the `download` note above).

The engine keeps per-receiver flow control: above ~4 MiB of frames queued
for its own processing it asks the sender to pause, and to resume below
~1 MiB. Nothing to configure.

## Build

```sh
wasm-pack build crates/fj-wasm --target web --out-dir pkg --out-name filejaunt_wasm
cd web && node build.mjs
```

`build.mjs` emits both `dist/fj.js` (library) and `dist/filejaunt.html`
(reference app, one self-contained file), writes `dist/fj.js.sha256` and
`dist/filejaunt.html.sha256` over the exact bytes, stamps the version and
commit on the first line of both artifacts (`export const FJ_BUILD` in
`fj.js`), pins the inlined script in the reference app's CSP by sha256 (no
`'unsafe-inline'` for scripts), and refuses a WASM build older than
`crates/fj-wasm/src` or `crates/fj-protocol/src` (`FJ_ALLOW_STALE_WASM=1`
overrides). `scripts/publish-app.sh` requires a clean tree and wasm-pack
0.15.1, prints both hashes and copies the sidecars next to `fj.js`.
