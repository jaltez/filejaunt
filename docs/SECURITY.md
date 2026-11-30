# filejaunt — security model

Based on §4 of `SEED.md`. Guarantees and non-guarantees, no marketing.

## Guarantees

| Threat | Protection |
|:--|:--|
| Network observer (ISP, Wi-Fi) | Mandatory DTLS on the DataChannel + a per-frame AES-256-GCM layer of our own (PAKE-derived keys) |
| The channel carrying the blob (chat, proxy) | SPAKE2: rewriting the blob without the passphrase yields no usable keys; SDP substitution is detected by the HELO fingerprint (HMAC-SHA256 over offer+answer+sid with K_confirm) |
| Attacker retransmitting blobs | Sees ciphertext only; does not know K_root (CDH) |
| Web server hosting the app | The reference artifact is one self-contained file with sha256 sidecars (`dist/filejaunt.html.sha256`, `dist/fj.js.sha256`) and no update channel; the first line of each built artifact names the version and commit it was built from. The hosted instance (filejaunt.com) is a separate deployment with its own headers/CDN — see its own repository |
| TURN relay (opt-in) | Second AES-GCM layer per chunk; the relay sees DTLS but the app does not depend on that negotiation |
| The pairing relay (signaling) | Sees the room id (8 hex), the pairing blobs, sizes, timing and the connecting IPs — never the passphrase, keys or a file. With `privatePairing` (the web default for one-line pairing) the blobs are ciphertext; the default two-paste mode carries the offer SDP in clear inside blob-1 (ICE credentials, DTLS fingerprint, candidates). Substitution is detected by the HELO fingerprint and the on-screen checksum |
| The other endpoint | Per-file receipt: SHA-256 + HMAC (K_receipt live, K_pf offline) verifiable with the passphrase |

Crypto in use (nothing home-made): SPAKE2 (Ed25519 group, `spake2` crate),
HKDF-SHA256, HMAC-SHA256, AES-256-GCM, Argon2id (relay room derivation and
the passphrase-bound receipt MAC: a memory-hard KDF, so a leaked room id or
receipt is a slowed-down offline verifier, not a cheap one — generated
passphrases are far beyond reach, typed ones may not be),
constant-time comparisons (`subtle`), zeroization of keys/passphrases. The
session id comes from `rand::random()` (ThreadRng, a CSPRNG seeded from the
OS; `getrandom`'s `wasm_js` backend in the browser).

Version skew: relay pairing requires both parties on the same major version
(room derivation changed from SHA-256 to Argon2id in 2026-11; mixed-version
peers derive different rooms and simply never meet — no cross-version
pairing happens).

## Not guaranteed

- **Anonymity**: the direct peer sees your IP and traffic/size patterns;
  so does the pairing relay, and in one room it can link the two addresses
  it carries (including across resumes, which reuse the room).
- **Passphrase strength**: with relay pairing the room id is a
  memory-hard but offline-verifiable function of the passphrase and is 32
  bits wide; a typed human passphrase can be recovered with a dictionary
  and enough memory-hard work. Use the generated words.
- **Endpoint integrity**: malware on either machine.
- **Availability**: symmetric NAT / blocked UDP → no connection without
  TURN; `filejaunt doctor` diagnoses it.
- **Offline receipt forgery**: whoever knows the passphrase can forge the
  exported receipt's `macpf` (see D2); the session MAC (`K_receipt`) is only
  generated/verified by live participants.
- **Passive tunnelling attacker**: whoever retransmits both blobs verbatim
  can act as a blind tunnel (sees ciphertext only); accepted and documented.
- **Frame replay by the authenticated peer** (D4): the per-frame counter
  rides in the header `seq`, so a re-delivered frame decrypts fine; chunk
  replays are deduplicated by bitmap and APPEND replays are idempotent, but
  the protocol does not reject replayed frames from a peer that already
  paired. Receipts are idempotent on the sender: a repeated RECEIPT for a
  settled file changes nothing.
- **Exported receipts**: `mac` (K_receipt) no longer travels in exported
  receipt files — only the passphrase-bound `macpf` (see D2). Old receipts
  carrying a stray `mac` still verify.

## Operational limits

- PAKE online: 3 failed attempts per sid in receiver memory
  (`SEC_ATTEMPT_LIMIT`, entries expire with the global window) plus 30
  failures per instance per hour across all sids (bounds a peer that
  rotates sids). The limiter counts failures this side detects (HELO
  fingerprint, envelope decryption, PAKE); an ERROR frame from the peer is
  surfaced as `PEER_CANCEL` and never spends the budget. In the CLI the
  limit is per process (each run is one attempt); in the web the limiter
  lives in the tab's `FjCore` instance. Note that in two-paste mode a wrong
  passphrase is detected by the initiator, not the waiting receiver, and
  every such attempt is an online interaction with that peer.
- Receipts: the passphrase-bound `macpf` derives through Argon2id
  (memory-hard), so a leaked receipt file is not a fast offline verifier;
  receipts minted before this change still verify (legacy derivation only
  for verification).
- File names: invisible/bidi/C1 bytes are rejected (rendered names cannot
  lie); duplicate output paths are detected case- and
  normalization-insensitively, so `A.txt`/`a.txt` cannot silently overwrite
  on Windows/macOS.
- Relay: room ids are never logged (refused sockets are logged as a /24 or
  /48 bucket, never the exact address); a joined socket must answer the
  30 s ping within 90 s; each socket has a 64-message / 512 KiB app-message
  budget; room ids are exactly 8 lowercase hex; SIGTERM sends every peer a
  Close frame and waits up to 5 s for the reply.
- CLI receiver: SIGINT aborts the consent prompt at once; snapshots and
  receipts are written with mode 0600.
- Manifests strictly validated (traversal-proof names/paths,
  `PATH_REJECTED` + abort). The glue never writes outside the outdir.
- Session snapshots contain NO key material (not even locally chosen
  pauses are keys); keys are re-derived from the passphrase on every
  reconnect (any newer epoch ⇒ fresh nonces).
- Restrictive CSP in the web app; zero fetch/XHR; hashed single file.

- Relay `FJ_TRUSTED_PROXIES` (default `0`: `X-Forwarded-For` is ignored,
  safe for direct exposure). Set it to the number of reverse-proxy hops in
  front of the relay; those proxies must append honest `X-Forwarded-For`
  entries, and the relay reads the entry that many positions from the END
  of the joined header lines. IPv6 clients are keyed by /64 for the per-IP
  caps; any non-integer value aborts startup.
- Input blob cap 512 KiB (`MAX_BLOB_INPUT`): larger pasted blobs are
  rejected before any base64/gzip work (core, CLI, and web alike).
- Relay per-peer outbound queue bounded at 32 messages / 256 KiB — a slow
  peer is dropped, never buffered; join timeout 30 s; max 20 joins/min/IP;
  WebSocket message and frame caps (256 KiB + 1 KiB) enforced at upgrade.
- File names: unconditional Windows-hostile rules on every platform — no
  `:` (NTFS ADS), no trailing `.`/space, no DOS reserved stems (`CON`,
  `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`).
- Receiver consent: the CLI prints the file list (count, total size, hidden
  and colliding entries, free-space warning) and writes nothing until the
  user answers `y` (or `--yes` was given); the web library requires a host
  `confirmReceive` hook before writing into a picked folder, and holds the
  receiver's HELO until the host answered, so the sender does not stream
  before consent. Folder-mode bytes go to `<name>.fjpart` and the final
  name is taken only after the final hash verifies (a one-rename `move()`
  where the browser supports it); nothing unverified ever carries the
  final name.  `.fjpart` is a reserved name suffix.
- Live share is opt-in: APPEND/REMOVE/BYE are gated on BOTH peers
  advertising the capability in HELO, and the CLI advertises it only with
  `--live`.
- Resume: the receiver announces every unverified file (split over several
  BITMAP frames when the runs are many), verifies complete ones, and
  re-sends receipts for files it already verified; a sender that already
  holds every receipt settles right after the handshake. The responder
  accepts any epoch newer than its saved one, so a sender that restarted
  twice while the receiver was away still resumes. Receiver data that is
  never resumed is swept after 30 days (completed sessions after the
  shorter retention).

## Reporting policy

Report vulnerabilities through GitHub's private vulnerability reporting
("Report a vulnerability" on the repository's Security tab); do not open
public issues for security problems. Acknowledgement and a first response
within 7 days, coordinated disclosure, no bounty. Security fixes ship in a
patch release whose notes carry a "Security" section.

| Version | Supported |
|:--|:--|
| 0.2.x | yes |
| older | no |

Releases are not signed yet; signed releases (minisign) are planned.

## Platform notes

- Streaming: MSE SourceBuffers require fragmented mp4 (`moov` + `moof`);
  the committed fixture is fMP4 and the e2e uses it as-is.
- On WSL2, Chromium ↔ webrtc-rs needs
  `--disable-features=WebRTCHideLocalIpsWithMdns` (Playwright only; mDNS
  candidates do not resolve against webrtc-rs).
- The player may reject a file; the transfer itself never fails because of
  the player.
- The vectors in `tests/vectors/protocol.json` use a FIXED passphrase, sid
  and SPAKE2 secret, test-only (documented in the JSON itself): useless for
  attacking real sessions (a real sid is CSPRNG output, keys are
  ephemeral).
- Web v1: one receiver per tab (multi-receiver fan-out is CLI-only); resume
  requires the same storage backend (OPFS) and same tab/profile — a
  snapshot does not resume against a manually picked FSA directory.
- Web transport: entering `paired` without an open data channel for 60 s
  fails the session with a clear message (the symmetric-NAT / blocked-UDP
  case no longer hangs); the receiver asks the sender to pause above ~4 MiB
  of frames queued for its own processing and to resume below ~1 MiB.
- Web host contract: `events.download(name, blob)` carries no id or path.
  Hosts that file the blob themselves must consume downloads in the order
  the `files` events report verification (the library emits them in that
  order); the pad does this with the entry ids. The reference app writes
  through `setDir` instead and never sees the question.

## Reproducible build checklist

```sh
git checkout <tag> && cargo build --release --locked -p fj-cli
scripts/publish-app.sh          # clean tree + wasm-pack 0.15.1 required;
                                # prints the commit and the sha256 of fj.js and filejaunt.html
(cd web/dist && sha256sum -c fj.js.sha256 filejaunt.html.sha256)
```

CI runs fmt + clippy(-D warnings) + tests + fuzz-smoke + wasm parity +
supply-chain (cargo-deny advisories+bans+licenses+sources on both
workspaces, plus a weekly scheduled run) with every cargo command `--locked`
and the toolchain pinned. Guided cargo-fuzz runs are documented in the
README Testing section.

## Documented deviations from SEED/plan

- **D1** — K_env with a zero nonce for both offer and answer reused
  key+nonce in private mode (GCM break). Subkeys `K_env_offer`/`K_env_answer`
  are derived from K_env; wire format and UX unchanged.
- **D2** — Offline re-derivation of K_root from the public PAKE messages is
  impossible (CDH); the exported receipt adds `macpf` (HMAC under
  HKDF(passphrase, sid)) verifiable with the passphrase. `mac` (K_receipt)
  is verified live during the session.
- **D3** — `Action::Send` carries already-encrypted bytes (the encryption
  counter advances in emission order) instead of plaintext frames.
- **D4** — The header `seq` field ALWAYS carries the encryption counter
  (chunk_index travels in the CHUNK payload). Required so decryption does
  not depend on arrival order across 4 channels.
- **D5** — Envelope-1 adds the `ch` field (channel count): the SDP cannot
  reveal it (a single `m=application`).
