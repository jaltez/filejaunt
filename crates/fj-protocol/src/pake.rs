//! SPAKE2 pairing (Ed25519Group) and passphrase handling.
//!
//! Roles: the initiator (sender, offer side) is SPAKE2 side A, the responder
//! is side B; identities are the 16-byte session id. The shared secret feeds
//! `crypto::derive_root`.
//!
//! Wrong passphrases do NOT fail inside SPAKE2 (garbage-in/garbage-out);
//! they surface as AES-GCM authentication failures when the derived keys are
//! first used (envelope SDP decryption, HELO fingerprint), reported as
//! SEC_PAKE_FAILED. The receiver-side in-memory `AttemptLimiter` bounds
//! online guessing per session id at PAKE_ATTEMPT_LIMIT failures.

use std::collections::HashMap;

use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::{Zeroize, Zeroizing};

use crate::PAKE_ATTEMPT_LIMIT;
use crate::error::{ErrorCode, Result, err};

pub const PAKE_MSG_LEN: usize = 1 + 32; // side byte + Ed25519 point

/// Canonical passphrase form: NFKD, combining marks stripped, lowercased,
/// trimmed, runs of whitespace/'-' collapsed to a single '-', no leading or
/// trailing separator.
pub fn canonical_passphrase(input: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let mut s: String = input
        .nfkd()
        .filter(|c| !unicode_normalization::char::is_combining_mark(*c))
        .flat_map(|c| c.to_lowercase())
        .collect();
    // F14: read the trimmed form directly (no trimmed copy) and zeroize the
    // lowercased intermediate before returning.
    let trimmed = s.trim();
    // collapse [\s-]+ -> '-'
    let mut out = String::with_capacity(trimmed.len());
    let mut in_sep = false;
    for c in trimmed.chars() {
        if c.is_whitespace() || c == '-' {
            in_sep = true;
        } else {
            if in_sep && !out.is_empty() {
                out.push('-');
            }
            in_sep = false;
            out.push(c);
        }
    }
    s.zeroize();
    out
}

/// Fresh 16-byte session id from OsRng.
pub fn new_sid() -> [u8; 16] {
    rand::random()
}

/// Relay room id: first 8 hex of SHA-256(Argon2id(canonical passphrase)).
/// Deterministic (fixed salt — both peers must derive it pre-pairing);
/// the KDF cost is what blocks offline dictionaries.
pub fn room_from_passphrase(passphrase: &str) -> String {
    use argon2::{Algorithm, Argon2, Params, Version};
    use sha2::Digest;
    let canon = Zeroizing::new(canonical_passphrase(passphrase));
    let params = Params::new(19456, 2, 1, None).expect("valid argon2 params");
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a2.hash_password_into(canon.as_bytes(), b"filejaunt/v1/room", &mut out)
        .expect("argon2 with valid params and 32-byte out cannot fail");
    hex::encode(sha2::Sha256::digest(out))[..8].to_string()
}

/// A started SPAKE2 exchange. `message()` is the public PAKE message for the
/// pairing envelope; `finish` consumes the peer message and yields the raw
/// shared secret (feed it to `crypto::derive_root`).
pub struct PakeSide {
    inner: Option<Spake2<Ed25519Group>>,
    message: Vec<u8>,
}

impl PakeSide {
    pub fn start_initiator(passphrase_canonical: &[u8], sid: &[u8; 16]) -> PakeSide {
        let id = Identity::new(sid);
        let (ctx, msg) =
            Spake2::<Ed25519Group>::start_a(&Password::new(passphrase_canonical), &id, &id);
        PakeSide {
            inner: Some(ctx),
            message: msg,
        }
    }

    pub fn start_responder(passphrase_canonical: &[u8], sid: &[u8; 16]) -> PakeSide {
        let id = Identity::new(sid);
        let (ctx, msg) =
            Spake2::<Ed25519Group>::start_b(&Password::new(passphrase_canonical), &id, &id);
        PakeSide {
            inner: Some(ctx),
            message: msg,
        }
    }

    pub fn message(&self) -> &[u8] {
        &self.message
    }

    pub fn finish(mut self, peer_message: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let ctx = self.inner.take().expect("finish called once");
        let out = ctx.finish(peer_message).map_err(|e| {
            crate::error::Error::new(
                ErrorCode::SecPakeFailed,
                format!("PAKE exchange failed: {e}"),
            )
        })?;
        self.message.zeroize();
        Ok(Zeroizing::new(out))
    }
}

// NOTE (CDH): the SPAKE2 shared secret CANNOT be re-derived offline from
// the passphrase and the two public PAKE messages - recovering x*y*G from
// X = xG+M and Y = yG+N is the Computational Diffie-Hellman problem. This
// is why receipt verification uses the passphrase-bound MAC (see
// receipt.rs, deviation D2) instead of re-deriving K_root. The public
// pake1/pake2 messages stored in exported receipts are transcript
// evidence, not key material.

/// Failures allowed per instance inside [`LIMITER_GLOBAL_WINDOW_MS`], across
/// all session ids: bounds a peer that rotates sids (the per-sid limit alone
/// bounds guesses against one session only).
pub const LIMITER_GLOBAL_FAILURES: u32 = 30;
pub const LIMITER_GLOBAL_WINDOW_MS: u64 = 3_600_000;
/// Per-sid entries kept before the least-failed one is evicted (memory
/// bound; the global window keeps the map far below it in practice).
const LIMITER_MAX_ENTRIES: usize = 1024;
/// wasm32-unknown-unknown, and `js_sys` already backs receipts there.
fn now_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Failures recorded for one sid inside the current window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SidFailures {
    count: u32,
    /// Wall clock (ms) of the last failure. The entry expires once it is
    /// older than the global window: an old failure neither counts against
    /// its sid nor holds a map slot.
    last_ms: u64,
}

impl SidFailures {
    fn expired(&self, now: u64) -> bool {
        now.saturating_sub(self.last_ms) >= LIMITER_GLOBAL_WINDOW_MS
    }
}

/// In-memory, per-sid failed-PAKE counter for the receiver side.
#[derive(Default)]
pub struct AttemptLimiter {
    failures: HashMap<[u8; 16], SidFailures>,
    global_failures: u32,
    window_start: Option<u64>,
    /// TEST only: a fixed clock (ms) replacing the wall clock.
    #[cfg(feature = "test-util")]
    clock_for_test: Option<u64>,
}

impl AttemptLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// TEST only (`test-util` feature): pin the limiter's clock, in
    /// milliseconds since the epoch, so window expiry can be exercised.
    #[cfg(feature = "test-util")]
    pub fn set_clock_for_test(&mut self, now_ms: u64) {
        self.clock_for_test = Some(now_ms);
    }

    fn now_ms(&self) -> u64 {
        #[cfg(feature = "test-util")]
        if let Some(t) = self.clock_for_test {
            return t;
        }
        now_ms()
    }

    /// Failures that still count against `sid`, and the global failures of
    /// the current window.
    fn counts(&self, sid: &[u8; 16], now: u64) -> (u32, u32) {
        let per_sid = self
            .failures
            .get(sid)
            .filter(|e| !e.expired(now))
            .map_or(0, |e| e.count);
        let global = match self.window_start {
            Some(t) if now.saturating_sub(t) < LIMITER_GLOBAL_WINDOW_MS => self.global_failures,
            _ => 0,
        };
        (per_sid, global)
    }

    /// Refuses without recording; call before starting a pairing. Counts
    /// that expired with the window do not refuse.
    pub fn check(&self, sid: &[u8; 16]) -> Result<()> {
        let (per_sid, global) = self.counts(sid, self.now_ms());
        if per_sid >= PAKE_ATTEMPT_LIMIT || global >= LIMITER_GLOBAL_FAILURES {
            return err(
                ErrorCode::SecAttemptLimit,
                "too many failed pairing attempts; refusing",
            );
        }
        Ok(())
    }

    /// Records a failed attempt for `sid`. Returns `Err(SEC_ATTEMPT_LIMIT)`
    /// when the limit is reached (the session must be refused and closed).
    pub fn record_failure(&mut self, sid: &[u8; 16]) -> Result<()> {
        let now = self.now_ms();
        let fresh_window = match self.window_start {
            Some(t) => now.saturating_sub(t) >= LIMITER_GLOBAL_WINDOW_MS,
            None => true,
        };
        if fresh_window {
            self.window_start = Some(now);
            self.global_failures = 0;
        }
        self.global_failures = self.global_failures.saturating_add(1);
        self.failures.retain(|_, e| !e.expired(now));
        if !self.failures.contains_key(sid) && self.failures.len() >= LIMITER_MAX_ENTRIES {
            // Full (a clock that does not advance). Never wipe the map: a
            // peer rotating sids would reset its target's count. Drop the
            // entry least likely to matter — the fewest failures, oldest
            // first — so a sid near its limit is never the one evicted.
            if let Some(oldest) = self
                .failures
                .iter()
                .min_by_key(|(_, e)| (e.count, e.last_ms))
                .map(|(k, _)| *k)
            {
                self.failures.remove(&oldest);
            }
        }
        let e = self.failures.entry(*sid).or_default();
        e.count = e.count.saturating_add(1);
        e.last_ms = now;
        if e.count >= PAKE_ATTEMPT_LIMIT || self.global_failures >= LIMITER_GLOBAL_FAILURES {
            err(
                ErrorCode::SecAttemptLimit,
                "too many failed pairing attempts for this session id",
            )
        } else {
            Ok(())
        }
    }

    /// Failures recorded for `sid` inside the current window.
    pub fn failures(&self, sid: &[u8; 16]) -> u32 {
        self.counts(sid, self.now_ms()).0
    }

    pub fn clear(&mut self, sid: &[u8; 16]) {
        self.failures.remove(sid);
    }
}

#[cfg(test)]
mod tests {
    use super::room_from_passphrase;

    #[test]
    fn room_is_deterministic() {
        assert_eq!(
            room_from_passphrase("word-one-word-two"),
            room_from_passphrase("word-one-word-two")
        );
    }

    #[test]
    fn room_is_form_invariant() {
        // canonical form: separators, case, and edges collapse identically
        assert_eq!(
            room_from_passphrase("word-one-word-two"),
            room_from_passphrase("  Word One  word-TWO  ")
        );
    }

    #[test]
    fn room_is_eight_lowercase_hex() {
        let r = room_from_passphrase("some passphrase");
        assert!(r.len() == 8 && r.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(r, r.to_lowercase(), "lowercase hex");
    }
}
