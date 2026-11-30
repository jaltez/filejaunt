//! Output helpers: human progress lines (stderr) and NDJSON events (stdout).

use std::io::Write;

use fj_protocol::ErrorCode;

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Human,
    Json,
}

pub struct Out {
    pub mode: Mode,
    pub quiet: bool,
}

pub fn mib_pub(bytes: u64) -> String {
    mib(bytes)
}

fn mib(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

impl Out {
    pub fn json(&self, value: serde_json::Value) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{value}");
        let _ = stdout.flush();
    }

    pub fn stderr_line(&self, msg: &str) {
        if self.quiet {
            return;
        }
        if self.mode == Mode::Human {
            eprintln!("{msg}");
        }
    }

    /// One updating progress line per file (human mode, stderr).
    pub fn progress(&self, name: &str, done: u64, total: u64, wire: u64, path: &str) {
        if self.quiet || self.mode != Mode::Human {
            return;
        }
        let pct = if total == 0 {
            100
        } else {
            (done / total.div_ceil(100)).min(100)
        };
        let name_disp: String = name.chars().take(24).collect();
        eprint!(
            "\r{name_disp:<24} {pct:>3}% {:>9}/{:<9} wire {:>9} {path:<12}",
            mib(done),
            mib(total),
            mib(wire)
        );
        let _ = std::io::stderr().flush();
    }

    pub fn progress_end(&self) {
        if !self.quiet && self.mode == Mode::Human {
            eprintln!();
        }
    }
}

pub fn human_error(code: &ErrorCode, msg: &str) {
    eprintln!("error [{code}]: {}", sanitize(msg));
}

/// Longest peer text line printed to the terminal: a TEXT frame may carry
/// 32 KiB, and one message must not scroll the transfer output away.
const PEER_LINE_MAX_CHARS: usize = 512;

/// Peer-controlled strings (TEXT/ERROR payloads, file names) must not carry
/// terminal escape sequences or make the rendered line lie: C0/C1 controls,
/// DEL and the invisible/bidi marks (the set the core rejects in file names)
/// become spaces. No length cap — the inputs are bounded (validated names
/// and paths, 256-character error messages); free-form peer text goes
/// through [`sanitize_line`].
pub fn sanitize(s: &str) -> String {
    // a newline could forge a "verified" line
    s.chars().map(neutralize).collect()
}

/// `sanitize` plus a length cap, for free-form peer text (TEXT frames).
pub fn sanitize_line(s: &str) -> String {
    let mut chars = s.chars();
    let mut out: String = chars
        .by_ref()
        .take(PEER_LINE_MAX_CHARS)
        .map(neutralize)
        .collect();
    if chars.next().is_some() {
        out.push_str(" …[truncated]");
    }
    out
}

fn neutralize(c: char) -> char {
    let b = c as u32;
    if c.is_control()
        || (0x200b..=0x200f).contains(&b)
        || (0x202a..=0x202e).contains(&b)
        || (0x2060..=0x206f).contains(&b)
        || b == 0xfeff
    {
        ' '
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_controls_and_bidi_marks() {
        assert_eq!(
            sanitize("ok\r\nverified: yes\x1b[2K"),
            "ok  verified: yes [2K"
        );
        assert_eq!(sanitize("a\u{7f}b\u{85}c\u{9b}d"), "a b c d");
        // a right-to-left override must not rewrap the printed line
        assert_eq!(sanitize("safe\u{202e}gpj.exe"), "safe gpj.exe");
        assert_eq!(sanitize("a\u{200b}\u{feff}b"), "a  b");
        assert_eq!(sanitize("plain café 字"), "plain café 字");
    }

    #[test]
    fn sanitize_keeps_bounded_strings_whole() {
        // a validated path is up to ~1.3 KiB and the consent listing must show all of it
        let long = "x".repeat(2048);
        assert_eq!(sanitize(&long).len(), 2048);
    }

    #[test]
    fn sanitize_line_caps_peer_text() {
        let short = "hello\nworld";
        assert_eq!(sanitize_line(short), "hello world");
        let long = "é".repeat(10_000);
        let out = sanitize_line(&long);
        assert_eq!(
            out.chars().count(),
            PEER_LINE_MAX_CHARS + " …[truncated]".chars().count()
        );
        assert!(out.ends_with(" …[truncated]"));
        // exactly at the cap: no marker
        let exact = "a".repeat(PEER_LINE_MAX_CHARS);
        assert_eq!(sanitize_line(&exact), exact);
        assert_eq!(
            sanitize_line(&"a".repeat(PEER_LINE_MAX_CHARS + 1)),
            format!("{} …[truncated]", "a".repeat(PEER_LINE_MAX_CHARS))
        );
    }
}
