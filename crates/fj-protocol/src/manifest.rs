//! Manifest: the file list a sender offers. Strict validation — a bad
//! manifest aborts the session (PATH_REJECTED); the glue NEVER writes
//! outside the output directory.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, Result, err};
use crate::{
    CHUNK_SIZE_DEFAULT, CHUNK_SIZE_LARGE, MAX_FILES, MAX_NAME_BYTES, MAX_PATH_BYTES,
    MAX_TOTAL_CHUNKS, PROTOCOL_VERSION,
};

/// Per-file compression policy. `Auto` is resolved to a boolean by the glue
/// BEFORE the manifest is built (probe: compress 4 sample chunks in memory,
/// ratio < 0.9 -> on); manifests sent on the wire carry the resolved value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GzipPolicy {
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "on")]
    On,
    #[serde(rename = "off")]
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEntry {
    pub id: u16,
    pub name: String,
    /// Subdirectory path "" or "a/b" (validated components).
    #[serde(default)]
    pub path: String,
    pub size: u64,
    pub chunks: u64,
    pub chunk_size: u32,
    /// hex64 SHA-256 of the full file.
    pub sha256: String,
    /// Live-share M4: this entry replaces manifest entry `supersedes`
    /// (same name+path). Skipped when absent so old manifests stay
    /// byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub v: u8,
    /// hex32 session id.
    pub sid: String,
    pub epoch: u32,
    pub gzip: GzipPolicy,
    pub files: Vec<FileEntry>,
    pub total: u64,
    /// Live share (docs/LIVE-SHARE.md): the session stays open after all
    /// files settle, until BYE. Old peers ignore the field and old
    /// behavior applies unless both sides advertised CAPS_LIVE.
    #[serde(default)]
    pub live: bool,
}

/// Input for building a manifest entry (glue provides these; sha256 must be
/// computed over the real file content).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileSpec {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// Resolved per-file compression decision (true = compress chunks).
    pub gzip: bool,
    /// Live-share M4: id of the manifest entry this file replaces.
    #[serde(default)]
    pub supersedes: Option<u16>,
}

pub fn chunks_for(size: u64, chunk_size: u32) -> u64 {
    if size == 0 {
        0
    } else {
        size.div_ceil(chunk_size as u64)
    }
}

/// Build a manifest from specs (ids assigned 0..n in order).
pub fn build_manifest(
    sid: &[u8; 16],
    epoch: u32,
    specs: &[FileSpec],
    chunk_size: u32,
) -> Result<Manifest> {
    if specs.len() > MAX_FILES {
        return err(
            ErrorCode::PathRejected,
            format!("too many files ({} > {MAX_FILES})", specs.len()),
        );
    }
    if chunk_size != CHUNK_SIZE_DEFAULT && chunk_size != CHUNK_SIZE_LARGE {
        return err(
            ErrorCode::PathRejected,
            format!("unsupported chunk_size {chunk_size}"),
        );
    }
    let mut files = Vec::with_capacity(specs.len());
    let mut total = 0u64;
    for (i, s) in specs.iter().enumerate() {
        if i > u16::MAX as usize {
            return err(ErrorCode::PathRejected, "file id overflows u16");
        }
        validate_name(&s.name)?;
        validate_path(&s.path)?;
        validate_sha256(&s.sha256)?;
        let chunks = chunks_for(s.size, chunk_size);
        if chunks > u32::MAX as u64 {
            return err(ErrorCode::PathRejected, "file too large for chunk indexing");
        }
        total = total.saturating_add(s.size);
        files.push(FileEntry {
            id: i as u16,
            name: s.name.clone(),
            path: s.path.clone(),
            size: s.size,
            chunks,
            chunk_size,
            sha256: s.sha256.to_lowercase(),
            supersedes: None,
        });
    }
    let gzip_any = specs.iter().any(|s| s.gzip);
    Ok(Manifest {
        v: PROTOCOL_VERSION,
        sid: hex::encode(sid),
        epoch,
        gzip: if gzip_any {
            GzipPolicy::On
        } else {
            GzipPolicy::Off
        },
        files,
        total,
        live: false,
    })
}

/// Build one manifest entry for a live-share APPEND: same rules as
/// `build_manifest`, with an explicit (already assigned) id.
pub fn build_entry(id: u16, s: &FileSpec, chunk_size: u32) -> Result<FileEntry> {
    if chunk_size != CHUNK_SIZE_DEFAULT && chunk_size != CHUNK_SIZE_LARGE {
        return err(
            ErrorCode::PathRejected,
            format!("unsupported chunk_size {chunk_size}"),
        );
    }
    validate_name(&s.name)?;
    validate_path(&s.path)?;
    validate_sha256(&s.sha256)?;
    let chunks = chunks_for(s.size, chunk_size);
    if chunks > u32::MAX as u64 {
        return err(ErrorCode::PathRejected, "file too large for chunk indexing");
    }
    Ok(FileEntry {
        id,
        name: s.name.clone(),
        path: s.path.clone(),
        size: s.size,
        chunks,
        chunk_size,
        sha256: s.sha256.to_lowercase(),
        supersedes: s.supersedes,
    })
}

/// Validate one appended entry in isolation (structure, sizes, hash).
pub fn validate_entry(e: &FileEntry) -> Result<()> {
    validate_name(&e.name)?;
    validate_path(&e.path)?;
    validate_sha256(&e.sha256)?;
    if e.chunk_size != CHUNK_SIZE_DEFAULT && e.chunk_size != CHUNK_SIZE_LARGE {
        return err(
            ErrorCode::PathRejected,
            format!("bad chunk_size {}", e.chunk_size),
        );
    }
    if e.chunks > u32::MAX as u64 {
        return err(ErrorCode::PathRejected, "chunk count exceeds u32");
    }
    let expect = chunks_for(e.size, e.chunk_size);
    if e.chunks != expect {
        return err(
            ErrorCode::PathRejected,
            format!("file {} chunks {} != expected {expect}", e.id, e.chunks),
        );
    }
    Ok(())
}

impl Manifest {
    /// Full strict validation. Rejects malformed/malicious manifests.
    pub fn validate(&self) -> Result<()> {
        self.validate_live(&[])
    }

    /// `validate`, with the ids in `retired` (removed or superseded earlier
    /// in the session) treated as no longer live: their output paths do not
    /// count against new entries, so a removed file can be added back.
    pub(crate) fn validate_live(&self, retired: &[u16]) -> Result<()> {
        if self.v != PROTOCOL_VERSION {
            return err(ErrorCode::ProtoVersion, "manifest version mismatch");
        }
        crate::envelope::parse_sid(&self.sid).map_err(|_| {
            crate::error::Error::new(ErrorCode::PathRejected, "manifest sid invalid")
        })?;
        if self.files.is_empty() {
            return err(ErrorCode::PathRejected, "empty manifest");
        }
        if self.files.len() > MAX_FILES {
            return err(ErrorCode::PathRejected, "too many files in manifest");
        }
        let mut ids = std::collections::HashSet::with_capacity(self.files.len());
        // F4: two LIVE entries mapping to the same output path (path+name)
        // must never silently overwrite each other on the receiver. Entries
        // superseded via `supersedes` or retired earlier are excluded:
        // their replacement legitimately carries the same path.
        let superseded: std::collections::HashSet<u16> = self
            .files
            .iter()
            .filter_map(|f| f.supersedes)
            .chain(retired.iter().copied())
            .collect();
        let mut lower = std::collections::HashSet::with_capacity(self.files.len());
        let mut upper = std::collections::HashSet::with_capacity(self.files.len());
        let mut total = 0u64;
        let mut total_chunks = 0u64;
        for f in &self.files {
            if !ids.insert(f.id) {
                return err(
                    ErrorCode::PathRejected,
                    format!("duplicate file id {}", f.id),
                );
            }
            if !superseded.contains(&f.id) {
                let (lo, up) = foldings(&f.path, &f.name);
                if !lower.insert(lo) || !upper.insert(up) {
                    return err(
                        ErrorCode::PathRejected,
                        format!("duplicate path+name {} / {}", f.path, f.name),
                    );
                }
            }
            validate_name(&f.name)?;
            validate_path(&f.path)?;
            validate_sha256(&f.sha256)?;
            if f.chunk_size != CHUNK_SIZE_DEFAULT && f.chunk_size != CHUNK_SIZE_LARGE {
                return err(
                    ErrorCode::PathRejected,
                    format!("bad chunk_size {}", f.chunk_size),
                );
            }
            if f.chunks > u32::MAX as u64 {
                return err(ErrorCode::PathRejected, "chunk count exceeds u32");
            }
            let expect = chunks_for(f.size, f.chunk_size);
            if f.chunks != expect {
                return err(
                    ErrorCode::PathRejected,
                    format!("file {} chunks {} != expected {expect}", f.id, f.chunks),
                );
            }
            total_chunks = total_chunks.checked_add(f.chunks).ok_or_else(|| {
                crate::error::Error::new(ErrorCode::PathRejected, "chunk total overflow")
            })?;
            total = total.saturating_add(f.size);
        }
        if total_chunks > MAX_TOTAL_CHUNKS {
            return err(
                ErrorCode::PathRejected,
                "manifest chunk total exceeds limit",
            );
        }
        if self.total != total {
            return err(ErrorCode::PathRejected, "manifest total mismatch");
        }
        Ok(())
    }

    pub fn file(&self, id: u16) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.id == id)
    }

    /// Relative output path "path/name" for a validated file.
    pub fn rel_path(&self, id: u16) -> Result<String> {
        let f = self.file(id).ok_or_else(|| {
            crate::error::Error::new(ErrorCode::ProtoMalformed, format!("unknown file id {id}"))
        })?;
        if f.path.is_empty() {
            Ok(f.name.clone())
        } else {
            Ok(format!("{}/{}", f.path, f.name))
        }
    }
}

/// DOS reserved device names — hostile on Windows regardless of extension
/// (`CON`, `CON.txt`, `con.example` all collide with the console device).
const DOS_RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", //
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", //
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Suffix the glue uses for a file still being received (`<name>.fjpart`);
/// reserved in `validate_name` on every platform.
pub const PART_SUFFIX: &str = ".fjpart";

/// Case foldings of an NFKC-normalized output path, so `A.txt`/`a.txt` or
/// NFC/NFD spellings of the same name collide on case- or
/// normalization-insensitive filesystems instead of silently overwriting
/// each other (R8). Returned as (lowercased, simple-uppercased): NTFS/APFS
/// fold case without regard to direction, so `I.txt`/`ı.txt` or
/// `Σ.txt`/`ς.txt` collide as well — they only meet under one of the two
/// foldings. The uppercase is "simple" (one char per char, no expansions
/// like `ß` -> `SS`), matching what those filesystems actually compare.
fn foldings(path: &str, name: &str) -> (String, String) {
    use unicode_normalization::UnicodeNormalization;
    let joined = if path.is_empty() {
        name.to_string()
    } else {
        format!("{path}/{name}")
    };
    let joined: String = joined.nfkc().collect();
    let upper: String = joined
        .chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect();
    (joined.to_lowercase(), upper)
}

/// File name rules: 1..=255 UTF-8 bytes, no '/', '\', NUL, control chars
/// (< 0x20), not "." or "..". Unconditional Windows-hostile rules (same
/// criteria for sender and receiver on every platform, F11): no ':' (NTFS
/// alternate data streams / drive letters), no trailing '.' or ' ', no
/// DOS reserved device stem (NFKC-normalized, so `COM¹` is `COM1`), and
/// never the partial-file suffix `.fjpart` (the glue stages a file as
/// `<name>.fjpart`, which a manifest entry could otherwise impersonate).
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return err(ErrorCode::PathRejected, "empty file name");
    }
    if name.len() > MAX_NAME_BYTES {
        return err(ErrorCode::PathRejected, "file name over 255 bytes");
    }
    if name == "." || name == ".." {
        return err(ErrorCode::PathRejected, "file name is a dot component");
    }
    for b in name.bytes() {
        if b == b'/' || b == b'\\' || b == 0 || b < 0x20 || b == 0x7f {
            return err(ErrorCode::PathRejected, "illegal byte in file name");
        }
    }
    // Invisible/bidi characters make rendered names lie (RLO overrides,
    // zero-width joiners); C1 controls and BOM are likewise never legitimate.
    for c in name.chars() {
        let b = c as u32;
        if (0x80..=0x9f).contains(&b)
            || (0x200b..=0x200f).contains(&b)
            || (0x202a..=0x202e).contains(&b)
            || (0x2060..=0x206f).contains(&b)
            || b == 0xfeff
        {
            return err(
                ErrorCode::PathRejected,
                "invisible/bidi character in file name",
            );
        }
    }
    if name.contains(':') {
        return err(
            ErrorCode::PathRejected,
            "colon in file name (NTFS alternate data stream)",
        );
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return err(ErrorCode::PathRejected, "file name ends with '.' or space");
    }
    if name.to_lowercase().ends_with(PART_SUFFIX) {
        return err(
            ErrorCode::PathRejected,
            "file name ends in .fjpart (reserved for partial files)",
        );
    }
    use unicode_normalization::UnicodeNormalization;
    let stem: String = name
        .split('.')
        .next()
        .unwrap_or("")
        .nfkc()
        .collect::<String>()
        .to_uppercase();
    if DOS_RESERVED.contains(&stem.as_str()) {
        return err(ErrorCode::PathRejected, "DOS reserved device name");
    }
    Ok(())
}

/// Path rules: empty, or '/'-separated components each valid as a name,
/// total <= 1024 bytes, no leading '/', no ".." component.
pub fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    if path.len() > MAX_PATH_BYTES {
        return err(ErrorCode::PathRejected, "path over 1024 bytes");
    }
    if path.starts_with('/') || path.ends_with('/') {
        return err(
            ErrorCode::PathRejected,
            "path must be relative without edge separators",
        );
    }
    if path.contains('\\') {
        return err(ErrorCode::PathRejected, "backslash in path");
    }
    for comp in path.split('/') {
        validate_name(comp).map_err(|_| {
            crate::error::Error::new(
                ErrorCode::PathRejected,
                format!("bad path component {comp:?}"),
            )
        })?;
    }
    Ok(())
}

pub fn validate_sha256(s: &str) -> Result<()> {
    let ok = s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if ok {
        Ok(())
    } else {
        err(
            ErrorCode::PathRejected,
            "sha256 must be 64 lowercase hex chars",
        )
    }
}
