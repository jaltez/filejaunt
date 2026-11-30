//! Chunk bitmap with run-length encoding. Own fixed-bitset (Vec<u64>).
//!
//! Invalid runs (unordered, overlapping, zero-length, out of range) are
//! BITMAP_CORRUPT — never a panic.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, Result, err};

#[derive(Debug, Clone, PartialEq)]
pub struct Bitmap {
    words: Vec<u64>,
    len: u64,
}

impl Bitmap {
    pub fn new(len: u64) -> Bitmap {
        let words = (len as usize).div_ceil(64);
        Bitmap {
            words: vec![0u64; words],
            len,
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, i: u64) -> bool {
        if i >= self.len {
            return false;
        }
        self.words[(i / 64) as usize] >> (i % 64) & 1 == 1
    }

    /// Set a bit and return true when it actually changed (0 -> 1).
    pub fn set_counted(&mut self, i: u64) -> bool {
        if i >= self.len {
            return false;
        }
        let w = &mut self.words[(i / 64) as usize];
        let bit = 1u64 << (i % 64);
        if *w & bit == 0 {
            *w |= bit;
            true
        } else {
            false
        }
    }

    pub fn set(&mut self, i: u64, v: bool) {
        if i >= self.len {
            return;
        }
        let w = &mut self.words[(i / 64) as usize];
        let bit = 1u64 << (i % 64);
        if v {
            *w |= bit;
        } else {
            *w &= !bit;
        }
    }

    pub fn count_ones(&self) -> u64 {
        self.words.iter().map(|w| w.count_ones() as u64).sum()
    }

    /// Number of bits set in the union with `other` (same length required).
    pub fn union_count(&self, other: &Bitmap) -> u64 {
        if other.words.len() != self.words.len() {
            return self.count_ones();
        }
        self.words
            .iter()
            .zip(other.words.iter())
            .map(|(a, b)| (a | b).count_ones() as u64)
            .sum()
    }

    pub fn is_full(&self) -> bool {
        if self.len == 0 {
            return true;
        }
        self.count_ones() == self.len
    }

    /// Runs of SET bits: ordered, non-overlapping, len >= 1. Word-wise:
    /// a run never costs more than one step per 64-bit word it crosses.
    pub fn to_runs(&self) -> Vec<(u64, u64)> {
        let mut runs = Vec::new();
        // start bit of the run still open, or None when the last bit seen
        // was clear
        let mut open: Option<u64> = None;
        for (wi, &word) in self.words.iter().enumerate() {
            let base = (wi * 64) as u64;
            // `w` holds the word's bits from `off` upwards (bit 0 of `w`
            // is bit `off` of the word)
            let mut w = word;
            let mut off = 0u32;
            while w != 0 {
                let zeros = w.trailing_zeros();
                if zeros > 0
                    && let Some(start) = open.take()
                {
                    // the open run ended where these zeros begin
                    runs.push((start, base + off as u64 - start));
                }
                w >>= zeros;
                off += zeros;
                if open.is_none() {
                    open = Some(base + off as u64);
                }
                let ones = w.trailing_ones();
                off += ones;
                // a shift by 64 would overflow: the word is exhausted
                w = if off == 64 { 0 } else { w >> ones };
            }
            // the rest of the word is clear: an open run ends here (a run
            // only crosses into the next word when this one ends in ones)
            if off < 64
                && let Some(start) = open.take()
            {
                runs.push((start, base + off as u64 - start));
            }
        }
        if let Some(start) = open {
            runs.push((start, self.len - start));
        }
        runs
    }

    /// Missing ranges (start, len), at most `limit` runs.
    pub fn missing_ranges(&self, limit: usize) -> Vec<(u64, u64)> {
        let mut runs = Vec::new();
        let mut i = 0u64;
        while i < self.len && runs.len() < limit {
            if !self.get(i) {
                let start = i;
                while i < self.len && !self.get(i) {
                    i += 1;
                }
                runs.push((start, i - start));
            } else {
                i += 1;
            }
        }
        runs
    }

    /// Build from runs of SET bits. BITMAP_CORRUPT on disorder/overlap/
    /// zero-len/out-of-range.
    pub fn from_runs(len: u64, runs: &[(u64, u64)]) -> Result<Bitmap> {
        let mut b = Bitmap::new(len);
        let mut prev_end = 0u64;
        for &(start, l) in runs {
            if l == 0 {
                return err(ErrorCode::BitmapCorrupt, "zero-length run");
            }
            if start < prev_end {
                return err(ErrorCode::BitmapCorrupt, "runs unordered or overlapping");
            }
            if start.saturating_add(l) > len {
                return err(ErrorCode::BitmapCorrupt, "run out of range");
            }
            b.set_range(start, l);
            prev_end = start + l;
        }
        Ok(b)
    }

    /// Set a run of bits `[start, start+len)` word-wise (clamped to `len`).
    /// Returns the number of bits that were newly set.
    pub fn set_range(&mut self, start: u64, len: u64) -> u64 {
        let end = start.saturating_add(len).min(self.len);
        if start >= end {
            return 0;
        }
        let mut added = 0u64;
        let mut i = start;
        let last = end - 1;
        while i <= last {
            let word = (i / 64) as usize;
            let bit = (i % 64) as u32;
            let take = (64 - bit as u64).min(last - i + 1);
            let mask = if take >= 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << bit
            };
            let old = self.words[word];
            self.words[word] |= mask;
            added += (self.words[word] ^ old).count_ones() as u64;
            i += take;
        }
        added
    }

    /// OR `other`'s words into self (same length required). Returns the
    /// number of bits that were newly set — O(words), never per bit.
    pub fn or_counted(&mut self, other: &Bitmap) -> u64 {
        if other.words.len() != self.words.len() {
            return 0;
        }
        let mut added = 0u64;
        for (a, b) in self.words.iter_mut().zip(other.words.iter()) {
            let old = *a;
            *a |= *b;
            added += (*a ^ old).count_ones() as u64;
        }
        added
    }

    /// Merge runs into self and report how many bits are new.
    pub fn merge_runs_counted(&mut self, runs: &[(u64, u64)]) -> Result<u64> {
        let mut prev_end = 0u64;
        let mut added = 0u64;
        for &(start, l) in runs {
            if l == 0 {
                return err(ErrorCode::BitmapCorrupt, "zero-length run");
            }
            if start < prev_end {
                return err(ErrorCode::BitmapCorrupt, "runs unordered or overlapping");
            }
            if start.saturating_add(l) > self.len {
                return err(ErrorCode::BitmapCorrupt, "run out of range");
            }
            added += self.set_range(start, l);
            prev_end = start + l;
        }
        Ok(added)
    }

    /// Merge runs into self (mark those chunks present).
    pub fn merge_runs(&mut self, runs: &[(u64, u64)]) -> Result<()> {
        self.merge_runs_counted(runs).map(|_| ())
    }

    /// First `count` unset indices at or after `from`.
    pub fn next_missing(&self, from: u64, count: usize) -> Vec<u64> {
        let mut out = Vec::new();
        let mut i = from;
        while i < self.len && out.len() < count {
            if !self.get(i) {
                out.push(i);
            }
            i += 1;
        }
        out
    }
}

/// Serializable snapshot of a bitmap (runs of set bits).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BitmapJson {
    pub len: u64,
    pub runs: Vec<(u64, u64)>,
}

impl From<&Bitmap> for BitmapJson {
    fn from(b: &Bitmap) -> Self {
        BitmapJson {
            len: b.len,
            runs: b.to_runs(),
        }
    }
}

impl BitmapJson {
    pub fn to_bitmap(&self) -> Result<Bitmap> {
        Bitmap::from_runs(self.len, &self.runs)
    }
}
