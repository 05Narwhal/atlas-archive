// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Read-only parsers for archive formats the common libraries skip: cpio,
//! ar, CAB, LHA and StuffIt.
//!
//! Each format has a `list` function that walks the headers of a
//! [`BlockSource`](atlas_fs_core::io::block::BlockSource) and returns the
//! [`Entry`] list, and a way to get one entry's bytes: stored entries are a
//! byte range of the archive ([`Data::Stored`]), coded ones are decoded a
//! folder or an entry at a time into a `Write`.
//!
//! Archives are hostile input: every length and offset is checked, parsers
//! return errors and never panic, and every decoder is bounded by the sizes
//! the caller allows ([`Limits`]).

#![forbid(unsafe_code)]
#![warn(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
#![cfg_attr(
    test,
    allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

pub mod ar;
pub mod cab;
pub mod cpio;
pub mod lha;
mod lzx;
mod num;
pub mod sit;

#[cfg(test)]
mod tests;

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    /// A symbolic link; [`Entry::link`] is the target.
    Symlink,
    /// A device, pipe, socket or anything else without content.
    Other,
}

/// Where an entry's bytes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Data {
    /// No content (folders, links, special files).
    None,
    /// `size` bytes at this offset of the archive.
    Stored { offset: u64 },
    /// CAB: `size` bytes at this offset of the folder's decoded bytes.
    Folder { folder: u32, offset: u64 },
    /// The member with this index of the archive's own member list (LHA, StuffIt).
    Member { index: u32 },
    /// The content is in another cabinet of a set.
    Missing,
}

/// One entry of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The path as stored, with `/` or `\` separators. Hostile: the caller sanitizes it.
    pub path: String,
    pub kind: Kind,
    /// Size of the content in bytes (as declared by the archive).
    pub size: u64,
    /// Modified time as seconds since 1970-01-01.
    pub mtime: Option<i64>,
    /// True when `mtime` is a wall-clock time of the maker's zone (CAB, DOS dates), not UTC.
    pub local_time: bool,
    /// Unix mode bits when the format has them.
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Link target text; never followed.
    pub link: Option<String>,
    pub data: Data,
}

impl Entry {
    pub(crate) fn new(path: String, kind: Kind) -> Self {
        Self {
            path,
            kind,
            size: 0,
            mtime: None,
            local_time: false,
            mode: None,
            uid: None,
            gid: None,
            link: None,
            data: Data::None,
        }
    }
}

/// Caps every reader applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Most entries listed; more is an error.
    pub max_entries: u64,
    /// Most bytes one decoded folder may produce.
    pub max_output: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_output: 16 * 1024 * 1024 * 1024,
        }
    }
}

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian).
#[allow(clippy::arithmetic_side_effects)] // callers pass a validated calendar date
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m.saturating_add(9)).rem_euclid(12);
    let doy = (153_i64.saturating_mul(mp).saturating_add(2)) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

mod capabilities;
pub use capabilities::CAPABILITIES;
