// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Checked field access for hostile bytes, and the error constructors.

use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location};
use atlas_fs_core::io::block::BlockSource;

/// A damaged structure of `what` (the format's name).
pub(crate) fn bad(what: &'static str, why: &'static str) -> Error {
    Error::Corrupt(Corruption::new(
        what,
        Location::Unspecified,
        CorruptKind::Other(why),
    ))
}

/// A damaged structure at a byte offset.
pub(crate) fn bad_at(what: &'static str, offset: u64, why: &'static str) -> Error {
    Error::Corrupt(Corruption::new(
        what,
        Location::Byte(offset),
        CorruptKind::Other(why),
    ))
}

pub(crate) fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Reads `len` bytes at `offset`, or fails when they are past the end.
pub(crate) fn read_vec(
    src: &dyn BlockSource,
    offset: u64,
    len: usize,
) -> atlas_fs_core::error::Result<Vec<u8>> {
    let mut v = vec![0u8; len];
    src.read_at(offset, &mut v)?;
    Ok(v)
}

/// Text field of `b` as a number in `radix`, ignoring spaces and NULs around it.
pub(crate) fn parse_field(b: &[u8], radix: u32) -> Option<u64> {
    let s = std::str::from_utf8(b).ok()?;
    let s = s.trim_matches(|c: char| c == ' ' || c == '\0');
    if s.is_empty() {
        return None;
    }
    u64::from_str_radix(s, radix).ok()
}
