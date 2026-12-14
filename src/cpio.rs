// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! cpio: the SVR4 "newc" and "crc" formats, the old portable ASCII ("odc")
//! format and the binary format in either byte order.
//!
//! In newc and crc, the files of a hard-linked set may all but the last have
//! size 0, the data coming with the last link; those entries are given the
//! data of the one that has it.

use std::collections::HashMap;

use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::BlockSource;

use crate::num::{bad_at, parse_field, read_vec};
use crate::{Data, Entry, Kind, Limits};

const NAME: &str = "cpio";
/// Longest name accepted, in bytes.
const MAX_NAME: u64 = 64 * 1024;
/// Longest symbolic link target read.
const MAX_LINK: u64 = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Style {
    Newc,
    Odc,
    BinLe,
    BinBe,
}

struct Header {
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    mtime: i64,
    size: u64,
    name_len: u64,
    /// (device, inode) for hard link grouping.
    key: (u64, u64),
    /// Header size in bytes, before the name.
    head_len: u64,
}

fn hex8(b: &[u8], at: usize) -> Option<u64> {
    parse_field(b.get(at..at.checked_add(8)?)?, 16)
}

fn octal(b: &[u8], at: usize, len: usize) -> Option<u64> {
    parse_field(b.get(at..at.checked_add(len)?)?, 8)
}

fn word(b: &[u8], at: usize, be: bool) -> Option<u64> {
    let w: [u8; 2] = b.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u64::from(if be {
        u16::from_be_bytes(w)
    } else {
        u16::from_le_bytes(w)
    }))
}

fn style_of(head: &[u8]) -> Option<Style> {
    match head.get(..6)? {
        b"070701" | b"070702" => Some(Style::Newc),
        b"070707" => Some(Style::Odc),
        _ => match head.get(..2)? {
            [0xc7, 0x71] => Some(Style::BinLe),
            [0x71, 0xc7] => Some(Style::BinBe),
            _ => None,
        },
    }
}

fn parse_header(style: Style, b: &[u8]) -> Option<Header> {
    let u32_of = |v: u64| u32::try_from(v).ok();
    match style {
        Style::Newc => {
            let f = |i: usize| hex8(b, 6usize.checked_add(i.checked_mul(8)?)?);
            Some(Header {
                mode: u32_of(f(1)?)?,
                uid: u32_of(f(2)?)?,
                gid: u32_of(f(3)?)?,
                nlink: u32_of(f(4)?)?,
                mtime: i64::try_from(f(5)?).ok()?,
                size: f(6)?,
                name_len: f(11)?,
                key: (f(7)?.checked_shl(32)? | f(8)?, f(0)?),
                head_len: 110,
            })
        }
        Style::Odc => Some(Header {
            mode: u32_of(octal(b, 18, 6)?)?,
            uid: u32_of(octal(b, 24, 6)?)?,
            gid: u32_of(octal(b, 30, 6)?)?,
            nlink: u32_of(octal(b, 36, 6)?)?,
            mtime: i64::try_from(octal(b, 48, 11)?).ok()?,
            size: octal(b, 65, 11)?,
            name_len: octal(b, 59, 6)?,
            key: (octal(b, 6, 6)?, octal(b, 12, 6)?),
            head_len: 76,
        }),
        Style::BinLe | Style::BinBe => {
            let be = style == Style::BinBe;
            let w = |i: usize| word(b, i.checked_mul(2)?, be);
            let pair = |i: usize| Some(w(i)?.checked_shl(16)? | w(i.checked_add(1)?)?);
            Some(Header {
                mode: u32_of(w(3)?)?,
                uid: u32_of(w(4)?)?,
                gid: u32_of(w(5)?)?,
                nlink: u32_of(w(6)?)?,
                mtime: i64::try_from(pair(8)?).ok()?,
                size: pair(11)?,
                name_len: w(10)?,
                key: (w(1)?, w(2)?),
                head_len: 26,
            })
        }
    }
}

fn pad(style: Style, n: u64) -> u64 {
    let unit = if matches!(style, Style::Newc) {
        4
    } else if matches!(style, Style::Odc) {
        1
    } else {
        2
    };
    n.checked_next_multiple_of(unit).unwrap_or(n)
}

/// True when `head` (the first bytes of a file) starts like a cpio archive:
/// a magic and a whole first header with a plausible name.
pub fn sniff(head: &[u8]) -> bool {
    let Some(style) = style_of(head) else {
        return false;
    };
    let Some(h) = parse_header(style, head) else {
        return false;
    };
    if h.name_len == 0 || h.name_len > 4096 || (h.mode & 0o170_000) == 0 && h.name_len != 11 {
        return false;
    }
    let (Some(start), Some(end)) = (
        usize::try_from(h.head_len).ok(),
        h.head_len
            .checked_add(h.name_len)
            .and_then(|e| usize::try_from(e).ok()),
    ) else {
        return false;
    };
    head.get(start..end)
        .is_some_and(|name| name.last() == Some(&0))
}

/// Lists the archive in `src`.
pub fn list(src: &dyn BlockSource, limits: &Limits) -> Result<Vec<Entry>> {
    let total = src.len();
    let first = read_vec(src, 0, usize::try_from(total.min(8)).unwrap_or(0))?;
    let style = style_of(&first).ok_or_else(|| bad_at(NAME, 0, "not a cpio archive"))?;
    let mut entries: Vec<Entry> = Vec::new();
    // Hard links: key -> index of the entry that has the data.
    let mut data_of: HashMap<(u64, u64), usize> = HashMap::new();
    let mut empty_links: Vec<((u64, u64), usize)> = Vec::new();
    let mut pos = 0u64;
    loop {
        let head_len = match style {
            Style::Newc => 110,
            Style::Odc => 76,
            _ => 26,
        };
        if pos.checked_add(head_len).is_none_or(|e| e > total) {
            // A missing trailer: take what was read.
            break;
        }
        let hb = read_vec(src, pos, usize::try_from(head_len).unwrap_or(0))?;
        if style == Style::Newc && !matches!(hb.get(..6), Some(b"070701" | b"070702")) {
            return Err(bad_at(NAME, pos, "bad header magic"));
        }
        if style == Style::Odc && hb.get(..6) != Some(b"070707") {
            return Err(bad_at(NAME, pos, "bad header magic"));
        }
        let h = parse_header(style, &hb).ok_or_else(|| bad_at(NAME, pos, "unreadable header"))?;
        if h.name_len == 0 || h.name_len > MAX_NAME {
            return Err(bad_at(NAME, pos, "name length out of range"));
        }
        let name_at = pos.saturating_add(h.head_len);
        let data_at = name_at
            .checked_add(pad_after(style, h.head_len, h.name_len))
            .ok_or_else(|| bad_at(NAME, pos, "offset overflow"))?;
        let name_end = name_at.saturating_add(h.name_len);
        if name_end > total {
            return Err(bad_at(NAME, pos, "name runs past the end"));
        }
        let nb = read_vec(src, name_at, usize::try_from(h.name_len).unwrap_or(0))?;
        let name_bytes = nb.split(|&c| c == 0).next().unwrap_or(&[]);
        if name_bytes == b"TRAILER!!!" {
            break;
        }
        let next = data_at
            .checked_add(pad(style, h.size))
            .ok_or_else(|| bad_at(NAME, pos, "offset overflow"))?;
        let kind = match h.mode & 0o170_000 {
            0o100_000 => Kind::File,
            0o040_000 => Kind::Dir,
            0o120_000 => Kind::Symlink,
            _ => Kind::Other,
        };
        let mut e = Entry::new(String::from_utf8_lossy(name_bytes).into_owned(), kind);
        e.mode = Some(h.mode & 0o7777);
        e.uid = Some(h.uid);
        e.gid = Some(h.gid);
        e.mtime = Some(h.mtime);
        e.size = if kind == Kind::File { h.size } else { 0 };
        if data_at.checked_add(h.size).is_none_or(|end| end > total) && h.size > 0 {
            return Err(bad_at(NAME, pos, "data runs past the end"));
        }
        match kind {
            Kind::File => {
                if h.size > 0 {
                    e.data = Data::Stored { offset: data_at };
                    if h.nlink > 1 {
                        data_of.insert(h.key, entries.len());
                    }
                } else if h.nlink > 1 && style == Style::Newc {
                    empty_links.push((h.key, entries.len()));
                }
            }
            Kind::Symlink if h.size > 0 && h.size <= MAX_LINK => {
                let t = read_vec(src, data_at, usize::try_from(h.size).unwrap_or(0))?;
                e.link = Some(String::from_utf8_lossy(&t).into_owned());
            }
            _ => {}
        }
        if u64::try_from(entries.len()).unwrap_or(u64::MAX) >= limits.max_entries {
            return Err(bad_at(NAME, pos, "too many entries"));
        }
        entries.push(e);
        pos = next;
    }
    for (key, i) in empty_links {
        let Some(&donor) = data_of.get(&key) else {
            continue;
        };
        let (size, data) = entries
            .get(donor)
            .map(|d| (d.size, d.data))
            .unwrap_or((0, Data::None));
        if let Some(e) = entries.get_mut(i) {
            e.size = size;
            e.data = data;
        }
    }
    Ok(entries)
}

/// Bytes between the end of the fixed header and the data: the name, padded.
fn pad_after(style: Style, head_len: u64, name_len: u64) -> u64 {
    match style {
        Style::Newc => pad(style, head_len.saturating_add(name_len)).saturating_sub(head_len),
        Style::Odc => name_len,
        _ => pad(style, name_len),
    }
}
