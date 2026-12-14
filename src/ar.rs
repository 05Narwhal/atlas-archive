// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! ar: the common format with the GNU and BSD long name conventions. The
//! symbol tables (`/`, `/SYM64/`, `__.SYMDEF`, `__.SYMDEF SORTED`) and the
//! GNU name table (`//`) are not entries. Thin archives (`!<thin>`) are refused.

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockSource;

use crate::num::{bad_at, parse_field, read_vec};
use crate::{Data, Entry, Kind, Limits};

const NAME: &str = "ar";
const MAGIC: &[u8; 8] = b"!<arch>\n";
const THIN: &[u8; 8] = b"!<thin>\n";
const HEADER: u64 = 60;
/// Largest GNU name table or BSD long name read.
const MAX_TABLE: u64 = 16 * 1024 * 1024;

/// True when `head` starts like an ar archive.
pub fn sniff(head: &[u8]) -> bool {
    head.starts_with(MAGIC) || head.starts_with(THIN)
}

/// Lists the archive in `src`.
pub fn list(src: &dyn BlockSource, limits: &Limits) -> Result<Vec<Entry>> {
    let total = src.len();
    let magic = read_vec(src, 0, usize::try_from(total.min(8)).unwrap_or(0))?;
    if magic == THIN {
        return Err(Error::unsupported(
            "thin ar archives keep their members in other files",
        ));
    }
    if magic != MAGIC {
        return Err(bad_at(NAME, 0, "not an ar archive"));
    }
    let mut out: Vec<Entry> = Vec::new();
    let mut names: Vec<u8> = Vec::new();
    let mut pos = 8u64;
    while pos.checked_add(HEADER).is_some_and(|e| e <= total) {
        let h = read_vec(src, pos, 60)?;
        if h.get(58..60) != Some(b"`\n") {
            return Err(bad_at(NAME, pos, "bad member header"));
        }
        let field = |a: usize, b: usize| h.get(a..b).unwrap_or(&[]);
        let raw_name = field(0, 16);
        let size =
            parse_field(field(48, 58), 10).ok_or_else(|| bad_at(NAME, pos, "bad member size"))?;
        let mut data_at = pos.saturating_add(HEADER);
        let mut size = size;
        if data_at.checked_add(size).is_none_or(|e| e > total) {
            return Err(bad_at(NAME, pos, "member runs past the end"));
        }
        let next = data_at
            .checked_add(size)
            .and_then(|e| e.checked_next_multiple_of(2))
            .ok_or_else(|| bad_at(NAME, pos, "offset overflow"))?;
        let trimmed = trim_end(raw_name);
        let mut name: Option<String> = None;
        let mut skip = false;
        if trimmed == b"//" {
            if size > MAX_TABLE {
                return Err(bad_at(NAME, pos, "name table too large"));
            }
            names = read_vec(src, data_at, usize::try_from(size).unwrap_or(0))?;
            skip = true;
        } else if matches!(
            trimmed,
            b"/" | b"/SYM64/"
                | b"__.SYMDEF"
                | b"__.SYMDEF SORTED"
                | b"__.SYMDEF_64"
                | b"__.SYMDEF_64 SORTED"
        ) {
            skip = true;
        } else if let Some(rest) = trimmed.strip_prefix(b"#1/") {
            // BSD: the name is the first N bytes of the data, N counted in the size.
            let n =
                parse_field(rest, 10).ok_or_else(|| bad_at(NAME, pos, "bad BSD name length"))?;
            if n > size || n > MAX_TABLE {
                return Err(bad_at(NAME, pos, "BSD name longer than the member"));
            }
            let nb = read_vec(src, data_at, usize::try_from(n).unwrap_or(0))?;
            let nb = nb.split(|&c| c == 0).next().unwrap_or(&[]);
            name = Some(String::from_utf8_lossy(nb).into_owned());
            data_at = data_at.saturating_add(n);
            size = size.saturating_sub(n);
        } else if trimmed.first() == Some(&b'/') && trimmed.len() > 1 {
            // GNU: "/offset" into the name table.
            let off = parse_field(trimmed.get(1..).unwrap_or(&[]), 10)
                .and_then(|o| usize::try_from(o).ok())
                .ok_or_else(|| bad_at(NAME, pos, "bad GNU name offset"))?;
            let tail = names
                .get(off..)
                .ok_or_else(|| bad_at(NAME, pos, "name offset past the table"))?;
            let end = tail
                .iter()
                .position(|&c| c == b'\n' || c == 0)
                .unwrap_or(tail.len());
            let n = tail.get(..end).unwrap_or(&[]);
            name = Some(String::from_utf8_lossy(n.strip_suffix(b"/").unwrap_or(n)).into_owned());
        } else {
            let n = trimmed.strip_suffix(b"/").unwrap_or(trimmed);
            name = Some(String::from_utf8_lossy(n).into_owned());
        }
        if !skip {
            if u64::try_from(out.len()).unwrap_or(u64::MAX) >= limits.max_entries {
                return Err(bad_at(NAME, pos, "too many entries"));
            }
            let mut e = Entry::new(name.unwrap_or_default(), Kind::File);
            e.size = size;
            e.mtime = parse_field(field(16, 28), 10).and_then(|v| i64::try_from(v).ok());
            e.uid = parse_field(field(28, 34), 10).and_then(|v| u32::try_from(v).ok());
            e.gid = parse_field(field(34, 40), 10).and_then(|v| u32::try_from(v).ok());
            e.mode = parse_field(field(40, 48), 8).and_then(|v| u32::try_from(v & 0o7777).ok());
            if size > 0 {
                e.data = Data::Stored { offset: data_at };
            }
            out.push(e);
        }
        pos = next;
    }
    Ok(out)
}

fn trim_end(b: &[u8]) -> &[u8] {
    let n = b
        .iter()
        .rposition(|&c| c != b' ')
        .map_or(0, |i| i.saturating_add(1));
    b.get(..n).unwrap_or(&[])
}
