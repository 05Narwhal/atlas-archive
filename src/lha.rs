// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! LHA / LZH archives: header levels 0 to 3 and the methods `-lh0-` (stored),
//! `-lhd-` (folder), `-lh4-` to `-lh7-` (an LZ77 window with Huffman coded
//! literals, lengths and distances in blocks, 4 to 64 KiB of window).
//! Other methods (`-lh1-` to `-lh3-`, `-lzs-`, `-lz5-`) list but do not open.
//!
//! The format notes used are Haruhiko Okumura's description of the LZHUF
//! family and the published header layout; no implementation was read.

use std::io::Write;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockSource;

use crate::num::{bad, bad_at, le16, le32, read_vec};
use crate::{Data, Entry, Kind, Limits, days_from_civil};

const NAME: &str = "lha";
/// The largest header read (level 3 allows 4 GiB; real ones are tiny).
const MAX_HEADER: u64 = 1024 * 1024;
const NC: usize = 510;
const NT: usize = 19;

/// True when `head` starts like an LHA archive.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: shifts under 32, counts under 512, window masks
pub fn sniff(head: &[u8]) -> bool {
    let m = head.get(2..7).unwrap_or(&[]);
    if m.len() != 5 || m[0] != b'-' || m[4] != b'-' || m[1] != b'l' || !matches!(m[2], b'h' | b'z')
    {
        return false;
    }
    match head.get(20) {
        Some(0 | 1) => {
            let size = usize::from(head[0]);
            size >= 19
                && head
                    .get(2..2 + size)
                    .is_none_or(|h| h.iter().fold(0u8, |a, &b| a.wrapping_add(b)) == head[1])
        }
        Some(2 | 3) => true,
        _ => false,
    }
}

#[derive(Debug, Clone)]
struct Member {
    offset: u64,
    packed: u64,
    size: u64,
    method: [u8; 5],
    crc: u16,
}

/// A parsed archive.
#[derive(Debug, Clone)]
pub struct Lha {
    entries: Vec<Entry>,
    members: Vec<Member>,
}

impl Lha {
    /// Reads every header of the archive in `src`. No data is decoded.
    #[allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::indexing_slicing
    )] // bounded: offsets checked against the archive length, counts under 512
    pub fn parse(src: &dyn BlockSource, limits: &Limits) -> Result<Self> {
        let total = src.len();
        let mut entries = Vec::new();
        let mut members = Vec::new();
        let mut pos = 0u64;
        while pos < total {
            let first = read_vec(src, pos, 2.min(usize::try_from(total - pos).unwrap_or(2)))?;
            if first.first() == Some(&0) {
                break;
            }
            if first.len() < 2 {
                break;
            }
            let (e, m, next) = read_header(src, pos, total)?;
            if u64::try_from(entries.len()).unwrap_or(u64::MAX) >= limits.max_entries {
                return Err(bad_at(NAME, pos, "too many entries"));
            }
            let mut e = e;
            if e.kind == Kind::File && matches!(e.data, Data::Member { .. }) {
                e.data = Data::Member {
                    index: u32::try_from(entries.len()).unwrap_or(u32::MAX),
                };
            }
            if next <= pos {
                return Err(bad_at(NAME, pos, "header does not advance"));
            }
            entries.push(e);
            members.push(m);
            pos = next;
        }
        Ok(Self { entries, members })
    }

    /// The entries. An entry's position here is its member index.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The method string of member `index`, such as `-lh5-`.
    pub fn method(&self, index: usize) -> Option<[u8; 5]> {
        self.members.get(index).map(|m| m.method)
    }

    /// Decodes member `index` into `out`, checking its CRC.
    pub fn extract(&self, src: &dyn BlockSource, index: usize, out: &mut dyn Write) -> Result<()> {
        let m = self
            .members
            .get(index)
            .ok_or_else(|| bad(NAME, "no such member"))?;
        let packed = read_vec(
            src,
            m.offset,
            usize::try_from(m.packed).map_err(|_| bad(NAME, "packed size"))?,
        )?;
        let mut crc = Crc16Writer {
            inner: out,
            crc: 0,
            n: 0,
        };
        match &m.method {
            b"-lh0-" => {
                if m.packed != m.size {
                    return Err(bad(NAME, "stored sizes differ"));
                }
                io(crc.write_all(&packed))?;
            }
            b"-lh4-" => decode(&packed, 12, 13, 4, m.size, &mut crc)?,
            b"-lh5-" => decode(&packed, 13, 14, 4, m.size, &mut crc)?,
            b"-lh6-" => decode(&packed, 15, 16, 5, m.size, &mut crc)?,
            b"-lh7-" => decode(&packed, 16, 17, 5, m.size, &mut crc)?,
            other => {
                return Err(Error::unsupported(format!(
                    "LHA method {}",
                    String::from_utf8_lossy(other)
                )));
            }
        }
        if crc.crc != m.crc {
            return Err(bad(NAME, "data CRC mismatch"));
        }
        Ok(())
    }
}

fn io(r: std::io::Result<()>) -> Result<()> {
    r.map_err(|e| Error::unsupported(format!("writing decoded bytes: {e}")))
}

struct Crc16Writer<'a> {
    inner: &'a mut dyn Write,
    crc: u16,
    n: u64,
}

impl Write for Crc16Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write_all(buf)?;
        self.crc = crc16(self.crc, buf);
        self.n = self.n.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// CRC-16 with the reflected polynomial 0xA001, as LHA uses.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: shifts under 32, counts under 512, window masks
pub fn crc16(mut crc: u16, data: &[u8]) -> u16 {
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: shifts under 32, counts under 512, window masks
fn dos_time(v: u32) -> Option<i64> {
    let (date, time) = ((v >> 16) as u16, v as u16);
    let (day, month, year) = (
        i64::from(date & 31),
        i64::from((date >> 5) & 15),
        i64::from(date >> 9) + 1980,
    );
    let (sec, min, hour) = (
        i64::from(time & 31) * 2,
        i64::from((time >> 5) & 63),
        i64::from(time >> 11),
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || sec > 59 || min > 59 || hour > 23 {
        return None;
    }
    Some(days_from_civil(year, month, day).saturating_mul(86_400) + hour * 3600 + min * 60 + sec)
}

/// One header at `pos`: the entry, its member and the offset of the next header.
#[allow(
    clippy::needless_late_init,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // header offsets are fixed and read from a buffer of checked length
fn read_header(src: &dyn BlockSource, pos: u64, total: u64) -> Result<(Entry, Member, u64)> {
    let head = read_vec(
        src,
        pos,
        usize::try_from(total.saturating_sub(pos).min(32)).unwrap_or(0),
    )?;
    let level = *head
        .get(20)
        .ok_or_else(|| bad_at(NAME, pos, "header cut short"))?;
    if !matches!(level, 0..=3) || head.get(2) != Some(&b'-') || head.get(6) != Some(&b'-') {
        return Err(bad_at(NAME, pos, "not an LHA header"));
    }
    let mut method = [0u8; 5];
    method.copy_from_slice(
        head.get(2..7)
            .ok_or_else(|| bad_at(NAME, pos, "header cut short"))?,
    );
    let f32_ = |at| le32(&head, at).ok_or_else(|| bad_at(NAME, pos, "header cut short"));
    let (packed_field, size) = (u64::from(f32_(7)?), u64::from(f32_(11)?));
    let stamp = f32_(15)?;
    let mut path_name: Vec<u8> = Vec::new();
    let dir_name: Vec<u8> = Vec::new();
    let crc;
    let header_len;
    let mut first_ext: u64 = 0;
    match level {
        0 | 1 => {
            let size_byte = u64::from(head[0]);
            let all = read_vec(
                src,
                pos,
                usize::try_from(size_byte + 2).map_err(|_| bad(NAME, "size"))?,
            )?;
            if all.iter().skip(2).fold(0u8, |a, &b| a.wrapping_add(b)) != head[1] {
                return Err(bad_at(NAME, pos, "header checksum mismatch"));
            }
            let name_len = usize::from(
                *all.get(21)
                    .ok_or_else(|| bad_at(NAME, pos, "header cut short"))?,
            );
            path_name = all
                .get(22..22 + name_len)
                .ok_or_else(|| bad_at(NAME, pos, "name past header"))?
                .to_vec();
            crc = le16(&all, 22 + name_len).unwrap_or(0);
            if level == 1 {
                // os id at +2, then the first extended header size.
                first_ext = u64::from(le16(&all, 22 + name_len + 3).unwrap_or(0));
            }
            header_len = size_byte + 2;
        }
        2 => {
            header_len = u64::from(le16(&head, 0).unwrap_or(0));
            if header_len < 26 {
                return Err(bad_at(NAME, pos, "header shorter than its fixed part"));
            }
            let all = read_vec(
                src,
                pos,
                usize::try_from(header_len.min(MAX_HEADER)).map_err(|_| bad(NAME, "size"))?,
            )?;
            crc = le16(&all, 21).unwrap_or(0);
            first_ext = u64::from(le16(&all, 24).unwrap_or(0));
            return finish_ext(
                src,
                pos,
                total,
                &all,
                26,
                first_ext,
                false,
                header_len,
                packed_field,
                size,
                method,
                crc,
                Some(i64::from(stamp)),
                path_name,
                dir_name,
            );
        }
        _ => {
            // Level 3: a 4-byte word size (4), then the 32-bit header size at 24.
            let all_head = read_vec(
                src,
                pos,
                32.min(usize::try_from(total.saturating_sub(pos)).unwrap_or(32)),
            )?;
            header_len = u64::from(
                le32(&all_head, 24).ok_or_else(|| bad_at(NAME, pos, "header cut short"))?,
            );
            if header_len < 32 {
                return Err(bad_at(NAME, pos, "header shorter than its fixed part"));
            }
            if header_len > MAX_HEADER {
                return Err(bad_at(NAME, pos, "header too large"));
            }
            let all = read_vec(src, pos, usize::try_from(header_len).unwrap_or(0))?;
            crc = le16(&all, 21).unwrap_or(0);
            first_ext = u64::from(le32(&all, 28).unwrap_or(0));
            return finish_ext(
                src,
                pos,
                total,
                &all,
                32,
                first_ext,
                true,
                header_len,
                packed_field,
                size,
                method,
                crc,
                Some(i64::from(stamp)),
                path_name,
                dir_name,
            );
        }
    }
    // Levels 0 and 1.
    let mut ext = ExtInfo::default();
    let mut ext_bytes = 0u64;
    if level == 1 {
        let (bytes, info) = walk_ext(src, pos + header_len, total, first_ext, false)?;
        ext_bytes = bytes;
        ext = info;
    }
    let packed = packed_field
        .checked_sub(ext_bytes)
        .ok_or_else(|| bad_at(NAME, pos, "extension longer than data"))?;
    let data_at = pos + header_len + ext_bytes;
    build(
        pos,
        total,
        data_at,
        packed,
        size,
        method,
        crc,
        path_name,
        ext,
        Some(stamp),
        None,
    )
}

#[derive(Default)]
struct ExtInfo {
    file: Option<Vec<u8>>,
    dir: Option<Vec<u8>>,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<i64>,
}

/// Walks extended headers starting with one of `first` bytes at `at`; returns bytes covered.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: offsets checked against the archive length, counts under 512
fn walk_ext(
    src: &dyn BlockSource,
    at: u64,
    total: u64,
    first: u64,
    wide: bool,
) -> Result<(u64, ExtInfo)> {
    let mut info = ExtInfo::default();
    let mut size = first;
    let mut pos = at;
    let mut covered = 0u64;
    let mut count = 0;
    let field = if wide { 4u64 } else { 2 };
    while size != 0 {
        count += 1;
        if count > 1000 || size < 3 + field || size > MAX_HEADER || pos.saturating_add(size) > total
        {
            return Err(bad_at(NAME, pos, "bad extended header"));
        }
        let b = read_vec(src, pos, usize::try_from(size).unwrap_or(0))?;
        let body = b
            .get(1..b.len().saturating_sub(usize::try_from(field).unwrap_or(2)))
            .unwrap_or(&[]);
        let next = if wide {
            u64::from(le32(&b, b.len() - 4).unwrap_or(0))
        } else {
            u64::from(le16(&b, b.len() - 2).unwrap_or(0))
        };
        match b.first() {
            Some(0x01) => info.file = Some(body.to_vec()),
            Some(0x02) => info.dir = Some(body.to_vec()),
            Some(0x50) => info.mode = le16(body, 0).map(u32::from),
            Some(0x51) => {
                info.gid = le16(body, 0).map(u32::from);
                info.uid = le16(body, 2).map(u32::from);
            }
            Some(0x54) => info.mtime = le32(body, 0).map(i64::from),
            _ => {}
        }
        covered += size;
        pos += size;
        size = next;
    }
    Ok((covered, info))
}

#[allow(clippy::too_many_arguments)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: offsets checked against the archive length, counts under 512
fn finish_ext(
    src: &dyn BlockSource,
    pos: u64,
    total: u64,
    _all: &[u8],
    _ext_at: usize,
    first_ext: u64,
    wide: bool,
    header_len: u64,
    packed: u64,
    size: u64,
    method: [u8; 5],
    crc: u16,
    stamp: Option<i64>,
    path_name: Vec<u8>,
    _dir: Vec<u8>,
) -> Result<(Entry, Member, u64)> {
    // Extended headers are inside the header length at levels 2 and 3, starting right after the fixed part.
    let fixed = if wide { 32 } else { 26 };
    let (_, info) = walk_ext(src, pos + fixed, total, first_ext, wide)?;
    let data_at = pos + header_len;
    build(
        pos, total, data_at, packed, size, method, crc, path_name, info, None, stamp,
    )
}

#[allow(clippy::too_many_arguments)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: offsets checked against the archive length, counts under 512
fn build(
    pos: u64,
    total: u64,
    data_at: u64,
    packed: u64,
    size: u64,
    method: [u8; 5],
    crc: u16,
    base_name: Vec<u8>,
    info: ExtInfo,
    dos_stamp: Option<u32>,
    unix_stamp: Option<i64>,
) -> Result<(Entry, Member, u64)> {
    let next = data_at
        .checked_add(packed)
        .ok_or_else(|| bad_at(NAME, pos, "offset overflow"))?;
    if next > total {
        return Err(bad_at(NAME, pos, "data runs past the end"));
    }
    let mut name = info.file.unwrap_or(base_name);
    let mut dir = info.dir.unwrap_or_default();
    // The 0xff byte separates folder names in the extended folder header.
    for b in &mut dir {
        if *b == 0xff {
            *b = b'/';
        }
    }
    let mut link = None;
    let is_dir = &method == b"-lhd-";
    let mode = info.mode;
    if mode.is_some_and(|m| m & 0o170_000 == 0o120_000)
        && let Some(i) = name.iter().position(|&c| c == b'|')
    {
        link = Some(String::from_utf8_lossy(name.get(i + 1..).unwrap_or(&[])).into_owned());
        name.truncate(i);
    }
    let mut path = String::from_utf8_lossy(&dir).into_owned();
    path.push_str(&String::from_utf8_lossy(&name));
    let kind = if is_dir || (mode.is_some_and(|m| m & 0o170_000 == 0o040_000)) {
        Kind::Dir
    } else if link.is_some() {
        Kind::Symlink
    } else {
        Kind::File
    };
    let mut e = Entry::new(path, kind);
    e.mode = mode.map(|m| m & 0o7777);
    e.uid = info.uid;
    e.gid = info.gid;
    e.link = link;
    match (info.mtime, unix_stamp, dos_stamp) {
        (Some(t), _, _) | (None, Some(t), _) => e.mtime = Some(t),
        (None, None, Some(d)) => {
            e.mtime = dos_time(d);
            e.local_time = true;
        }
        _ => {}
    }
    if kind == Kind::File {
        e.size = size;
        e.data = if &method == b"-lh0-" && packed == size {
            Data::Stored { offset: data_at }
        } else {
            Data::Member { index: u32::MAX }
        };
    }
    let m = Member {
        offset: data_at,
        packed,
        size,
        method,
        crc,
    };
    Ok((e, m, next))
}

// ---- the decoder ----

struct Bits<'a> {
    data: &'a [u8],
    pos: u64,
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: shifts under 32, counts under 512, window masks
impl Bits<'_> {
    /// The next `n` (at most 16) bits, zero padded past the end.
    fn peek(&self, n: u32) -> u32 {
        let byte = usize::try_from(self.pos >> 3).unwrap_or(usize::MAX);
        let mut v = 0u32;
        for i in 0..4 {
            v = (v << 8) | u32::from(self.data.get(byte.saturating_add(i)).copied().unwrap_or(0));
        }
        let shift = 32 - n - (self.pos & 7) as u32;
        (v >> shift) & ((1u32 << n) - 1)
    }

    fn skip(&mut self, n: u32) -> Result<()> {
        self.pos += u64::from(n);
        if self.pos > (self.data.len() as u64) * 8 + 16 {
            return Err(bad(NAME, "compressed data ends early"));
        }
        Ok(())
    }

    fn get(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.peek(n);
        self.skip(n)?;
        Ok(v)
    }
}

/// A canonical prefix code, codes of at most 16 bits.
struct Huff {
    count: [u16; 17],
    symbols: Vec<u16>,
    /// A code table with no lengths: every code is this symbol, with no bits.
    only: Option<u16>,
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: offsets checked against the archive length, counts under 512
impl Huff {
    fn single(sym: u16) -> Self {
        Self {
            count: [0; 17],
            symbols: Vec::new(),
            only: Some(sym),
        }
    }

    fn new(lens: &[u8]) -> Result<Self> {
        let mut count = [0u16; 17];
        for &l in lens {
            let c = count
                .get_mut(usize::from(l))
                .ok_or_else(|| bad(NAME, "code length over 16"))?;
            *c += 1;
        }
        count[0] = 0;
        let mut kraft = 0u32;
        for (len, &c) in count.iter().enumerate().skip(1) {
            kraft += u32::from(c) << (16 - len);
        }
        if kraft > 1 << 16 {
            return Err(bad(NAME, "over-subscribed code"));
        }
        let mut symbols: Vec<u16> = Vec::new();
        for len in 1..=16u8 {
            for (s, &l) in lens.iter().enumerate() {
                if l == len {
                    symbols.push(s as u16);
                }
            }
        }
        Ok(Self {
            count,
            symbols,
            only: None,
        })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16> {
        if let Some(s) = self.only {
            return Ok(s);
        }
        let v = bits.peek(16);
        let (mut code, mut first, mut index) = (0u32, 0u32, 0u32);
        for len in 1..=16usize {
            code = (code << 1) | ((v >> (16 - len)) & 1);
            let c = u32::from(self.count[len]);
            if code.wrapping_sub(first) < c && code >= first {
                bits.skip(len as u32)?;
                return self
                    .symbols
                    .get((index + code - first) as usize)
                    .copied()
                    .ok_or_else(|| bad(NAME, "bad code"));
            }
            index += c;
            first = (first + c) << 1;
        }
        Err(bad(NAME, "unassigned code"))
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: shifts under 32, counts under 512, window masks
fn read_pt(bits: &mut Bits<'_>, nn: usize, nbit: u32, special: Option<usize>) -> Result<Huff> {
    let n = bits.get(nbit)? as usize;
    if n == 0 {
        return Ok(Huff::single(bits.get(nbit)? as u16));
    }
    if n > nn {
        return Err(bad(NAME, "too many code lengths"));
    }
    let mut lens = vec![0u8; nn];
    let mut i = 0;
    while i < n {
        let mut c = bits.peek(3) as u8;
        if c == 7 {
            let mut mask = 1u32 << 12;
            let rest = bits.peek(16);
            while rest & mask != 0 {
                mask >>= 1;
                c += 1;
                if c > 16 {
                    return Err(bad(NAME, "code length over 16"));
                }
            }
            bits.skip(u32::from(c) - 3)?;
        } else {
            bits.skip(3)?;
        }
        *lens
            .get_mut(i)
            .ok_or_else(|| bad(NAME, "code lengths overrun"))? = c;
        i += 1;
        if Some(i) == special {
            let z = bits.get(2)? as usize;
            i += z;
            if i > n {
                return Err(bad(NAME, "code lengths overrun"));
            }
        }
    }
    Huff::new(&lens)
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: shifts under 32, counts under 512, window masks
fn read_c(bits: &mut Bits<'_>, t: &Huff) -> Result<Huff> {
    let n = bits.get(9)? as usize;
    if n == 0 {
        return Ok(Huff::single(bits.get(9)? as u16));
    }
    if n > NC {
        return Err(bad(NAME, "too many code lengths"));
    }
    let mut lens = vec![0u8; NC];
    let mut i = 0;
    while i < n {
        let c = t.decode(bits)?;
        if c <= 2 {
            let run = match c {
                0 => 1,
                1 => bits.get(4)? as usize + 3,
                _ => bits.get(9)? as usize + 20,
            };
            i += run;
            if i > n {
                return Err(bad(NAME, "code lengths overrun"));
            }
        } else {
            *lens
                .get_mut(i)
                .ok_or_else(|| bad(NAME, "code lengths overrun"))? = (c - 2) as u8;
            i += 1;
        }
    }
    Huff::new(&lens)
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)] // bounded: shifts under 32, counts under 512, window masks
fn decode(
    input: &[u8],
    dicbit: u32,
    np: usize,
    pbit: u32,
    size: u64,
    out: &mut dyn Write,
) -> Result<()> {
    let dic = 1usize << dicbit;
    let mut window = vec![b' '; dic];
    let mut wpos = 0usize;
    let mut bits = Bits {
        data: input,
        pos: 0,
    };
    let mut chunk: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut produced = 0u64;
    let mut block = 0u32;
    let (mut c_code, mut p_code) = (Huff::single(0), Huff::single(0));
    while produced < size {
        if block == 0 {
            block = bits.get(16)?;
            if block == 0 {
                return Err(bad(NAME, "empty block"));
            }
            let t = read_pt(&mut bits, NT, 5, Some(3))?;
            c_code = read_c(&mut bits, &t)?;
            p_code = read_pt(&mut bits, np, pbit, None)?;
        }
        block -= 1;
        let c = usize::from(c_code.decode(&mut bits)?);
        if c < 256 {
            let b = c as u8;
            if let Some(w) = window.get_mut(wpos) {
                *w = b;
            }
            wpos = (wpos + 1) & (dic - 1);
            chunk.push(b);
            produced += 1;
        } else {
            let len = (c - 256 + 3) as u64;
            let mut j = u32::from(p_code.decode(&mut bits)?);
            if j != 0 {
                j = (1u32 << (j - 1)) + bits.get(j - 1)?;
            }
            let mut from = (wpos + dic - 1 - (j as usize & (dic - 1))) & (dic - 1);
            let take = len.min(size - produced);
            for _ in 0..take {
                let b = window.get(from).copied().unwrap_or(b' ');
                if let Some(w) = window.get_mut(wpos) {
                    *w = b;
                }
                wpos = (wpos + 1) & (dic - 1);
                from = (from + 1) & (dic - 1);
                chunk.push(b);
            }
            produced += take;
        }
        if chunk.len() >= 60 * 1024 {
            io(out.write_all(&chunk))?;
            chunk.clear();
        }
    }
    io(out.write_all(&chunk))
}
