// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! StuffIt archives: the classic `SIT!` container (22-byte header, 112-byte entry headers) and
//! the StuffIt 5 container (`StuffIt (c)1997-...`, `0xA5A5A5A5` entry headers).
//!
//! Methods: 0 (stored), 1 (RLE90), 2 (LZW, 14 bits as `compress`), 3 (Huffman), 5 (LZAH), 13 and 15
//! (Arsenic, StuffIt 5). Methods 6, 8 and 14 and encrypted forks list fine and fail at extraction
//! with an "unsupported" error; a password-protected StuffIt 5 archive is refused as a whole.
//! Every fork except Arsenic (which checks itself) is verified against its stored CRC-16 when
//! extracted.
//!
//! A file has up to two forks. The data fork is the entry `name`; a non-empty resource fork is the
//! entry `name.rsrc` (the convention of `unar`).

use std::io::Write;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockSource;
use compcol::Algorithm as _;

use crate::lha::crc16;
use crate::num::{bad, bad_at, read_vec};
use crate::{Data, Entry, Kind, Limits};

const NAME: &str = "stuffit";
/// Seconds from 1904-01-01 (the Mac epoch) to 1970-01-01.
const MAC_EPOCH: i64 = 2_082_844_800;
const CLASSIC_HEADER: u64 = 22;
const CLASSIC_ENTRY: u64 = 112;
const MAX_NAME: usize = 4096;

/// True when `head` starts like a StuffIt archive of either generation.
pub fn sniff(head: &[u8]) -> bool {
    classic_magic(head) || head.starts_with(b"StuffIt (c)1997-")
}

fn classic_magic(head: &[u8]) -> bool {
    let first = head.get(0..4).unwrap_or(&[]);
    matches!(
        first,
        b"SIT!" | b"ST46" | b"ST50" | b"ST60" | b"ST65" | b"STin" | b"STi2" | b"STi3" | b"STi4"
    ) && head.get(10..14) == Some(b"rLau")
}

#[derive(Debug, Clone)]
struct Member {
    offset: u64,
    packed: u64,
    size: u64,
    /// The method byte as stored (low nibble the method, `0x10` encrypted).
    method: u8,
    crc: u16,
}

/// A parsed archive.
#[derive(Debug, Clone)]
pub struct Sit {
    entries: Vec<Entry>,
    members: Vec<Member>,
}

fn be16(b: &[u8], at: usize) -> u16 {
    at.checked_add(2)
        .and_then(|e| b.get(at..e))
        .and_then(|s| s.try_into().ok())
        .map_or(0, u16::from_be_bytes)
}

fn be32(b: &[u8], at: usize) -> u32 {
    at.checked_add(4)
        .and_then(|e| b.get(at..e))
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_be_bytes)
}

fn mac_time(t: u32) -> Option<i64> {
    (t != 0).then(|| i64::from(t).saturating_sub(MAC_EPOCH))
}

/// MacRoman bytes 0x80 to 0xFF.
const MAC_ROMAN: [char; 128] = [
    'Ä', 'Å', 'Ç', 'É', 'Ñ', 'Ö', 'Ü', 'á', 'à', 'â', 'ä', 'ã', 'å', 'ç', 'é', 'è', 'ê', 'ë', 'í',
    'ì', 'î', 'ï', 'ñ', 'ó', 'ò', 'ô', 'ö', 'õ', 'ú', 'ù', 'û', 'ü', '†', '°', '¢', '£', '§', '•',
    '¶', 'ß', '®', '©', '™', '´', '¨', '≠', 'Æ', 'Ø', '∞', '±', '≤', '≥', '¥', 'µ', '∂', '∑', '∏',
    'π', '∫', 'ª', 'º', 'Ω', 'æ', 'ø', '¿', '¡', '¬', '√', 'ƒ', '≈', '∆', '«', '»', '…', '\u{a0}',
    'À', 'Ã', 'Õ', 'Œ', 'œ', '–', '—', '“', '”', '‘', '’', '÷', '◊', 'ÿ', 'Ÿ', '⁄', '€', '‹', '›',
    'ﬁ', 'ﬂ', '‡', '·', '‚', '„', '‰', 'Â', 'Ê', 'Á', 'Ë', 'È', 'Í', 'Î', 'Ï', 'Ì', 'Ó', 'Ô',
    '\u{f8ff}', 'Ò', 'Ú', 'Û', 'Ù', 'ı', 'ˆ', '˜', '¯', '˘', '˙', '˚', '¸', '˝', '˛', 'ˇ',
];

fn mac_name(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            b'/' => ':',
            0 => '_',
            0x20..=0x7f => char::from(c),
            0x80..=0xff => MAC_ROMAN
                .get(usize::from(c).saturating_sub(0x80))
                .copied()
                .unwrap_or('\u{fffd}'),
            _ => '_',
        })
        .collect()
}

/// Adds the entries of a file with its forks (data fork, then a resource fork).
#[allow(clippy::too_many_arguments)]
fn push_file(
    entries: &mut Vec<Entry>,
    members: &mut Vec<Member>,
    path: &str,
    mtime: Option<i64>,
    data: Member,
    rsrc: Member,
    limits: &Limits,
) -> Result<()> {
    let n = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    let want = u64::from(data.size > 0 || rsrc.size == 0).saturating_add(u64::from(rsrc.size > 0));
    if n.saturating_add(want) > limits.max_entries {
        return Err(bad(NAME, "too many entries"));
    }
    for (m, suffix) in [(data, ""), (rsrc, ".rsrc")] {
        let is_rsrc = !suffix.is_empty();
        if (is_rsrc && m.size == 0) || (!is_rsrc && m.size == 0 && entries_has_rsrc(&m)) {
            continue;
        }
        let mut e = Entry::new(format!("{path}{suffix}"), Kind::File);
        e.size = m.size;
        e.mtime = mtime;
        e.local_time = true;
        e.data = Data::Member {
            index: u32::try_from(members.len()).unwrap_or(u32::MAX),
        };
        entries.push(e);
        members.push(m);
    }
    Ok(())
}

/// Placeholder for the "empty data fork of a file that has a resource fork" rule: such a data
/// fork is not listed. The caller marks that case by an empty `packed`/`size` pair with method
/// `0xff`.
fn entries_has_rsrc(m: &Member) -> bool {
    m.method == 0xff
}

impl Sit {
    /// Reads every entry header of the archive in `src`. No data is decoded.
    pub fn parse(src: &dyn BlockSource, limits: &Limits) -> Result<Self> {
        let head = read_vec(src, 0, 22.min(usize::try_from(src.len()).unwrap_or(22)))?;
        if classic_magic(&head) {
            Self::parse_classic(src, limits)
        } else if head.starts_with(b"StuffIt (c)1997-") {
            Self::parse_v5(src, limits)
        } else {
            Err(bad(NAME, "not a StuffIt archive"))
        }
    }

    fn parse_classic(src: &dyn BlockSource, limits: &Limits) -> Result<Self> {
        let total = src.len();
        let mut entries = Vec::new();
        let mut members = Vec::new();
        let mut dirs: Vec<String> = Vec::new();
        let mut pos = CLASSIC_HEADER;
        while pos.checked_add(CLASSIC_ENTRY).is_some_and(|e| e <= total) {
            let h = read_vec(src, pos, 112)?;
            let rm = h.first().copied().unwrap_or(0);
            let dm = h.get(1).copied().unwrap_or(0);
            let name_len = usize::from(h.get(2).copied().unwrap_or(0)).min(63);
            let name = mac_name(h.get(3..name_len.saturating_add(3)).unwrap_or(&[]));
            let mtime = mac_time(be32(&h, 80));
            let folder = |m: u8, v: u8| m & 0x6f == v;
            pos = pos.saturating_add(CLASSIC_ENTRY);
            if folder(rm, 0x20) || folder(dm, 0x20) {
                if dirs.len() >= 256 {
                    return Err(bad_at(NAME, pos, "folders nested too deep"));
                }
                let mut path = dirs.last().map(|p| format!("{p}/")).unwrap_or_default();
                path.push_str(&name);
                if u64::try_from(entries.len()).unwrap_or(u64::MAX) >= limits.max_entries {
                    return Err(bad(NAME, "too many entries"));
                }
                let mut e = Entry::new(path.clone(), Kind::Dir);
                e.mtime = mtime;
                e.local_time = true;
                entries.push(e);
                dirs.push(path);
                continue;
            }
            if folder(rm, 0x21) || folder(dm, 0x21) {
                dirs.pop();
                continue;
            }
            let (r_unc, d_unc) = (u64::from(be32(&h, 84)), u64::from(be32(&h, 88)));
            let (r_comp, d_comp) = (u64::from(be32(&h, 92)), u64::from(be32(&h, 96)));
            let r_off = pos;
            let d_off = r_off.saturating_add(r_comp);
            let end = d_off.saturating_add(d_comp);
            if end > total {
                return Err(bad_at(NAME, pos, "fork runs past the end"));
            }
            let mut path = dirs.last().map(|p| format!("{p}/")).unwrap_or_default();
            path.push_str(&name);
            let rsrc = Member {
                offset: r_off,
                packed: r_comp,
                size: r_unc,
                method: rm,
                crc: be16(&h, 100),
            };
            let mut data = Member {
                offset: d_off,
                packed: d_comp,
                size: d_unc,
                method: dm,
                crc: be16(&h, 102),
            };
            if d_unc == 0 && r_unc > 0 {
                data.method = 0xff; // not listed: the resource fork is the file
            }
            push_file(&mut entries, &mut members, &path, mtime, data, rsrc, limits)?;
            pos = end;
        }
        Ok(Self { entries, members })
    }

    fn parse_v5(src: &dyn BlockSource, limits: &Limits) -> Result<Self> {
        let total = src.len();
        let h = read_vec(src, 0, 98.min(usize::try_from(total).unwrap_or(98)))?;
        if h.len() < 98 {
            return Err(bad(NAME, "short StuffIt 5 header"));
        }
        let count = be16(&h, 92);
        let first = u64::from(be32(&h, 94));
        let mut entries = Vec::new();
        let mut members = Vec::new();
        // Folder entries by their offset in the archive, for the parent links of later entries.
        let mut dir_paths: Vec<(u64, String)> = Vec::new();
        let mut pos = first;
        for _ in 0..count {
            let e = read_vec(
                src,
                pos,
                48.min(usize::try_from(total.saturating_sub(pos)).unwrap_or(48)),
            )?;
            if e.len() < 48 || e.get(0..4) != Some(&[0xa5, 0xa5, 0xa5, 0xa5]) {
                return Err(bad_at(NAME, pos, "StuffIt 5 entry without its marker"));
            }
            let hdr = u64::from(be16(&e, 6));
            let flags = e.get(9).copied().unwrap_or(0);
            let name_len = usize::from(be16(&e, 30));
            if name_len > MAX_NAME
                || hdr
                    < u64::try_from(name_len)
                        .unwrap_or(u64::MAX)
                        .saturating_add(48)
            {
                return Err(bad_at(NAME, pos, "bad StuffIt 5 header size"));
            }
            let name_bytes = read_vec(src, pos.saturating_add(48), name_len)?;
            let name = mac_name(&name_bytes);
            let parent = u64::from(be32(&e, 26));
            let mut path = dir_paths
                .iter()
                .rev()
                .find(|(o, _)| *o == parent && parent != 0)
                .map(|(_, p)| format!("{p}/"))
                .unwrap_or_default();
            path.push_str(&name);
            let mtime = mac_time(be32(&e, 14));
            let fb = pos.saturating_add(hdr);
            if flags & 0x40 != 0 {
                if u64::try_from(entries.len()).unwrap_or(u64::MAX) >= limits.max_entries {
                    return Err(bad(NAME, "too many entries"));
                }
                let mut d = Entry::new(path.clone(), Kind::Dir);
                d.mtime = mtime;
                d.local_time = true;
                entries.push(d);
                dir_paths.push((pos, path));
                // A folder is followed by a 36-byte record, as a file's (checked against `unar`).
                pos = fb.saturating_add(36);
                if pos > total {
                    return Err(bad_at(NAME, fb, "short StuffIt 5 folder record"));
                }
                continue;
            }
            let ext = read_vec(
                src,
                fb,
                50.min(usize::try_from(total.saturating_sub(fb)).unwrap_or(50)),
            )?;
            let has_rsrc = be16(&ext, 0) & 1 != 0;
            let ext_len = if has_rsrc { 50u64 } else { 36 };
            if (ext.len() as u64) < ext_len {
                return Err(bad_at(NAME, fb, "short StuffIt 5 fork record"));
            }
            if (has_rsrc && ext.get(49).copied().unwrap_or(0) != 0)
                || e.get(47).copied().unwrap_or(0) != 0
            {
                return Err(Error::unsupported("StuffIt 5: password-protected archive"));
            }
            let (r_unc, r_comp, r_crc, r_m) = if has_rsrc {
                (
                    u64::from(be32(&ext, 36)),
                    u64::from(be32(&ext, 40)),
                    be16(&ext, 44),
                    ext.get(48).copied().unwrap_or(0),
                )
            } else {
                (0, 0, 0, 0)
            };
            let d_unc = u64::from(be32(&e, 34));
            let d_comp = u64::from(be32(&e, 38));
            let r_off = fb.saturating_add(ext_len);
            let d_off = r_off.saturating_add(r_comp);
            let end = d_off.saturating_add(d_comp);
            if end > total {
                return Err(bad_at(NAME, pos, "fork runs past the end"));
            }
            let rsrc = Member {
                offset: r_off,
                packed: r_comp,
                size: r_unc,
                method: r_m,
                crc: r_crc,
            };
            let mut data = Member {
                offset: d_off,
                packed: d_comp,
                size: d_unc,
                method: e.get(46).copied().unwrap_or(0),
                crc: be16(&e, 42),
            };
            if d_unc == 0 && r_unc > 0 {
                data.method = 0xff;
            }
            push_file(&mut entries, &mut members, &path, mtime, data, rsrc, limits)?;
            pos = end;
        }
        Ok(Self { entries, members })
    }

    /// The entries, one for each folder and each listed fork.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The method byte of member `index` (the low nibble is the method number).
    pub fn method(&self, index: usize) -> Option<u8> {
        self.members.get(index).map(|m| m.method & 0x0f)
    }

    /// Decodes member `index` into `out`, up to `limits.max_output` bytes, checking its CRC.
    pub fn extract(
        &self,
        src: &dyn BlockSource,
        index: usize,
        out: &mut dyn Write,
        limits: &Limits,
    ) -> Result<()> {
        let m = self
            .members
            .get(index)
            .ok_or_else(|| bad(NAME, "no such member"))?;
        if m.method & 0x10 != 0 {
            return Err(Error::unsupported("StuffIt: encrypted fork"));
        }
        if m.size > limits.max_output {
            return Err(bad(NAME, "fork larger than the output limit"));
        }
        let method = m.method & 0x0f;
        if m.method == 0xff || m.size == 0 {
            return Ok(());
        }
        let packed = read_vec(
            src,
            m.offset,
            usize::try_from(m.packed).map_err(|_| bad(NAME, "packed size"))?,
        )?;
        let size = usize::try_from(m.size).map_err(|_| bad(NAME, "size"))?;
        let mut w = Crc16Writer {
            inner: out,
            crc: 0,
            n: 0,
            cap: m.size,
        };
        match method {
            0 => {
                if m.packed != m.size {
                    return Err(bad(NAME, "stored sizes differ"));
                }
                io(w.write_all(&packed))?;
            }
            1 => rle90(&packed, &mut w)?,
            2 => {
                // StuffIt's LZW is `compress` with 14-bit codes and block mode, without its header.
                let mut framed = Vec::with_capacity(packed.len().saturating_add(3));
                framed.extend_from_slice(&[0x1f, 0x9d, 0x8e]);
                framed.extend_from_slice(&packed);
                run(compcol::lzw::Lzw::decoder(), &framed, &mut w)?;
            }
            3 => huffman(&packed, size, &mut w)?,
            5 => {
                let dec =
                    compcol::lzah::Lzah::decoder_with(compcol::lzah::DecoderConfig::with_len(size));
                run(dec, &packed, &mut w)?;
            }
            13 => {
                let dec = compcol::sit13::Sit13::decoder_with(
                    compcol::sit13::DecoderConfig::with_len(size),
                );
                run(dec, &packed, &mut w)?;
            }
            15 => run(compcol::arsenic::Decoder::new(), &packed, &mut w)?,
            other => {
                return Err(Error::unsupported(format!(
                    "StuffIt: compression method {other}"
                )));
            }
        }
        if w.n != m.size {
            return Err(bad(NAME, "fork decodes to the wrong size"));
        }
        if method != 15 && w.crc != m.crc {
            return Err(bad(NAME, "data CRC mismatch"));
        }
        Ok(())
    }
}

fn io(r: std::io::Result<()>) -> Result<()> {
    r.map_err(|e| Error::unsupported(format!("writing decoded bytes: {e}")))
}

/// Passes bytes through, counting them, summing their CRC and refusing more than `cap`.
struct Crc16Writer<'a> {
    inner: &'a mut dyn Write,
    crc: u16,
    n: u64,
    cap: u64,
}

impl Write for Crc16Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.n.saturating_add(buf.len() as u64) > self.cap {
            return Err(std::io::Error::other("fork decodes to more than its size"));
        }
        self.inner.write_all(buf)?;
        self.crc = crc16(self.crc, buf);
        self.n = self.n.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// StuffIt method 1: `0x90 n` repeats the previous byte `n - 1` more times; `0x90 0` is a literal
/// `0x90`.
pub(crate) fn rle90(packed: &[u8], out: &mut dyn Write) -> Result<()> {
    let mut last: Option<u8> = None;
    let mut i = 0usize;
    let mut buf = Vec::with_capacity(8192);
    while let Some(&b) = packed.get(i) {
        i = i.saturating_add(1);
        if b == 0x90 {
            let n = packed
                .get(i)
                .copied()
                .ok_or_else(|| bad(NAME, "RLE90 ends in an escape"))?;
            i = i.saturating_add(1);
            if n == 0 {
                buf.push(0x90);
                last = Some(0x90);
            } else {
                let prev = last.ok_or_else(|| bad(NAME, "RLE90 repeat with nothing before it"))?;
                for _ in 1..n {
                    buf.push(prev);
                }
            }
        } else {
            buf.push(b);
            last = Some(b);
        }
        if buf.len() >= 8192 {
            io(out.write_all(&buf))?;
            buf.clear();
        }
    }
    io(out.write_all(&buf))
}

/// StuffIt method 3: a Huffman tree stored as bits (MSB first: `1` and 8 bits for a leaf, `0` and
/// two subtrees for a node; the first subtree is code bit 0), then the coded bytes.
fn huffman(packed: &[u8], size: usize, out: &mut dyn Write) -> Result<()> {
    const MAX_NODES: usize = 1024;
    struct Bits<'a> {
        d: &'a [u8],
        pos: usize,
    }
    impl Bits<'_> {
        fn bit(&mut self) -> Option<u8> {
            let byte = self.d.get(self.pos / 8)?;
            let b = (byte >> 7usize.saturating_sub(self.pos & 7)) & 1;
            self.pos = self.pos.checked_add(1)?;
            Some(b)
        }
    }
    // Node: (child for bit 0, child for bit 1, 0) or (usize::MAX, usize::MAX, leaf value).
    fn parse(r: &mut Bits<'_>, nodes: &mut Vec<(usize, usize, u8)>, depth: usize) -> Option<usize> {
        if depth > 300 || nodes.len() >= MAX_NODES {
            return None;
        }
        let id = nodes.len();
        if r.bit()? == 1 {
            let mut v = 0u8;
            for _ in 0..8 {
                v = (v << 1) | r.bit()?;
            }
            nodes.push((usize::MAX, usize::MAX, v));
        } else {
            nodes.push((0, 0, 0));
            let zero = parse(r, nodes, depth.saturating_add(1))?;
            let one = parse(r, nodes, depth.saturating_add(1))?;
            *nodes.get_mut(id)? = (zero, one, 0);
        }
        Some(id)
    }
    let mut nodes: Vec<(usize, usize, u8)> = Vec::new();
    let mut r = Bits { d: packed, pos: 0 };
    let short = || bad(NAME, "Huffman data ends early");
    let root = parse(&mut r, &mut nodes, 0).ok_or_else(|| bad(NAME, "bad Huffman tree"))?;
    if nodes.get(root).is_some_and(|n| n.0 == usize::MAX) {
        return Err(bad(NAME, "Huffman tree of one symbol"));
    }
    let mut buf = Vec::with_capacity(8192);
    for _ in 0..size {
        let mut at = root;
        loop {
            let n = nodes
                .get(at)
                .copied()
                .ok_or_else(|| bad(NAME, "bad Huffman node"))?;
            if n.0 == usize::MAX {
                buf.push(n.2);
                break;
            }
            at = if r.bit().ok_or_else(short)? == 0 {
                n.0
            } else {
                n.1
            };
        }
        if buf.len() >= 8192 {
            io(out.write_all(&buf))?;
            buf.clear();
        }
    }
    io(out.write_all(&buf))
}

/// Runs a compcol decoder over `packed`, writing everything it produces to `out`.
fn run<D: compcol::Decoder>(mut dec: D, packed: &[u8], out: &mut dyn Write) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut used = 0usize;
    let bad_stream = |_| bad(NAME, "damaged compressed data");
    loop {
        let (p, st) = dec
            .decode(packed.get(used..).unwrap_or(&[]), &mut buf)
            .map_err(bad_stream)?;
        used = used.saturating_add(p.consumed);
        io(out.write_all(buf.get(..p.written).unwrap_or(&[])))?;
        match st {
            compcol::Status::StreamEnd => return Ok(()),
            compcol::Status::OutputFull => {}
            compcol::Status::InputEmpty => break,
        }
        if p.consumed == 0 && p.written == 0 {
            break;
        }
    }
    loop {
        let (p, st) = dec.finish(&mut buf).map_err(bad_stream)?;
        io(out.write_all(buf.get(..p.written).unwrap_or(&[])))?;
        if matches!(st, compcol::Status::StreamEnd) || p.written == 0 {
            return Ok(());
        }
    }
}
