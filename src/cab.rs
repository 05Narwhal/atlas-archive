// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Microsoft Cabinet files, from the published [MS-CAB] format. A cabinet
//! holds folders (solid runs of compressed blocks) and the files inside them.
//! Listing reads only the headers; [`Cab::decode_folder`] decodes one folder
//! once, and every file of it is a range of those bytes.
//!
//! Store, MSZIP, LZX and Quantum folders decode here (Quantum through `compcol`, checked against `cabextract` on libmspack's test cabinets). Cabinets of a set (a file or a folder
//! that continues in another cabinet) list their entries, and the ones whose
//! content is elsewhere are [`Data::Missing`].

use std::io::Write;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockSource;
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

use crate::num::{bad, bad_at, le16, le32, read_vec};
use crate::{Data, Entry, Kind, Limits, days_from_civil};

const NAME: &str = "cab";
/// Largest uncompressed block of a CFDATA.
const BLOCK: usize = 32 * 1024;
/// MSZIP and LZX look back at most this far in the previous blocks.
const MSZIP_WINDOW: usize = 32 * 1024;

/// True when `head` starts like a cabinet.
pub fn sniff(head: &[u8]) -> bool {
    head.starts_with(b"MSCF")
        && le16(head, 0x1a).is_some_and(|folders| folders > 0 || le16(head, 0x1c) == Some(0))
}

/// How a folder's blocks are coded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Stored as it is.
    Store,
    /// MSZIP: DEFLATE with the previous block as history.
    MsZip,
    /// Quantum.
    Quantum {
        /// The compression level the maker used.
        level: u8,
        /// The window size as a power of two.
        memory: u8,
    },
    /// LZX.
    Lzx {
        /// The window size as a power of two.
        window_bits: u8,
    },
    /// A type this crate does not know, as the folder header has it. It cannot be decoded.
    Unknown(u16),
}

#[derive(Debug, Clone)]
struct Folder {
    first_block: u64,
    blocks: u16,
    method: Method,
}

/// A parsed cabinet.
#[derive(Debug, Clone)]
pub struct Cab {
    entries: Vec<Entry>,
    folders: Vec<Folder>,
    /// Bytes reserved after each CFDATA header.
    data_reserve: u8,
    /// Decoded size of each folder as far as the files say.
    folder_sizes: Vec<u64>,
}

impl Cab {
    /// Parses the cabinet in `src`.
    pub fn parse(src: &dyn BlockSource, limits: &Limits) -> Result<Self> {
        let total = src.len();
        let h = read_vec(src, 0, usize::try_from(total.min(64)).unwrap_or(0))?;
        if !h.starts_with(b"MSCF") {
            return Err(bad_at(NAME, 0, "not a cabinet"));
        }
        let field32 = |at| le32(&h, at).ok_or_else(|| bad_at(NAME, 0, "header cut short"));
        let field16 = |at| le16(&h, at).ok_or_else(|| bad_at(NAME, 0, "header cut short"));
        let first_file = u64::from(field32(0x10)?);
        let n_folders = usize::from(field16(0x1a)?);
        let n_files = usize::from(field16(0x1c)?);
        let flags = field16(0x1e)?;
        let mut at = 0x24u64;
        let (mut folder_reserve, mut data_reserve) = (0u8, 0u8);
        if flags & 4 != 0 {
            let hb = read_vec(src, at, 4)?;
            let head_reserve = u64::from(le16(&hb, 0).unwrap_or(0));
            folder_reserve = hb.get(2).copied().unwrap_or(0);
            data_reserve = hb.get(3).copied().unwrap_or(0);
            at = at
                .checked_add(4 + head_reserve)
                .ok_or_else(|| bad(NAME, "reserve overflow"))?;
        }
        // Optional names of the previous and next cabinet and disk: four strings.
        for bit in [1u16, 2] {
            if flags & bit != 0 {
                for _ in 0..2 {
                    at = skip_string(src, at, total)?;
                }
            }
        }
        let mut folders = Vec::with_capacity(n_folders);
        for _ in 0..n_folders {
            let fb = read_vec(src, at, 8)?;
            let method = match le16(&fb, 6).unwrap_or(0) {
                0 => Method::Store,
                1 => Method::MsZip,
                t if t & 0xf == 2 => Method::Quantum {
                    level: ((t >> 4) & 0xf) as u8,
                    memory: ((t >> 8) & 0x1f) as u8,
                },
                t if t & 0xf == 3 => Method::Lzx {
                    window_bits: ((t >> 8) & 0x1f) as u8,
                },
                t => Method::Unknown(t),
            };
            folders.push(Folder {
                first_block: u64::from(le32(&fb, 0).unwrap_or(0)),
                blocks: le16(&fb, 4).unwrap_or(0),
                method,
            });
            at = at
                .checked_add(8 + u64::from(folder_reserve))
                .ok_or_else(|| bad(NAME, "reserve overflow"))?;
        }
        let mut entries = Vec::with_capacity(n_files.min(limits_cap(limits)));
        let mut folder_sizes = vec![0u64; n_folders];
        let mut pos = first_file;
        for _ in 0..n_files {
            let fb = read_vec(src, pos, 16)?;
            let size = u64::from(le32(&fb, 0).unwrap_or(0));
            let offset = u64::from(le32(&fb, 4).unwrap_or(0));
            let ifolder = le16(&fb, 8).unwrap_or(0);
            let date = le16(&fb, 10).unwrap_or(0);
            let time = le16(&fb, 12).unwrap_or(0);
            let attribs = le16(&fb, 14).unwrap_or(0);
            let (name, after) = read_cstring(src, pos.saturating_add(16), total)?;
            pos = after;
            let path = if attribs & 0x80 != 0 {
                String::from_utf8_lossy(&name).into_owned()
            } else {
                // The OEM code page: bytes above 0x7f are kept as Latin-1.
                name.iter().map(|&c| char::from(c)).collect()
            };
            let mut e = Entry::new(path, Kind::File);
            e.size = size;
            e.mtime = dos_time(date, time);
            e.local_time = true;
            e.data = if ifolder >= 0xfffd {
                Data::Missing
            } else {
                let folder = usize::from(ifolder);
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| bad(NAME, "file range overflows"))?;
                let slot = folder_sizes
                    .get_mut(folder)
                    .ok_or_else(|| bad_at(NAME, pos, "file in a missing folder"))?;
                *slot = (*slot).max(end);
                Data::Folder {
                    folder: u32::from(ifolder),
                    offset,
                }
            };
            entries.push(e);
        }
        Ok(Self {
            entries,
            folders,
            data_reserve,
            folder_sizes,
        })
    }

    /// The files of the cabinet.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Number of folders.
    pub fn folder_count(&self) -> usize {
        self.folders.len()
    }

    /// How folder `i` is coded.
    pub fn method(&self, i: usize) -> Option<Method> {
        self.folders.get(i).map(|f| f.method)
    }

    /// Bytes the files of folder `i` reach into it.
    pub fn folder_len(&self, i: usize) -> Option<u64> {
        self.folder_sizes.get(i).copied()
    }

    /// Decodes folder `i` into `out`, up to `limits.max_output` bytes and at
    /// least the bytes its files need (never more than those plus one block).
    /// Returns the bytes written.
    pub fn decode_folder(
        &self,
        src: &dyn BlockSource,
        i: usize,
        out: &mut dyn Write,
        limits: &Limits,
    ) -> Result<u64> {
        let folder = self
            .folders
            .get(i)
            .ok_or_else(|| bad(NAME, "no such folder"))?;
        let want = self
            .folder_sizes
            .get(i)
            .copied()
            .unwrap_or(0)
            .min(limits.max_output);
        match folder.method {
            Method::Store | Method::MsZip | Method::Lzx { .. } | Method::Quantum { .. } => {}
            Method::Unknown(t) => {
                return Err(Error::unsupported(format!("CAB: compression type {t:#x}")));
            }
        }
        let total = src.len();
        let mut pos = folder.first_block;
        // The last 32 KiB written, the history of the next MSZIP block.
        let mut history: Vec<u8> = Vec::new();
        let mut written = 0u64;
        let mut lzx = match folder.method {
            Method::Lzx { window_bits } => Some(crate::lzx::Lzx::new(window_bits)?),
            _ => None,
        };
        let mut qtm = match folder.method {
            Method::Quantum { memory, .. } => Some(
                compcol::quantum::Decoder::with_window_bits(u32::from(memory))
                    .map_err(|_| Error::unsupported("CAB: Quantum window size"))?,
            ),
            _ => None,
        };
        let mut frame_out: Vec<u8> = Vec::new();
        for _ in 0..folder.blocks {
            if written >= want {
                break;
            }
            let hb = read_vec(src, pos, 8)?;
            let cb_data = usize::from(le16(&hb, 4).unwrap_or(0));
            let cb_uncomp = usize::from(le16(&hb, 6).unwrap_or(0));
            let body = pos
                .checked_add(8)
                .and_then(|p| p.checked_add(u64::from(self.data_reserve)))
                .ok_or_else(|| bad(NAME, "offset overflow"))?;
            if body.checked_add(cb_data as u64).is_none_or(|e| e > total) {
                return Err(bad_at(NAME, pos, "block runs past the end"));
            }
            let data = read_vec(src, body, cb_data)?;
            pos = body.saturating_add(cb_data as u64);
            if cb_uncomp > BLOCK {
                return Err(bad_at(NAME, pos, "block too large"));
            }
            match folder.method {
                Method::Store => {
                    if cb_data != cb_uncomp {
                        return Err(bad_at(NAME, pos, "stored block sizes differ"));
                    }
                    write_out(out, &data)?;
                    written = written.saturating_add(cb_data as u64);
                }
                Method::Lzx { .. } => {
                    let dec = lzx
                        .as_mut()
                        .ok_or_else(|| bad_at(NAME, pos, "no LZX decoder"))?;
                    frame_out.clear();
                    dec.frame(&data, cb_uncomp, &mut frame_out)?;
                    write_out(out, &frame_out)?;
                    written = written.saturating_add(cb_uncomp as u64);
                }
                Method::Quantum { .. } => {
                    let dec = qtm
                        .as_mut()
                        .ok_or_else(|| bad_at(NAME, pos, "no Quantum decoder"))?;
                    frame_out.clear();
                    frame_out.resize(cb_uncomp, 0);
                    quantum_block(dec, &data, &mut frame_out).map_err(|m| bad_at(NAME, pos, m))?;
                    write_out(out, &frame_out)?;
                    written = written.saturating_add(cb_uncomp as u64);
                }
                _ => {
                    let payload = data
                        .strip_prefix(b"CK")
                        .ok_or_else(|| bad_at(NAME, pos, "MSZIP block without CK"))?;
                    let mut buf = Vec::with_capacity(history.len().saturating_add(cb_uncomp));
                    buf.extend_from_slice(&history);
                    buf.resize(history.len().saturating_add(cb_uncomp), 0);
                    let mut state = DecompressorOxide::new();
                    let (status, _used, made) = decompress(
                        &mut state,
                        payload,
                        &mut buf,
                        history.len(),
                        inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
                    );
                    if status != TINFLStatus::Done || made != cb_uncomp {
                        return Err(bad_at(
                            NAME,
                            pos,
                            "MSZIP block does not inflate to its size",
                        ));
                    }
                    let new = buf.get(history.len()..).unwrap_or(&[]);
                    write_out(out, new)?;
                    written = written.saturating_add(cb_uncomp as u64);
                    history = buf
                        .get(buf.len().saturating_sub(MSZIP_WINDOW)..)
                        .unwrap_or(&[])
                        .to_vec();
                }
            }
        }
        Ok(written)
    }
}

/// Feeds one CFDATA block to the Quantum decoder and fills `out` exactly
/// (its length is the block's uncompressed size). The decoder keeps its
/// window and models across blocks of a folder.
fn quantum_block(
    dec: &mut compcol::quantum::Decoder,
    data: &[u8],
    out: &mut [u8],
) -> std::result::Result<(), &'static str> {
    use compcol::Decoder as _;
    let mut done = 0usize;
    let mut fed = 0usize;
    // Bounded: each pass must make progress or the block is bad.
    for _ in 0..out.len().saturating_add(data.len()).saturating_add(8) {
        if done == out.len() {
            return Ok(());
        }
        let input = data.get(fed..).unwrap_or(&[]);
        let target = out.get_mut(done..).unwrap_or(&mut []);
        let (p, _) = dec
            .decode(input, target)
            .map_err(|_| "Quantum block does not decode")?;
        fed = fed.saturating_add(p.consumed);
        done = done.saturating_add(p.written);
        if p.consumed == 0 && p.written == 0 {
            break;
        }
    }
    if done == out.len() {
        Ok(())
    } else {
        Err("Quantum block is short")
    }
}

fn limits_cap(limits: &Limits) -> usize {
    usize::try_from(limits.max_entries)
        .unwrap_or(usize::MAX)
        .min(65_536)
}

fn write_out(out: &mut dyn Write, bytes: &[u8]) -> Result<()> {
    out.write_all(bytes)
        .map_err(|e| Error::unsupported(format!("writing decoded bytes: {e}")))
}

/// Reads a NUL-terminated string (at most 256 bytes) at `at`; returns it and the offset after.
fn read_cstring(src: &dyn BlockSource, at: u64, total: u64) -> Result<(Vec<u8>, u64)> {
    let n = usize::try_from(total.saturating_sub(at).min(256)).unwrap_or(0);
    let b = read_vec(src, at, n)?;
    let end = b
        .iter()
        .position(|&c| c == 0)
        .ok_or_else(|| bad_at(NAME, at, "unterminated name"))?;
    Ok((
        b.get(..end).unwrap_or(&[]).to_vec(),
        at.saturating_add(end as u64).saturating_add(1),
    ))
}

fn skip_string(src: &dyn BlockSource, at: u64, total: u64) -> Result<u64> {
    read_cstring(src, at, total).map(|(_, after)| after)
}

/// A DOS date and time as Unix seconds of the wall clock.
#[allow(clippy::arithmetic_side_effects)] // every field is masked to a few bits above
fn dos_time(date: u16, time: u16) -> Option<i64> {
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
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec)
}
