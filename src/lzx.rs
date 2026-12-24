// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The LZX decoder of Microsoft Cabinet files, from the published LZX format
//! description. A folder is a run of frames (one per CFDATA, 32 KiB of output
//! each); the Huffman trees, the three recent offsets and the window carry over
//! from one frame to the next, the bit stream restarts at every frame.

// Every operand below is bounded by construction: bit reads are at most 24 bits, code lengths
// at most 16, the position tables at most 2^22, indexes into the fixed tables are checked
// against `slots` first, and counters that grow with the input are saturating or wrapping.
// Indexes: tables of 17 entries by a length of at most 16, `footer` and `base` by a slot below
// `slots` (at most 50, checked first), the E8 pass by a loop bound of `len - 10`.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing
)]

use atlas_fs_core::error::Result;

use crate::num::bad;

const NAME: &str = "cab lzx";
const MIN_MATCH: usize = 2;
const NUM_CHARS: usize = 256;
const LENGTH_SYMBOLS: usize = 249;
const FRAME: usize = 32 * 1024;
const FAST_BITS: u32 = 10;

/// Big-endian bits out of little-endian 16-bit words. Past the end it reads
/// zeros; [`Bits::overrun`] tells afterwards that more was consumed than there is.
struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    buf: u64,
    n: u32,
}

impl<'a> Bits<'a> {
    fn new(d: &'a [u8]) -> Self {
        Self {
            d,
            pos: 0,
            buf: 0,
            n: 0,
        }
    }

    fn fill(&mut self) {
        while self.n <= 48 {
            let lo = self.d.get(self.pos).copied().unwrap_or(0);
            let hi = self.d.get(self.pos.saturating_add(1)).copied().unwrap_or(0);
            let w = u64::from(u16::from_le_bytes([lo, hi]));
            self.buf |= w << (48 - self.n);
            self.n += 16;
            self.pos = self.pos.saturating_add(2);
        }
    }

    fn peek16(&mut self) -> u32 {
        self.fill();
        (self.buf >> 48) as u32
    }

    fn consume(&mut self, k: u32) {
        self.buf <<= k;
        self.n = self.n.saturating_sub(k);
    }

    /// Reads `k` bits, `k <= 24`.
    fn read(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        self.fill();
        let v = (self.buf >> (64 - k)) as u32;
        self.consume(k);
        v
    }

    /// Bytes of input used so far (rounded up to the word being read).
    fn overrun(&self) -> bool {
        self.pos.saturating_sub((self.n / 8) as usize) > self.d.len()
    }

    /// Drops the bits up to the next 16-bit boundary (a whole word when on
    /// one) and returns the byte position of the input after it.
    fn align_to_bytes(&mut self) -> usize {
        self.fill();
        let rem = self.n % 16;
        self.consume(if rem == 0 { 16 } else { rem });
        let at = self.pos.saturating_sub((self.n / 8) as usize);
        self.buf = 0;
        self.n = 0;
        self.pos = at;
        at
    }
}

/// A canonical Huffman decoder with a short-code table.
struct Huff {
    fast: Vec<u32>,
    first: [i32; 17],
    count: [i32; 17],
    offset: [usize; 17],
    sorted: Vec<u16>,
}

impl Huff {
    fn build(lens: &[u8]) -> Result<Self> {
        let mut count = [0i32; 17];
        for &l in lens {
            if l > 16 {
                return Err(bad(NAME, "code length above 16"));
            }
            if l > 0 {
                count[usize::from(l)] += 1;
            }
        }
        let mut left = 1i32;
        for c in count.iter().skip(1) {
            left = (left << 1) - c;
            if left < 0 {
                return Err(bad(NAME, "over-subscribed Huffman tree"));
            }
        }
        let mut first = [0i32; 17];
        let mut offset = [0usize; 17];
        let (mut code, mut off) = (0i32, 0usize);
        for l in 1..=16 {
            code = (code + count[l - 1]) << 1;
            first[l] = code;
            offset[l] = off;
            off += count[l] as usize;
        }
        let mut sorted = vec![0u16; off];
        let mut next = offset;
        let mut fast = vec![0u32; 1 << FAST_BITS];
        let mut next_code = first;
        for (sym, &l) in lens.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let l = usize::from(l);
            let slot = next[l];
            if let Some(s) = sorted.get_mut(slot) {
                *s = sym as u16;
            }
            next[l] += 1;
            let c = next_code[l] as u32;
            next_code[l] += 1;
            if l as u32 <= FAST_BITS {
                let shift = FAST_BITS - l as u32;
                let base = (c << shift) as usize;
                for e in fast.iter_mut().skip(base).take(1 << shift) {
                    *e = ((sym as u32) << 8) | l as u32;
                }
            }
        }
        Ok(Self {
            fast,
            first,
            count,
            offset,
            sorted,
        })
    }

    fn decode(&self, b: &mut Bits<'_>) -> Result<usize> {
        let p = b.peek16();
        let e = self
            .fast
            .get((p >> (16 - FAST_BITS)) as usize)
            .copied()
            .unwrap_or(0);
        if e != 0 {
            b.consume(e & 0xff);
            return Ok((e >> 8) as usize);
        }
        for l in (FAST_BITS as usize + 1)..=16 {
            let code = (p >> (16 - l)) as i32;
            let d = code - self.first[l];
            if d >= 0 && d < self.count[l] {
                b.consume(l as u32);
                let i = self.offset[l] + d as usize;
                return self
                    .sorted
                    .get(i)
                    .map(|&s| usize::from(s))
                    .ok_or_else(|| bad(NAME, "bad Huffman code"));
            }
        }
        Err(bad(NAME, "invalid Huffman code"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    None,
    Verbatim,
    Aligned,
    Uncompressed,
}

/// The decoder of one folder.
pub struct Lzx {
    window: Vec<u8>,
    mask: usize,
    wpos: usize,
    total: u64,
    slots: usize,
    footer: [u8; 51],
    base: [u32; 52],
    r: [usize; 3],
    main_lens: Vec<u8>,
    length_lens: Vec<u8>,
    main: Option<Huff>,
    length: Option<Huff>,
    aligned: Option<Huff>,
    block: Block,
    block_len: usize,
    block_left: usize,
    header_read: bool,
    e8_size: u32,
    frame_no: u32,
}

impl Lzx {
    /// A decoder for a window of `1 << window_bits` bytes, 15 to 21.
    pub fn new(window_bits: u8) -> Result<Self> {
        if !(15..=21).contains(&window_bits) {
            return Err(bad(NAME, "window size outside 2^15 to 2^21"));
        }
        let slots = match window_bits {
            15 => 30,
            16 => 32,
            17 => 34,
            18 => 36,
            19 => 38,
            20 => 42,
            _ => 50,
        };
        let size = 1usize << window_bits;
        let mut footer = [0u8; 51];
        let mut base = [0u32; 52];
        for i in 0..51 {
            footer[i] = if i < 4 {
                0
            } else {
                ((i - 2) / 2).min(17) as u8
            };
            base[i + 1] = base[i] + (1u32 << footer[i]);
        }
        Ok(Self {
            window: vec![0; size],
            mask: size - 1,
            wpos: 0,
            total: 0,
            slots,
            footer,
            base,
            r: [1, 1, 1],
            main_lens: vec![0; NUM_CHARS + 8 * slots],
            length_lens: vec![0; LENGTH_SYMBOLS],
            main: None,
            length: None,
            aligned: None,
            block: Block::None,
            block_len: 0,
            block_left: 0,
            header_read: false,
            e8_size: 0,
            frame_no: 0,
        })
    }

    /// Decodes one frame: `out_len` bytes from `input` appended to `out`.
    pub fn frame(&mut self, input: &[u8], out_len: usize, out: &mut Vec<u8>) -> Result<()> {
        if out_len == 0 || out_len > FRAME {
            return Err(bad(NAME, "frame size is 0 or above 32 KiB"));
        }
        let start = out.len();
        let mut b = Bits::new(input);
        if !self.header_read {
            if b.read(1) == 1 {
                let hi = b.read(16);
                let lo = b.read(16);
                self.e8_size = (hi << 16) | lo;
            }
            self.header_read = true;
        }
        let mut done = 0usize;
        while done < out_len {
            if self.block_left == 0 {
                self.read_block_header(&mut b)?;
            }
            let run = self.block_left.min(out_len - done);
            if self.block == Block::Uncompressed {
                let at = b.pos.saturating_sub((b.n / 8) as usize);
                let end = at
                    .checked_add(run)
                    .filter(|&e| e <= input.len())
                    .ok_or_else(|| bad(NAME, "stored block runs past the frame"))?;
                for &byte in input.get(at..end).unwrap_or(&[]) {
                    self.put(byte, out);
                }
                b = Bits::new(input);
                b.pos = end;
                self.block_left -= run;
                done += run;
                if self.block_left == 0 && self.block_len & 1 == 1 {
                    b.pos = b.pos.saturating_add(1);
                }
                continue;
            }
            self.decode_run(&mut b, run, out)?;
            self.block_left -= run;
            done += run;
        }
        if b.overrun() {
            return Err(bad(NAME, "frame data ends early"));
        }
        let frame = out.get_mut(start..).unwrap_or(&mut []);
        if self.e8_size != 0 && self.frame_no < 32768 && frame.len() > 10 {
            e8_translate(frame, self.frame_no as usize * FRAME, self.e8_size);
        }
        self.frame_no = self.frame_no.saturating_add(1);
        Ok(())
    }

    fn put(&mut self, byte: u8, out: &mut Vec<u8>) {
        if let Some(w) = self.window.get_mut(self.wpos & self.mask) {
            *w = byte;
        }
        self.wpos = self.wpos.wrapping_add(1);
        self.total = self.total.saturating_add(1);
        out.push(byte);
    }

    fn read_block_header(&mut self, b: &mut Bits<'_>) -> Result<()> {
        let kind = b.read(3);
        let hi = b.read(16);
        let lo = b.read(8);
        let len = ((hi << 8) | lo) as usize;
        if len == 0 {
            return Err(bad(NAME, "empty block"));
        }
        self.block_len = len;
        self.block_left = len;
        match kind {
            1 | 2 => {
                self.block = if kind == 1 {
                    Block::Verbatim
                } else {
                    Block::Aligned
                };
                if kind == 2 {
                    let mut lens = [0u8; 8];
                    for l in &mut lens {
                        *l = b.read(3) as u8;
                    }
                    self.aligned = Some(Huff::build(&lens)?);
                }
                let n = self.main_lens.len();
                read_lengths(b, &mut self.main_lens, 0, NUM_CHARS)?;
                read_lengths(b, &mut self.main_lens, NUM_CHARS, n)?;
                self.main = Some(Huff::build(&self.main_lens)?);
                read_lengths(b, &mut self.length_lens, 0, LENGTH_SYMBOLS)?;
                self.length = Some(Huff::build(&self.length_lens)?);
            }
            3 => {
                self.block = Block::Uncompressed;
                let at = b.align_to_bytes();
                let raw =
                    b.d.get(at..at.saturating_add(12))
                        .ok_or_else(|| bad(NAME, "stored block header cut short"))?;
                for (i, r) in self.r.iter_mut().enumerate() {
                    let w = raw.get(i * 4..i * 4 + 4).unwrap_or(&[0; 4]);
                    *r = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as usize;
                }
                // The stored bytes start after the three offsets.
                *b = Bits::new(b.d);
                b.pos = at + 12;
            }
            _ => return Err(bad(NAME, "unknown block type")),
        }
        Ok(())
    }

    fn decode_run(&mut self, b: &mut Bits<'_>, run: usize, out: &mut Vec<u8>) -> Result<()> {
        let aligned = self.block == Block::Aligned;
        let mut done = 0usize;
        while done < run {
            let main = self
                .main
                .as_ref()
                .ok_or_else(|| bad(NAME, "no main tree"))?;
            let sym = main.decode(b)?;
            if sym < NUM_CHARS {
                self.put(sym as u8, out);
                done += 1;
                continue;
            }
            let m = sym - NUM_CHARS;
            let mut len = m & 7;
            if len == 7 {
                let lt = self
                    .length
                    .as_ref()
                    .ok_or_else(|| bad(NAME, "no length tree"))?;
                len += lt.decode(b)?;
            }
            len += MIN_MATCH;
            let slot = m >> 3;
            if slot >= self.slots {
                return Err(bad(NAME, "position slot out of range"));
            }
            let offset = match slot {
                0 => self.r[0],
                1 => {
                    self.r.swap(0, 1);
                    self.r[0]
                }
                2 => {
                    self.r.swap(0, 2);
                    self.r[0]
                }
                _ => {
                    let extra = u32::from(self.footer[slot]);
                    let verbatim = if aligned && extra >= 3 {
                        let hi = if extra > 3 { b.read(extra - 3) << 3 } else { 0 };
                        let al = self
                            .aligned
                            .as_ref()
                            .ok_or_else(|| bad(NAME, "no aligned tree"))?
                            .decode(b)? as u32;
                        hi + al
                    } else {
                        b.read(extra)
                    };
                    let off = (self.base[slot] + verbatim - 2) as usize;
                    self.r[2] = self.r[1];
                    self.r[1] = self.r[0];
                    self.r[0] = off;
                    off
                }
            };
            if len > run - done {
                return Err(bad(NAME, "match runs past its block or frame"));
            }
            if offset == 0 || offset > self.window.len() || offset as u64 > self.total {
                return Err(bad(NAME, "match offset outside the window"));
            }
            for _ in 0..len {
                let byte = self
                    .window
                    .get(self.wpos.wrapping_sub(offset) & self.mask)
                    .copied()
                    .unwrap_or(0);
                self.put(byte, out);
            }
            done += len;
        }
        Ok(())
    }
}

/// Reads delta-coded code lengths for `lens[lo..hi]` through a 20-symbol pre-tree.
fn read_lengths(b: &mut Bits<'_>, lens: &mut [u8], lo: usize, hi: usize) -> Result<()> {
    let mut pre = [0u8; 20];
    for l in &mut pre {
        *l = b.read(4) as u8;
    }
    let tree = Huff::build(&pre)?;
    let mut x = lo;
    while x < hi {
        let z = tree.decode(b)?;
        let (run, value): (usize, Option<u8>) = match z {
            17 => (b.read(4) as usize + 4, Some(0)),
            18 => (b.read(5) as usize + 20, Some(0)),
            19 => {
                let run = b.read(1) as usize + 4;
                let z2 = tree.decode(b)?;
                if z2 > 16 {
                    return Err(bad(NAME, "a run repeats a code that is not a length"));
                }
                let prev = lens.get(x).copied().unwrap_or(0);
                (run, Some(((u32::from(prev) + 17 - z2 as u32) % 17) as u8))
            }
            _ => {
                let prev = lens.get(x).copied().unwrap_or(0);
                (1, Some(((u32::from(prev) + 17 - z as u32) % 17) as u8))
            }
        };
        if x + run > hi {
            return Err(bad(NAME, "length run past the tree"));
        }
        for slot in lens.iter_mut().skip(x).take(run) {
            *slot = value.unwrap_or(0);
        }
        x += run;
    }
    Ok(())
}

/// Undoes the x86 call translation of the encoder in one frame.
fn e8_translate(data: &mut [u8], frame_start: usize, filesize: u32) {
    let end = data.len().saturating_sub(10);
    let mut i = 0usize;
    let mut cur = frame_start as i64;
    let fs = i64::from(filesize);
    while i < end {
        if data[i] != 0xe8 {
            i += 1;
            cur += 1;
            continue;
        }
        i += 1;
        let abs = i32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let a = i64::from(abs);
        if a >= -cur && a < fs {
            let rel = if a >= 0 { a - cur } else { a + fs };
            data[i..i + 4].copy_from_slice(&(rel as i32).to_le_bytes());
        }
        i += 4;
        cur += 5;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_run_code_is_refused() {
        // A pre-tree of the codes 18 and 19 only, then 19 repeating 19.
        let input = [0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x00, 0x00, 0xa0];
        let mut lens = [0u8; 16];
        assert!(read_lengths(&mut Bits::new(&input), &mut lens, 0, 16).is_err());
    }
}
