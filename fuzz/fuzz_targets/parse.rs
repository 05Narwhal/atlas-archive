// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes the archive readers of this crate (ar, cpio, CAB, LHA, StuffIt) over their raw bytes:
//! the listing, then one entry of LHA read through a bounded sink. Errors are fine; a panic, a
//! hang or a huge allocation is the bug.

#![no_main]

use std::io::{self, Write};

use atlas_archive::{Limits, ar, cab, cpio, lha, sit};
use atlas_fs_core::io::block::MemSource;
use libfuzzer_sys::fuzz_target;

/// A sink that takes a little and then fails, so a bomb stops at once.
struct Bounded(usize);

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.0 {
            return Err(io::Error::other("enough"));
        }
        self.0 -= buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let source = MemSource::new(data);
    let limits = Limits {
        max_entries: 2000,
        max_output: 1 << 24,
    };
    let _ = ar::list(&source, &limits);
    let _ = cpio::list(&source, &limits);
    let _ = cab::Cab::parse(&source, &limits).map(|c| c.entries().len());
    let _ = sit::Sit::parse(&source, &limits).map(|s| s.entries().len());
    if let Ok(archive) = lha::Lha::parse(&source, &limits) {
        for index in 0..archive.entries().len().min(8) {
            let _ = archive.extract(&source, index, &mut Bounded(1 << 20));
        }
    }
});
