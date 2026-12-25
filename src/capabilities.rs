// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{Capabilities, Cell, Feature as F, Kind, Level as L};

const ARCHIVE_READ: &[Cell] =
    &[Cell::new(F::Browse, L::GeneratedImages).proof("doc:tools/y5/diff-check.sh").note("this crate reads cpio, ar, CAB, LHA and StuffIt (cpio made by the native tool: tree and content hashes equal). Disk Atlas also reads ZIP, 7z and TAR (plain, gz, xz), checked the same way, and RAR through libarchive, read from the seeds and not differentially checked")];

const ARCHIVE_WRITE: &[Cell] = &[
        Cell::new(F::Create, L::Partial).note("Disk Atlas creates ZIP, 7z and TAR (plain, gz, xz, zst), always as a new file; this crate itself has no writer"),
];

/// What this crate reads and writes, per feature, and how each is known.
pub const CAPABILITIES: &[Capabilities] = &[Capabilities::new(
    "archive",
    "Archives (ZIP, TAR, 7z, RAR)",
    Kind::Archive,
    ARCHIVE_READ,
    ARCHIVE_WRITE,
)
.crate_name("atlas-archive")];
