// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{Capabilities, Cell, Feature as F, Kind, Level as L};

const ARCHIVE_READ: &[Cell] =
    &[Cell::new(F::Browse, L::GeneratedImages).proof("doc:tools/y5/diff-check.sh").note("ZIP, 7z, TAR (plain, gz, xz) and cpio made by the native tools, tree and content hashes equal; RAR through libarchive is read from the seeds, not differentially checked")];

const ARCHIVE_WRITE: &[Cell] = &[
        Cell::new(F::Create, L::Partial).note("creation exists in part (crates/lib/src/archive/write.rs): lane R finds out what, then builds ZIP, 7z and TAR"),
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
