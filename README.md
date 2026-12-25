# atlas-archive

Read-only parsers for cpio, ar, CAB, LHA and StuffIt archives in pure Rust, with no `unsafe`. Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family. Each format lists its entries from a `BlockSource` of `atlas-fs-core`; stored entries are a byte range of the archive and coded ones decode into a `Write`.

| Format | Status |
|---|---|
| cpio | newc, crc, odc, binary (both byte orders), newc hard links |
| ar | common, GNU and BSD long names; thin archives refused |
| CAB | Store, MSZIP, LZX, Quantum |
| LHA | lh0 and lh4 to lh7, levels 0 to 3 |
| StuffIt | classic `SIT!` and StuffIt 5: stored, RLE90, LZW, Huffman, LZAH, 13, Arsenic (resource forks as `name.rsrc`) |

Every length, offset and count read from a file is validated before use; the parsers return errors and never panic.

## Quick start

```rust,no_run
use std::path::Path;

use atlas_archive::{Data, Limits, cpio};
use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;

let source = FileSource::open(Path::new("initramfs.cpio"))?;
for entry in cpio::list(&source, &Limits::default())? {
    println!("{:>10}  {}", entry.size, entry.path);
    // A stored entry is a byte range of the archive; coded ones are decoded into a `Write`.
    if let Data::Stored { offset } = entry.data {
        let mut head = vec![0u8; entry.size.min(16) as usize];
        source.read_at(offset, &mut head)?;
    }
}
# Ok::<(), atlas_fs_core::error::Error>(())
```

`ar`, `cab`, `lha` and `sit` have the same `list`; see each module for how its entries are read.

## Install

```toml
[dependencies]
atlas-archive = "26.2.0-a"
atlas-fs-core = "26.2.0-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

## Licence

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license ([LICENSE-MIT](LICENSE-MIT)) at your option.
## Capabilities

<!-- capabilities:archive -->
**Archives (ZIP, TAR, 7z, RAR)** (archive)

| Feature | Read | Write |
|---|---|---|
| Browse | generated images (`doc:tools/y5/diff-check.sh`): this crate reads cpio, ar, CAB, LHA and StuffIt (cpio made by the native tool: tree and content hashes equal). Disk Atlas also reads ZIP, 7z and TAR (plain, gz, xz), checked the same way, and RAR through libarchive, read from the seeds and not differentially checked | - |
| Create | - | partial: Disk Atlas creates ZIP, 7z and TAR (plain, gz, xz, zst), always as a new file; this crate itself has no writer |
<!-- /capabilities:archive -->
