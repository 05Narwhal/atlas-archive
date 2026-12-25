## Formats and methods

This crate reads five archive formats. It does not write them. Each has its own module with a `sniff` function for the first bytes of a file.

| Module | Format | Versions | Compression read |
|---|---|---|---|
| [`cpio`] | cpio | newc, crc, odc, binary in both byte orders | none in the format |
| [`ar`] | Unix `ar` | common, GNU and BSD long names | none in the format |
| [`cab`] | Microsoft Cabinet | one cabinet, also out of a set | stored, MSZIP, LZX, Quantum |
| [`lha`] | LHA / LZH | header levels 0 to 3 | `-lh0-`, `-lh4-` to `-lh7-` |
| [`sit`] | StuffIt | classic and StuffIt 5 | stored, RLE90, LZW, Huffman, LZAH, 13, Arsenic |

Entries with other methods are listed, and reading them returns an "unsupported" error. Thin `ar` archives are refused.

## Listing an archive

`cpio` and `ar` have a `list` function that returns the entries. `cab`, `lha` and `sit` have a type with a `parse` function, because reading their entries needs more than a byte range.

```rust,no_run
use std::path::Path;

use atlas_archive::{Limits, cpio, lha::Lha};
use atlas_fs_core::io::file::FileSource;

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = FileSource::open(Path::new("initramfs.cpio"))?;
for entry in cpio::list(&source, &Limits::default())? {
    println!("{:?} {:>10}  {}", entry.kind, entry.size, entry.path);
}

let source = FileSource::open(Path::new("tools.lzh"))?;
let archive = Lha::parse(&source, &Limits::default())?;
println!("{} entries", archive.entries().len());
# Ok(())
# }
```

All five give the same [`Entry`]: a path, a [`Kind`], a size, and the time, owner and mode where the format has them.

- **Paths are not safe to use as they are.** They are stored by whoever made the archive. Check each part before you create a file from one.
- **Times** are seconds since 1970. When [`Entry::local_time`] is set, the format stored a wall-clock time with no time zone.
- **cpio** reports symbolic link targets, and gives every name of a hard-linked file its data.
- **CAB** names not marked as UTF-8 are read as Latin-1.
- **StuffIt** names are converted from Mac Roman. A resource fork that has data is its own entry, `name.rsrc`.

## Reading an entry's bytes

[`Entry::data`] says where the content is.

| [`Data`] | Used by | How to read it |
|---|---|---|
| `Stored` | cpio, ar, LHA `-lh0-` | read `size` bytes at `offset` of the archive |
| `Folder` | CAB | decode the folder, then take `size` bytes at `offset` |
| `Member` | LHA, StuffIt | `extract` with that index |
| `Missing` | CAB | the content is in another cabinet of the set |
| `None` | all | nothing to read |

A CAB folder is one compressed run that holds many files. Decode it once for all of them.

```rust,no_run
use atlas_archive::cab::Cab;
use atlas_archive::{Data, Limits};
use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::BlockSource;

fn read_from_cab(source: &dyn BlockSource, name: &str) -> Result<Option<Vec<u8>>> {
    let cab = Cab::parse(source, &Limits::default())?;
    let Some(entry) = cab.entries().iter().find(|e| e.path == name) else {
        return Ok(None);
    };
    let Data::Folder { folder, offset } = entry.data else {
        return Ok(None);
    };
    let mut decoded = Vec::new();
    cab.decode_folder(source, folder as usize, &mut decoded, &Limits::default())?;
    Ok(decoded
        .get(offset as usize..)
        .and_then(|rest| rest.get(..entry.size as usize))
        .map(<[u8]>::to_vec))
}
```

For LHA and StuffIt, [`Lha::extract`](lha::Lha::extract) and [`Sit::extract`](sit::Sit::extract) decode one entry into any `Write` and check its CRC-16. StuffIt's Arsenic method checks itself instead. An error can come after some bytes were already written.

## Safety and limits

- No `unsafe`. The crate forbids it.
- Every offset and length in an archive is checked. Damage is an error, not a panic.
- [`Limits`] bounds the entries listed, 1,000,000 by default, and the decoded bytes, 16 GiB by default. A CAB folder is cut off at the byte limit, so check that you got the whole file.
- LHA and StuffIt read an entry's compressed bytes into memory before they decode it.

Not checked or not supported:

- The checksums of CAB data blocks and of the cpio `crc` format are not verified.
- Encrypted StuffIt forks are not read. A password-protected StuffIt 5 archive is refused.
- Sets of several cabinets are not joined.
