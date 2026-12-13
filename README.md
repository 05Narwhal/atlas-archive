# atlas-archive

Read-only parsers for cpio, ar, CAB, LHA and StuffIt archives in pure Rust, with no `unsafe`. Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family. Each format lists its entries from a `BlockSource` of `atlas-fs-core`; stored entries are a byte range of the archive and coded ones decode into a `Write`.

| Format | Status |
|---|---|
| cpio | newc, crc, odc, binary (both byte orders), newc hard links |
| ar | common, GNU and BSD long names; thin archives refused |
| CAB | Store, MSZIP |
| LHA, StuffIt | in progress |

Every length, offset and count read from a file is validated before use; the parsers return errors and never panic.

## Licence

GPL-3.0-or-later.
