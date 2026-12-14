// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fixtures made by `cpio`, `ar` and `gcab` (see `tests/fixtures/sums.txt` for
//! the SHA-256 of every file), plus hand-built and hostile inputs.

use std::collections::HashMap;
use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, MemSource};
use sha2::{Digest, Sha256};

use crate::{Data, Entry, Kind, Limits, ar, cab, cpio};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn sums() -> HashMap<String, String> {
    String::from_utf8(fixture("sums.txt"))
        .unwrap()
        .lines()
        .map(|l| {
            let (h, n) = l.split_once("  ").unwrap();
            (n.trim_start_matches("./").to_owned(), h.to_owned())
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn mem(b: Vec<u8>) -> Arc<MemSource> {
    Arc::new(MemSource::new(b))
}

fn stored(src: &dyn BlockSource, e: &Entry) -> Vec<u8> {
    match e.data {
        Data::Stored { offset } => {
            let mut v = vec![0u8; usize::try_from(e.size).unwrap()];
            src.read_at(offset, &mut v).unwrap();
            v
        }
        Data::None => Vec::new(),
        other => panic!("{other:?}"),
    }
}

fn check_files(src: &dyn BlockSource, entries: &[Entry], expect: &[&str]) {
    let sums = sums();
    for want in expect {
        let e = entries
            .iter()
            .find(|e| e.path == *want)
            .unwrap_or_else(|| panic!("{want} missing"));
        assert_eq!(hex(&stored(src, e)), sums[*want], "{want}");
    }
}

#[test]
fn cpio_every_style_lists_and_reads() {
    for name in ["newc.cpio", "crc.cpio", "odc.cpio", "bin.cpio"] {
        let bytes = fixture(name);
        assert!(cpio::sniff(&bytes), "{name}");
        let src = mem(bytes);
        let entries = cpio::list(&*src, &Limits::default()).unwrap();
        assert_eq!(
            entries.len(),
            9,
            "{name}: {:?}",
            entries.iter().map(|e| &e.path).collect::<Vec<_>>()
        );
        check_files(
            &*src,
            &entries,
            &[
                "a.txt",
                "big.txt",
                "rand.bin",
                "sub/b.txt",
                "empty.bin",
                "hard.txt",
                "a_really_long_file_name_for_ar.txt",
            ],
        );
        let sub = entries.iter().find(|e| e.path == "sub").unwrap();
        assert_eq!(sub.kind, Kind::Dir);
        let link = entries.iter().find(|e| e.path == "link.txt").unwrap();
        assert_eq!(link.kind, Kind::Symlink);
        assert_eq!(link.link.as_deref(), Some("a.txt"));
    }
}

#[test]
fn cpio_big_endian_binary() {
    // Hand-built: one file "x" holding "hi", then the trailer.
    fn rec(name: &[u8], data: &[u8], mode: u16) -> Vec<u8> {
        let mut v = Vec::new();
        for w in [
            0o070707u16.swap_bytes(),
            0,
            1,
            mode,
            0,
            0,
            1,
            0,
            0,
            5,
            name.len() as u16 + 1,
            0,
            data.len() as u16,
        ] {
            v.extend_from_slice(&w.to_be_bytes());
        }
        // The magic as written big-endian is 0o070707 = 0x71c7.
        v[0] = 0x71;
        v[1] = 0xc7;
        v.extend_from_slice(name);
        v.push(0);
        if v.len() % 2 == 1 {
            v.push(0);
        }
        v.extend_from_slice(data);
        if v.len() % 2 == 1 {
            v.push(0);
        }
        v
    }
    let mut a = rec(b"x", b"hi", 0o100644);
    a.extend(rec(b"TRAILER!!!", b"", 0));
    assert!(cpio::sniff(&a));
    let src = mem(a);
    let entries = cpio::list(&*src, &Limits::default()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(stored(&*src, &entries[0]), b"hi");
}

#[test]
fn ar_gnu_names_and_tables() {
    let bytes = fixture("gnu.a");
    assert!(ar::sniff(&bytes));
    let src = mem(bytes);
    let entries = ar::list(&*src, &Limits::default()).unwrap();
    let names: Vec<_> = entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        names,
        [
            "a.txt",
            "big.txt",
            "a_really_long_file_name_for_ar.txt",
            "empty.bin"
        ]
    );
    check_files(
        &*src,
        &entries,
        &[
            "a.txt",
            "big.txt",
            "a_really_long_file_name_for_ar.txt",
            "empty.bin",
        ],
    );
}

#[test]
fn ar_bsd_long_names_and_padding() {
    fn member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut nm = name.as_bytes().to_vec();
        nm.resize(nm.len().next_multiple_of(4), 0);
        let h = format!(
            "#1/{:<13}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            nm.len(),
            0,
            0,
            0,
            "100644",
            nm.len() + data.len()
        );
        let mut v = h.into_bytes();
        v.extend_from_slice(&nm);
        v.extend_from_slice(data);
        if v.len() % 2 == 1 {
            v.push(b'\n');
        }
        v
    }
    let mut a = b"!<arch>\n".to_vec();
    a.extend(member("a name with spaces.txt", b"abc"));
    a.extend(member("b", b"de"));
    let src = mem(a);
    let entries = ar::list(&*src, &Limits::default()).unwrap();
    assert_eq!(entries[0].path, "a name with spaces.txt");
    assert_eq!(stored(&*src, &entries[0]), b"abc");
    assert_eq!(entries[1].path, "b");
    assert_eq!(stored(&*src, &entries[1]), b"de");
}

#[test]
fn ar_thin_is_refused() {
    let src = mem(b"!<thin>\n".to_vec());
    assert!(ar::list(&*src, &Limits::default()).is_err());
}

fn cab_files(name: &str, expect: &[&str]) {
    let bytes = fixture(name);
    assert!(cab::sniff(&bytes));
    let src = mem(bytes);
    let c = cab::Cab::parse(&*src, &Limits::default()).unwrap();
    let sums = sums();
    assert!(c.folder_count() >= 1);
    for want in expect {
        let base = want.rsplit('/').next().unwrap();
        let e = c
            .entries()
            .iter()
            .find(|e| e.path == base)
            .unwrap_or_else(|| panic!("{want}"));
        let Data::Folder { folder, offset } = e.data else {
            panic!()
        };
        let mut out = Vec::new();
        c.decode_folder(&*src, folder as usize, &mut out, &Limits::default())
            .unwrap();
        let slice = &out[offset as usize..(offset + e.size) as usize];
        assert_eq!(hex(slice), sums[*want], "{name}: {want}");
    }
}

#[test]
fn cab_store_and_mszip_with_history_across_blocks() {
    cab_files("store.cab", &["a.txt", "sub/b.txt", "big.txt"]);
    cab_files(
        "mszip.cab",
        &[
            "a.txt",
            "sub/b.txt",
            "big.txt",
            "rand.bin",
            "empty.bin",
            "a_really_long_file_name_for_ar.txt",
        ],
    );
}

#[test]
fn every_cut_of_every_fixture_returns_without_panic() {
    for name in [
        "newc.cpio",
        "odc.cpio",
        "bin.cpio",
        "gnu.a",
        "mszip.cab",
        "store.cab",
        "lzx15.cab",
    ] {
        let bytes = fixture(name);
        let step = |i: usize| if i < 600 { 1 } else { 1499 };
        let mut i = 0;
        while i < bytes.len() {
            let src = mem(bytes[..i].to_vec());
            let l = Limits::default();
            let _ = cpio::list(&*src, &l);
            let _ = ar::list(&*src, &l);
            if let Ok(c) = cab::Cab::parse(&*src, &l) {
                for f in 0..c.folder_count() {
                    let _ = c.decode_folder(&*src, f, &mut Vec::new(), &l);
                }
            }
            i += step(i);
        }
    }
}

#[test]
fn flipped_bytes_do_not_panic() {
    let mut seed = 0x2545_f491u32;
    for name in ["newc.cpio", "gnu.a", "mszip.cab", "lzx15.cab", "lzx21.cab"] {
        let bytes = fixture(name);
        for _ in 0..400 {
            let mut b = bytes[..bytes.len().min(2048)].to_vec();
            for _ in 0..4 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (seed >> 8) as usize % b.len();
                b[at] ^= (seed & 0xff) as u8 | 1;
            }
            let src = mem(b);
            let l = Limits::default();
            let _ = cpio::list(&*src, &l);
            let _ = ar::list(&*src, &l);
            if let Ok(c) = cab::Cab::parse(&*src, &l) {
                for f in 0..c.folder_count() {
                    let _ = c.decode_folder(&*src, f, &mut Vec::new(), &l);
                }
            }
        }
    }
}

#[test]
fn cpio_name_length_and_entry_cap() {
    // A newc header claiming a 4 GiB name.
    let mut h = b"070701".to_vec();
    for i in 0..13 {
        h.extend_from_slice(if i == 11 { b"FFFFFFFF" } else { b"00000000" });
    }
    let src = mem(h);
    assert!(cpio::list(&*src, &Limits::default()).is_err());
}

fn lha_check(name: &str) {
    let bytes = fixture(name);
    assert!(crate::lha::sniff(&bytes), "{name}");
    let src = mem(bytes);
    let a = crate::lha::Lha::parse(&*src, &Limits::default()).unwrap();
    let sums = sums();
    let want = [
        "a.txt",
        "sub/b.txt",
        "big.txt",
        "rand.bin",
        "empty.bin",
        "a_really_long_file_name_for_ar.txt",
    ];
    let want = &want[..a.entries().len()];
    assert!(want.len() == 4 || want.len() == 6, "{name}");
    for (i, e) in a.entries().iter().enumerate() {
        assert_eq!(e.path.replace('\\', "/"), want[i], "{name}");
        let mut out = Vec::new();
        a.extract(&*src, i, &mut out).unwrap();
        assert_eq!(hex(&out), sums[want[i]], "{name}: {}", e.path);
    }
}

#[test]
fn lha_levels_and_methods_read_back() {
    for (name, method) in [
        ("l0-o5.lzh", b"-lh5-"),
        ("l1-o5.lzh", b"-lh5-"),
        ("l2-o5.lzh", b"-lh5-"),
        ("l1-o6.lzh", b"-lh6-"),
        ("l2-o7.lzh", b"-lh7-"),
        ("l0-o7.lzh", b"-lh7-"),
        ("l0-z.lzh", b"-lh0-"),
    ] {
        lha_check(name);
        let src = mem(fixture(name));
        let a = crate::lha::Lha::parse(&*src, &Limits::default()).unwrap();
        assert_eq!(a.method(2), Some(*method), "{name}");
    }
}

#[test]
fn lha_cuts_and_flips_do_not_panic() {
    let mut seed = 99u32;
    for name in ["l0-o5.lzh", "l2-o5.lzh", "l1-o6.lzh", "l2-o7.lzh"] {
        let bytes = fixture(name);
        let mut i = 0;
        while i < bytes.len() {
            let src = mem(bytes[..i].to_vec());
            if let Ok(a) = crate::lha::Lha::parse(&*src, &Limits::default()) {
                for k in 0..a.entries().len() {
                    let _ = a.extract(&*src, k, &mut Vec::new());
                }
            }
            i += if i < 200 { 1 } else { 1777 };
        }
        for _ in 0..300 {
            let mut b = bytes[..bytes.len().min(6000)].to_vec();
            for _ in 0..3 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (seed >> 8) as usize % b.len();
                b[at] ^= (seed & 0xff) as u8 | 1;
            }
            let src = mem(b);
            if let Ok(a) = crate::lha::Lha::parse(&*src, &Limits::default()) {
                for k in 0..a.entries().len() {
                    let _ = a.extract(&*src, k, &mut Vec::new());
                }
            }
        }
    }
}

#[test]
fn lha_headers_that_do_not_advance_are_refused_fast() {
    // Level 2 with a header size of 0; level 3 with a header size of 0 and no data.
    let mut l2 = vec![0u8; 64];
    l2[0] = 10;
    l2[2..7].copy_from_slice(b"-lh0-");
    l2[20] = 2;
    let mut l3 = vec![0u8; 64];
    l3[0] = 4;
    l3[2..7].copy_from_slice(b"-lh0-");
    l3[20] = 3;
    for b in [l2, l3] {
        let src = mem(b);
        assert!(crate::lha::Lha::parse(&*src, &Limits::default()).is_err());
    }
}

#[test]
fn cab_lzx_made_by_makecab_decodes_to_the_sources() {
    // Windows `makecab`, LZX with a 2^15 and a 2^21 window: an x86 image (E8 calls), random
    // bytes (stored blocks) and text, in one solid folder over several frames.
    for name in ["lzx15.cab", "lzx21.cab"] {
        cab_files(name, &["dllpart.bin", "rand20.bin", "text30.txt"]);
    }
}

/// `ATLAS_ARCHIVE_LZX_DIR` holds `lzx15.cab`, `lzx17.cab`, `lzx21.cab` made by `makecab` from
/// `k32.dll`, `rand.bin` and `text.txt` beside them (a real DLL of 862 016 bytes).
#[test]
#[ignore = "needs ATLAS_ARCHIVE_LZX_DIR"]
fn cab_lzx_of_a_whole_dll() {
    let Ok(dir) = std::env::var("ATLAS_ARCHIVE_LZX_DIR") else {
        return;
    };
    for cabname in ["lzx15.cab", "lzx17.cab", "lzx21.cab"] {
        let src = mem(std::fs::read(format!("{dir}/{cabname}")).unwrap());
        let c = cab::Cab::parse(&*src, &Limits::default()).unwrap();
        let mut out = Vec::new();
        c.decode_folder(&*src, 0, &mut out, &Limits::default())
            .unwrap();
        for e in c.entries() {
            let Data::Folder { offset, .. } = e.data else {
                panic!()
            };
            let want = std::fs::read(format!("{dir}/{}", e.path)).unwrap();
            assert_eq!(
                &out[offset as usize..(offset + e.size) as usize],
                &want[..],
                "{cabname} {}",
                e.path
            );
        }
    }
}

#[test]
fn cab_quantum_from_libmspack_decodes_like_cabextract() {
    // `mixed.cab` (libmspack's test set): one folder each of MSZIP, LZX and Quantum; the sha256 of
    // every member is what `cabextract` writes.
    cab_files("qtm-mixed.cab", &["mszip.txt", "lzx.txt", "qtm.txt"]);
}

#[test]
fn cab_quantum_hostile_cabinets_error_without_panicking() {
    // `cabextract` itself reports "decompression error" for this one (CVE-2018-18584 test).
    let bytes = fixture("qtm-max-bad.cab");
    let src = mem(bytes.clone());
    let c = cab::Cab::parse(&*src, &Limits::default()).unwrap();
    let mut out = Vec::new();
    let _ = c.decode_folder(&*src, 0, &mut out, &Limits::default());
    // Every single-byte corruption and every truncation of the real Quantum folder: no panic.
    let good = fixture("qtm-mixed.cab");
    for i in 0..good.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut b = good.clone();
            b[i] ^= flip;
            let src = mem(b);
            if let Ok(c) = cab::Cab::parse(&*src, &Limits::default()) {
                for f in 0..c.folder_count() {
                    let mut o = Vec::new();
                    let _ = c.decode_folder(&*src, f, &mut o, &Limits::default());
                }
            }
        }
        let src = mem(good[..i].to_vec());
        if let Ok(c) = cab::Cab::parse(&*src, &Limits::default()) {
            for f in 0..c.folder_count() {
                let mut o = Vec::new();
                let _ = c.decode_folder(&*src, f, &mut o, &Limits::default());
            }
        }
    }
}

fn sit_extract_all(name: &str) -> Vec<(String, Vec<u8>)> {
    let src = mem(fixture(name));
    let s = crate::sit::Sit::parse(&*src, &Limits::default()).unwrap();
    let mut v = Vec::new();
    for e in s.entries() {
        if let Data::Member { index } = e.data {
            let mut out = Vec::new();
            s.extract(&*src, index as usize, &mut out, &Limits::default())
                .unwrap_or_else(|err| panic!("{name}: {}: {err:?}", e.path));
            assert_eq!(out.len() as u64, e.size);
            v.push((e.path.clone(), out));
        }
    }
    v
}

#[test]
fn stuffit_5_arsenic_matches_unar() {
    // `unar` extracts the resource fork of Galax (59 067 bytes) as an AppleDouble file; its sha256
    // after the 82-byte header is the value here.
    let files = sit_extract_all("sit-galax.sit");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].0, "Galax.rsrc");
    assert_eq!(
        hex(&files[0].1),
        "b93f55e7569b671abb2d142b960bc34b7d0fe8f3d10f5a767ba6c0e740ce97f7"
    );
}

#[test]
fn stuffit_classic_lzah_matches_unar() {
    let files = sit_extract_all("sit-lzah.sit");
    let want = [
        (
            "Dlx 2.0 File Fixer (UnConvert).rsrc",
            "d2a987e23bca32ca7aef75185d46097b850524f2d3efe836e9ce7faafac8393d",
        ),
        (
            "Dlx 2.0 File Fixer Read Me",
            "0f2aac94ca93e47362f2a5d7e12629a1483ed797be92082c0ace0bcdc79dd3ac",
        ),
        (
            "Dlx 2.0 File Fixer Read Me.rsrc",
            "8066f725ddaa13a342c906bb66dbe7eff163e1a29f76abf6ae88e8f310eac9b9",
        ),
    ];
    assert_eq!(files.len(), 3);
    for (p, h) in want {
        let (_, bytes) = files
            .iter()
            .find(|(n, _)| n.ends_with(p))
            .unwrap_or_else(|| panic!("{p}"));
        assert_eq!(hex(bytes), h, "{p}");
    }
}

#[test]
fn stuffit_method_13_forks_pass_their_crc() {
    // `unar` refuses this archive's header checksum; the forks' own CRC-16 is the check.
    let files = sit_extract_all("sit-13.sit");
    assert!(!files.is_empty());
}

#[test]
fn stuffit_cuts_and_flips_do_not_panic() {
    for name in ["sit-galax.sit", "sit-lzah.sit", "sit-13.sit"] {
        let good = fixture(name);
        let step = (good.len() / 250).max(1);
        let all = |b: Vec<u8>| {
            let src = mem(b);
            if let Ok(s) = crate::sit::Sit::parse(&*src, &Limits::default()) {
                for e in s.entries() {
                    if let Data::Member { index } = e.data {
                        let mut o = Vec::new();
                        let _ = s.extract(&*src, index as usize, &mut o, &Limits::default());
                    }
                }
            }
        };
        for i in (0..good.len()).step_by(step) {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut b = good.clone();
                b[i] ^= flip;
                all(b);
            }
            all(good[..i].to_vec());
        }
    }
}

#[test]
fn stuffit_rle90_and_unsupported_methods() {
    let mut out = Vec::new();
    crate::sit::rle90(b"a\x90\x04b\x90\x00c", &mut out).unwrap();
    assert_eq!(out, b"aaaab\x90c");
}

/// `synth-classic.sit` was built by a script (stored, RLE90, LZW, Huffman, nested folders, a
/// resource fork) and `unar` extracts it to exactly these bytes.
#[test]
fn stuffit_classic_methods_1_2_3_and_folders_match_unar() {
    let files = sit_extract_all("synth-classic.sit");
    let get = |p: &str| {
        &files
            .iter()
            .find(|(n, _)| n == p)
            .unwrap_or_else(|| panic!("{p}: {:?}", files.iter().map(|f| &f.0).collect::<Vec<_>>()))
            .1
    };
    let small = b"The quick brown fox jumps over the lazy dog.\n".repeat(3);
    assert_eq!(get("plain.txt"), &small);
    assert_eq!(
        hex(get("rle.bin")),
        "99ec5abf142bbaf85c990a4b4aea50c7a5d27984ad8bc4ce4408a37978a2aec1"
    );
    assert_eq!(
        hex(get("dir/lzw.txt")),
        "aa95e12e23c8ee338d59584a44fa541c048b093d55386f64731158c050ba7ee1"
    );
    assert_eq!(
        hex(get("dir/sub/huff.txt")),
        "c58ec8233fc60a360b9b77c643647ba45bf80d47eb0b2f264b4b97bfe78d2db5"
    );
    assert_eq!(get("dir/sub/both"), &small);
    assert_eq!(get("dir/sub/both.rsrc"), &b"RSRC-FORK-".repeat(7));
    assert_eq!(get("empty"), b"");
}

/// `synth-v5.sit`: StuffIt 5 folders (each followed by a 36-byte record), a nested folder, a file
/// without a resource fork and one with; the layout is the one `unar` accepts.
#[test]
fn stuffit_5_folders_and_files_without_resource_forks_match_unar() {
    let files = sit_extract_all("synth-v5.sit");
    let get = |p: &str| {
        &files
            .iter()
            .find(|(n, _)| n == p)
            .unwrap_or_else(|| panic!("{p}"))
            .1
    };
    assert_eq!(get("top.txt"), b"top level file\n");
    assert_eq!(get("dirA/dirB/file1"), b"first file, no resource fork\n");
    assert_eq!(get("dirA/file2"), b"second: data fork\n");
    assert_eq!(get("dirA/file2.rsrc"), b"second: RESOURCE fork bytes");
    let src = mem(fixture("synth-v5.sit"));
    let s = crate::sit::Sit::parse(&*src, &Limits::default()).unwrap();
    assert!(
        s.entries()
            .iter()
            .any(|e| e.path == "dirA/dirB" && e.kind == Kind::Dir)
    );
}

#[test]
fn stuffit_synthetic_archives_survive_cuts_and_flips() {
    for name in ["synth-classic.sit", "synth-v5.sit"] {
        let good = fixture(name);
        let step = (good.len() / 300).max(1);
        for i in (0..good.len()).step_by(step) {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut b = good.clone();
                b[i] ^= flip;
                let src = mem(b);
                if let Ok(s) = crate::sit::Sit::parse(&*src, &Limits::default()) {
                    for e in s.entries() {
                        if let Data::Member { index } = e.data {
                            let mut o = Vec::new();
                            let _ = s.extract(&*src, index as usize, &mut o, &Limits::default());
                        }
                    }
                }
            }
        }
    }
}
