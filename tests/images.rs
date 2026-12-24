mod common;
use aromnt::deleted::{self, Data};
use aromnt::dev::{Dev, ReadAt};
use aromnt::fs::*;
use aromnt::volumes::{Options, Set};
use aromnt::{jfs1::Jfs1, jfs2::Jfs2, lvm};
use common::*;
use std::path::PathBuf;
use std::sync::Arc;

struct Mem(Vec<u8>);
impl ReadAt for Mem {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        let o = off as usize;
        anyhow::ensure!(o + buf.len() <= self.0.len(), "past end");
        buf.copy_from_slice(&self.0[o..o + buf.len()]);
        Ok(())
    }
}
fn mem(i: Img) -> Dev {
    Arc::new(Mem(i.0))
}
fn slurp(f: &dyn Fs, path: &str) -> Vec<u8> {
    let m = f.map(f.resolve(path).unwrap()).unwrap();
    let mut out = vec![];
    // An odd chunk size exercises unaligned reads.
    while (out.len() as u64) < m.size {
        out.extend(m.read(f.dev(), out.len() as u64, 70_001).unwrap());
    }
    out
}
fn names(f: &dyn Fs, ino: u64) -> Vec<String> {
    f.readdir(ino).unwrap().into_iter().map(|e| String::from_utf8(e.name).unwrap()).collect()
}

fn check_jfs2(f: &dyn Fs) {
    assert_eq!(names(f, 2), ["big", "dir", "hello", "link", "longlink", "prealloc"]);
    let a = f.stat(4).unwrap();
    assert_eq!((a.mode, a.nlink, a.uid, a.gid, a.size, a.blocks), (0o100644, 1, 201, 1, 5000, 16));
    let t = |n: u32| Time { sec: NOW as i64 + n as i64, nsec: 500 + n };
    assert_eq!((a.atime, a.ctime, a.mtime, a.otime), (t(0), t(1), t(2), Some(t(3))));
    assert_eq!(slurp(f, "/hello"), pattern(4, 5000));
    assert_eq!(f.readlink(5).unwrap(), b"dir/hello");
    assert_eq!(f.readlink(7).unwrap(), "a/".repeat(150).into_bytes());
    let mut want = pattern(8, 4096);
    want.resize(8192, 0);
    assert_eq!(slurp(f, "prealloc"), want);
    let mut want = vec![];
    for c in pattern(6, BIG_EXTENTS as usize * 4096).chunks(4096) {
        want.extend(c);
        want.extend([0; 4096]);
    }
    assert!(slurp(f, "big") == want);
    assert_eq!(names(f, 32), (0..200).map(dir_name).collect::<Vec<_>>());
    assert_eq!(f.resolve(&format!("/dir/{}", dir_name(150))).unwrap(), 4);
    assert_eq!(f.parent(32).unwrap(), 2);
    assert!(f.stat(9).is_err() && f.stat(5000).is_err() && f.stat(u64::MAX).is_err());
}

fn check_jfs1(f: &dyn Fs) {
    assert_eq!(names(f, 2), ["small", "single", "double", "large", "link", "huge", "far"]);
    assert_eq!(slurp(f, "small"), pattern(17, 4796));
    assert_eq!(slurp(f, "single"), pattern(18, 100_000));
    let d = slurp(f, "double");
    assert_eq!(d.len(), (5 << 20) + 123);
    assert_eq!(d[..4096], pattern(190, 4096)[..]);
    assert!(d[4096..(5 << 20) - 4096].iter().all(|&b| b == 0));
    assert_eq!(d[(5 << 20) - 4096..], pattern(191, 4096 + 123)[..]);
    let l = slurp(f, "large");
    assert!(l[..4 << 20].iter().all(|&b| b == 0));
    assert!(l[4 << 20..] == pattern(20, 200 * 1024)[..]);
    assert_eq!(f.readlink(21).unwrap(), b"single");
    let huge = f.resolve("huge").unwrap();
    assert_eq!(f.stat(huge).unwrap().size, (1 << 32) + 1000);
    let m = f.map(huge).unwrap();
    assert_eq!(m.read(f.dev(), 1 << 32, 5000).unwrap(), pattern(22, 1000));
    assert_eq!(slurp(f, "far"), b"far inode\n");
    let a = f.stat(17).unwrap();
    assert_eq!(
        (a.mode, a.mtime.sec, a.atime.sec, a.ctime.sec),
        (0o100640, NOW as i64, NOW as i64 + 1, NOW as i64 + 2)
    );
}

#[test]
fn jfs2_reads_everything() {
    let f = Jfs2::open(mem(jfs2(2048))).unwrap();
    assert!(f.notes().iter().any(|n| n.contains("NOT replayed")), "{:?}", f.notes());
    check_jfs2(&f);
}

#[test]
fn jfs2_finds_where_inode_fields_are() {
    // The number, the fileset, and all from the location of the extent on.
    let shifted =
        |d: usize| vec![(0, 4, 0), (4, 4, 4 + d), (8, 4, 8 + d), (12, 4, 12 + d), (16, 104, 16 + d)];
    let layouts = [
        vec![(0, 120, 0)],
        shifted(4),
        shifted(8),
        shifted(24),
        // Number before fileset, mode and owner first, times before size.
        vec![
            (8, 4, 0),
            (4, 4, 4),
            (52, 4, 8),
            (40, 12, 12),
            (56, 64, 32),
            (24, 16, 96),
            (16, 8, 112),
            (0, 4, 120),
        ],
        // Only the number moved, to the end.
        vec![(0, 8, 0), (12, 108, 12), (8, 4, 128)],
    ];
    for (n, l) in layouts.iter().enumerate() {
        let mut i = jfs2(2048);
        jfs2_other_layout(&mut i, l);
        let f = Jfs2::open(mem(i)).unwrap_or_else(|e| panic!("{n}: {e:#}"));
        println!("{n}: {:?}", f.notes());
        check_jfs2(&f);
    }
    // Nothing is made up when there is no root directory to be found.
    let mut i = jfs2(2048);
    i.p32(32 * 4096 + 2 * 512 + 4, 9);
    assert!(Jfs2::open(mem(Img(i.0.clone()))).is_err());
    let d = aromnt::jfs2::diagnose(&*mem(i));
    assert!(d.contains("0000d000 00000000 00000010 00000001") && d.contains("possible first inodes"), "{d}");
}

/// The superblock and the inode of the inode map of a real filesystem (superblock version 2), but
/// for the times and the name, with inodes 2 and 3 as made by us.
#[test]
fn captured_aix_superblock_and_inode() {
    let mut i = Img::new(0x7fe58 * 512 + 0x35 * 4096);
    let t = NOW as u32;
    #[rustfmt::skip]
    let cap: [(usize, &[u32]); 9] = [
        (0x8000, &[0x4a324653, 2, 0, t, 0, 0, 0x2f686f6d, 0x65000000]),
        (0x803c, &[0x7fe58, 0x1000, 0xc, 0x200, 9, 3, 0x2000, 0x100, 0]),
        (0x8060, &[0x400, 0xb, 0x400, 0x1d]),
        (0x8090, &[0x3500, 0xffcb, 9, 0x32, 1, 0x200]),
        (0xd000, &[0, 0x10, 1, 1, t, 0, 0x400, 0xb, 0, 0x2000, 0, 2, 0, 0, 1, 0x18000]),
        (0xd040, &[0, t, 0, 0, 0, t, 0, 0, 0, t, 0, 0, 0, t, 0, 0]),
        (0xd0f0, &[0x83000003, 0x00120000]),
        (0xd108, &[0x200, 0x25]),
        (0x26c00, &[0x400, 0x30]),
    ];
    for (at, w) in cap {
        w.iter().enumerate().for_each(|(n, w)| i.p32(at + n * 4, *w));
    }
    let at = 0x30000;
    for (ino, links) in [(2, 3), (3, 2)] {
        let a = at + ino * 512;
        inode2(&mut i, a, 0x30, ino as u32, 0o040755, links, 256, 0);
        i.p64(a + 224, 2);
        i.put(a + 240, &[0x83, 0]);
    }
    let r = at + 1024 + 224;
    i.put(r + 17, &[1]);
    i.put(r + 24, &[1]);
    i.put(r + 32, &[0, 0, 0, 0, 0, 0, 0, 3, 0xff, 10]);
    i.put(r + 42, b"lost+found");
    // What was never used can hold anything.
    i.put(at + 4 * 512, &pattern(1, 28 * 512));
    let f = Jfs2::open(mem(i)).unwrap();
    assert_eq!(f.size(), 0x7fe58 * 512);
    assert!(f.notes().iter().any(|n| n == "state: clean"), "{:?}", f.notes());
    assert!(!f.notes().iter().any(|n| n.contains("larger") || n.contains("layout")), "{:?}", f.notes());
    assert_eq!(f.readdir(2).unwrap(), [DirEnt { name: b"lost+found".to_vec(), ino: 3 }]);
    let a = f.stat(2).unwrap();
    assert_eq!((a.mode, a.nlink, a.uid, a.gid, a.size), (0o040755, 3, 201, 1, 256));
    assert_eq!(a.mtime.sec, NOW as i64 + 2);
    let mut live = vec![];
    assert_eq!(f.for_each_inode(&mut |i, _, _| live.push(i)).unwrap(), 0);
    assert_eq!(live, [2, 3]);
}

#[test]
fn jfs2_uses_secondary_superblock() {
    let mut i = jfs2(2048);
    i.0[0x8000..0x9000].fill(0);
    check_jfs2(&Jfs2::open(mem(i)).unwrap());
}

#[test]
fn jfs1_every_fragment_size() {
    for frag in [512, 1024, 2048, 4096] {
        check_jfs1(&Jfs1::open(mem(jfs1(16 << 20, frag))).unwrap());
    }
}

#[test]
fn jfs1_compressed_block_is_an_error_not_garbage() {
    let mut i = jfs1(16 << 20, 1024);
    let a = 32 * 4096 + 17 * 128 + 80;
    i.0[a] |= 0x20; // first, non-final block now claims to be two fragments short
    let f = Jfs1::open(mem(i)).unwrap();
    let e = f.map(17).unwrap().read(f.dev(), 0, 10).unwrap_err();
    assert!(e.to_string().contains("compressed"));
}

/// Directory bytes from a real AIX JFS2 inode (Xephon "AIX Update" 113, March
/// 2005, `fsdb` "display 32 a"), after `rm` of its only file, "myfile".
#[test]
fn captured_aix_directory_inode() {
    let mut i = jfs2(2048);
    let at = 40 * 4096;
    i.0[at + 224..at + 512].fill(0);
    #[rustfmt::skip]
    let cap: [(usize, [u32; 4]); 6] = [
        (0x0da, [0x00000000, 0x00000000, 0x00000000, 0x00022000]),
        (0x0ea, [0x00000000, 0x00008300, 0x08010000, 0x00000100]),
        (0x0fa, [0x00000000, 0x00000200, 0x00000000, 0x0021FF06]),
        (0x10a, [0x6D796669, 0x6C650000, 0x00000000, 0x00000000]),
        (0x11a, [0x00000000, 0x00000300, 0x00000000, 0x00000000]),
        (0x13a, [0x00000000, 0x00000400, 0x00000000, 0x00000000]),
    ];
    for (o, w) in cap {
        for (n, w) in w.into_iter().enumerate() {
            // Bytes before the directory root belong to the rest of the inode.
            for (k, b) in w.to_be_bytes().into_iter().enumerate() {
                if o + n * 4 + k >= 224 {
                    i.0[at + o + n * 4 + k] = b;
                }
            }
        }
    }
    let f = Jfs2::open(mem(Img(i.0.clone()))).unwrap();
    assert_eq!(f.parent(32).unwrap(), 2);
    assert_eq!(f.readdir(32).unwrap(), []);
    // The deleted name and its inode number are recovered from real AIX bytes.
    assert_eq!(f.scan_dir(32).unwrap().stale, [DirEnt { name: b"myfile".to_vec(), ino: 33 }]);

    // Undo the deletion: count of 1, and the freed slot's reused first two bytes.
    i.0[at + 0xf1] = 1;
    i.0[at + 0x100] = 0;
    let f = Jfs2::open(mem(i)).unwrap();
    assert_eq!(f.readdir(32).unwrap(), [DirEnt { name: b"myfile".to_vec(), ino: 33 }]);
}

#[test]
fn deleted_files() {
    let mut i = jfs2(2048);
    let f = Jfs2::open(mem(Img(i.0.clone()))).unwrap();
    assert!(deleted::find(&f).unwrap().files.is_empty());

    jfs2_delete_big(&mut i);
    let f = Jfs2::open(mem(Img(i.0.clone()))).unwrap();
    assert_eq!(names(&f, 2), ["dir", "hello", "link", "longlink", "prealloc"]);
    let d = deleted::find(&f).unwrap();
    assert!(d.notes.is_empty(), "{:?}", d.notes);
    let [d] = &d.files[..] else { panic!("{}", d.files.len()) };
    assert_eq!((d.attr.ino, &d.names[..]), (6, &[(2, b"big".to_vec())][..]));
    let bytes = BIG_EXTENTS as u64 * 4096;
    assert_eq!(d.data, Data::Mapped { bytes, reused: 0 });
    assert_eq!(d.file_name(), b"6_big");
    let m = f.map(6).unwrap();
    assert_eq!(m.read(f.dev(), 0, 4096).unwrap(), pattern(6, 4096));

    // A live file now owns the block after the first data block of "hello".
    i.p32(32 * 4096 + 4 * 512 + 224 + 32 + 12, 1000);
    let f = Jfs2::open(mem(i)).unwrap();
    let d = deleted::find(&f).unwrap();
    assert_eq!(d.files[0].data, Data::Mapped { bytes, reused: 8192 });
    assert_eq!(d.files[0].file_name(), b"6_big.REUSED");

    for frag in [512, 4096] {
        let mut i = jfs1(16 << 20, frag);
        jfs1_delete_single(&mut i);
        let f = Jfs1::open(mem(i)).unwrap();
        assert!(!names(&f, 2).contains(&"single".to_string()));
        let d = deleted::find(&f).unwrap();
        assert_eq!(d.files.len(), 1);
        assert_eq!(d.files[0].file_name(), b"18_single");
        assert_eq!(d.files[0].data, Data::Mapped { bytes: 100_000, reused: 0 });
        let m = f.map(18).unwrap();
        assert_eq!(m.read(f.dev(), 0, 100_000).unwrap(), pattern(18, 100_000));
    }
}

struct Tmp(PathBuf);
impl Tmp {
    fn new(name: &str, disks: &[Img]) -> (Self, Vec<PathBuf>) {
        let d = std::env::temp_dir().join(format!("aromnt-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p: Vec<_> = (0..disks.len()).map(|n| d.join(format!("disk{n}.img"))).collect();
        for (p, i) in p.iter().zip(disks) {
            std::fs::write(p, &i.0).unwrap();
        }
        (Self(d), p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn fs_of<'a>(s: &'a Set, n: &str) -> &'a dyn Fs {
    &**s.get(n).unwrap().fs.as_ref().unwrap().as_ref().unwrap()
}

#[test]
fn volume_group_end_to_end() {
    let disks = sample_vg();
    let (_t, p) = Tmp::new("vg", &disks);
    let s = Set::open(&p, &Options::default()).unwrap();
    assert!(!s.report.iter().any(|l| l.contains("WARNING")), "{:#?}", s.report);
    check_jfs2(fs_of(&s, "hd1"));
    check_jfs1(fs_of(&s, "hd2"));
    let raw = s.get("hd3").unwrap();
    assert!(raw.fs.is_none());
    assert!(raw.dev.read_vec(0, 2 * PP).unwrap() == pattern(3, 2 * PP));

    // Second disk only: the mirrored LV is whole, the others report what is missing.
    let s = Set::open(&p[1..], &Options::default()).unwrap();
    check_jfs1(fs_of(&s, "hd2"));
    assert!(s.get("hd3").unwrap().dev.read_vec(0, 512).is_err());
    assert!(s.get("hd1").unwrap().notes[0].contains("missing"), "{:?}", s.get("hd1").unwrap().notes);

    // Second mirror requested, but only the first disk supplied.
    let opt = Options { mirror: Some(1), scan: false };
    let s = Set::open(&p[..1], &opt).unwrap();
    assert!(s.get("hd2").unwrap().dev.read_vec(0, 512).is_err());
}

#[test]
fn damaged_metadata_falls_back() {
    let mut disks = sample_vg();
    disks.truncate(1);
    disks[0].0[7 * 512..8 * 512].fill(0); // backup LVM record
    disks[0].p32(136 * 512, 1); // first VGDA torn
    let (_t, p) = Tmp::new("bad", &disks);
    let s = Set::open(&p, &Options::default()).unwrap();
    assert!(s.report.iter().any(|l| l.contains("timestamps differ")), "{:#?}", s.report);
    check_jfs1(fs_of(&s, "hd2"));

    disks[0].p32(2242 * 512, 1); // both gone: scan finds the contiguous LV
    let (_t, p) = Tmp::new("scan", &disks);
    let s = Set::open(&p, &Options::default()).unwrap();
    let v = s.volumes.iter().find(|v| v.name == format!("scan_{:x}", PART1 * 512 + 10 * PP)).unwrap();
    check_jfs1(&**v.fs.as_ref().unwrap().as_ref().unwrap());
}

/// `pad` bytes of something else, then `i`.
fn shifted(i: &Img, pad: usize) -> Img {
    let mut o = Img::new(pad + i.0.len());
    o.put(4096, b"_LVM"); // a stray label must not be taken for a disk
    o.put(pad, &i.0);
    o
}

#[test]
fn searches_for_a_disk_that_starts_late() {
    let mut disks = sample_vg();
    // One label straddles a 4 MiB search step; the other disk starts normally.
    disks[0] = shifted(&disks[0], (4 << 20) - 512 * 5);
    let (_t, p) = Tmp::new("late", &disks);
    let s = Set::open(&p, &Options::default()).unwrap();
    assert!(s.report.iter().any(|l| l.contains("found at byte offset 0x3ff600")), "{:#?}", s.report);
    check_jfs2(fs_of(&s, "hd1"));
    check_jfs1(fs_of(&s, "hd2"));

    // First label destroyed: found through the second one.
    disks[0].0[(4 << 20) - 512 * 5 + 7 * 512..][..512].fill(0);
    let (_t, p) = Tmp::new("late2", &disks);
    check_jfs2(fs_of(&Set::open(&p, &Options::default()).unwrap(), "hd1"));

    // No LVM at all, just a filesystem part of the way in.
    let (_t, p) = Tmp::new("latefs", &[shifted(&jfs2(2048), 5 << 20)]);
    let s = Set::open(&p, &Options::default()).unwrap();
    check_jfs2(fs_of(&s, "scan_500000"));
}

/// Fails any read that touches `bad`.
struct Failing(Vec<u8>, std::ops::Range<u64>);
impl ReadAt for Failing {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> anyhow::Result<()> {
        let end = off + buf.len() as u64;
        anyhow::ensure!(end <= self.1.start || off >= self.1.end, "medium error");
        buf.copy_from_slice(&self.0[off as usize..end as usize]);
        Ok(())
    }
}

#[test]
fn images_are_exact_and_record_unreadable_areas() {
    let (t, _) = Tmp::new("image", &[]);
    // Several chunks, an odd length, and a run of zeros.
    let mut data = pattern(9, (17 << 20) + 777);
    data[1 << 20..3 << 20].fill(0);
    let out = t.0.join("good");
    let c = aromnt::image::copy(&Mem(data.clone()), &out, "test").unwrap();
    assert!(c.bad.is_empty());
    let read = |p: &std::path::Path| {
        let d = aromnt::xz::open(p).unwrap();
        d.read_vec(0, d.size() as usize).unwrap()
    };
    assert!(read(&out) == data);
    let d = aromnt::xz::open(&out).unwrap();
    for (at, n) in [(0, 1), ((4 << 20) - 3, 9), ((8 << 20) - 1, (4 << 20) + 2), (data.len() - 5, 5)] {
        assert!(d.read_vec(at as u64, n).unwrap() == data[at..at + n]);
    }
    assert!(d.read_vec(data.len() as u64 - 5, 6).is_err());
    // An ordinary reader takes it as one file.
    let mut plain = vec![];
    let file = std::fs::File::open(&out).unwrap();
    std::io::Read::read_to_end(&mut lzma_rust2::XzReader::new(file, true), &mut plain).unwrap();
    assert!(plain == data);
    // Damage and a missing end are noticed.
    let mut b = std::fs::read(&out).unwrap();
    assert_eq!(c.packed, b.len() as u64);
    let hurt = t.0.join("hurt");
    std::fs::write(&hurt, &b[..b.len() - 9]).unwrap();
    assert!(aromnt::xz::open(&hurt).is_err());
    b[500] ^= 1;
    std::fs::write(&hurt, &b).unwrap();
    let h = aromnt::xz::open(&hurt).unwrap();
    assert!(
        h.read_vec(0, 100).is_err() && h.read_vec(8 << 20, 100).unwrap() == data[8 << 20..(8 << 20) + 100]
    );
    // Again: nothing to add. Another disk's image is never touched.
    let whole = std::fs::read(&out).unwrap();
    assert_eq!(aromnt::image::copy(&Mem(data.clone()), &out, "test").unwrap().sha256, c.sha256);
    assert!(aromnt::image::copy(&Mem(pattern(7, data.len())), &out, "test").is_err());
    assert!(std::fs::read(&out).unwrap() == whole);
    // Stopped anywhere, it goes on to the same file. The last block of 4 MiB ends at `at`.
    let part = t.0.join("part");
    let b1 = aromnt::xz::XzDev::whole(std::fs::File::open(&out).unwrap(), &out).unwrap();
    let at = b1.packed_len(12 << 20) as usize;
    let mut hole = whole.clone();
    hole[at - 200..].fill(0);
    let mut torn = whole[..at].to_vec();
    torn[at - 500] ^= 1;
    for (n, left) in [
        &whole[..0],
        &whole[..99],
        &whole[..at],
        &whole[..at + 5000],
        &whole[..whole.len() - 1],
        &hole,
        &torn,
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&part, left).unwrap();
        let r = aromnt::image::copy(&Mem(data.clone()), &part, "test").unwrap();
        assert!((&r.sha256, &r.packed_sha256, r.packed) == (&c.sha256, &c.packed_sha256, c.packed), "{n}");
        assert!(std::fs::read(&part).unwrap() == whole, "{n}");
    }

    // Unreadable across a chunk boundary: one area, rounded out to 4 KiB.
    let edge = 8u64 << 20;
    let out = t.0.join("bad");
    let c = aromnt::image::copy(&Failing(data.clone(), edge - 100..edge + 5000), &out, "test").unwrap();
    assert_eq!(c.bad, [(edge - 4096, 4096 * 3)]);
    data[edge as usize - 4096..edge as usize + 8192].fill(0);
    assert!(read(&out) == data);
}

#[test]
fn personal_data_is_found_and_attributed() {
    use aromnt::{package, pii, pii_report, raw};
    let (t, p) = Tmp::new("pii", &sample_vg_with_pii());
    let mut set = Set::open(&p, &Options::default()).unwrap();
    set.find_deleted();
    let targets = [pii::Target { name: "aix-vg1".into(), vgid: "abc".into(), set: &set, mount: None }];
    let cfg = pii::Config {
        jobs: 3,
        tmp: t.0.join("tmp"),
        scanner: "none".into(),
        yara_rules: None,
        trufflehog: "none".into(),
        hash_url: None,
        hash_header: None,
    };
    let mut o = pii::scan(&targets, &cfg, &aromnt::journal::Journal::none());
    let of = |path: &[u8]| -> Vec<&pii::Finding> { o.findings.iter().filter(|f| f.path == path).collect() };
    let live = of(b"/hello");
    let kinds = |f: &[&pii::Finding]| f.iter().map(|f| f.label[..3].to_string()).collect::<Vec<_>>();
    assert_eq!(kinds(&live), ["A1 ", "C1i"], "{:#?}", o.findings);
    // hello is in the first logical partition of hd1, which is on the first disk only.
    assert!(live.iter().all(|f| f.volume == "hd1" && !f.deleted && f.disks.iter().eq([&p[0]])));
    // hd2 is mirrored: both disks hold the data.
    let gone = of(b"18_single");
    assert_eq!(kinds(&gone), ["D1 ", "E2 "]);
    assert!(gone.iter().all(|f| f.volume == "hd2" && f.deleted && f.disks.iter().eq([&p[0], &p[1]])));
    assert_eq!(o.findings.len(), 4);

    // Outside files: hd3 has no filesystem, and hd2's deleted file is in free space.
    let r = raw::scan(&targets, 3, true, true, &aromnt::journal::Journal::none());
    let at = |v: &str, l: &str| r.findings.iter().find(|f| f.volume == v && f.label.starts_with(l));
    let f = at("hd3", "A1").unwrap();
    assert!(f.path == raw::WHOLE.as_bytes() && f.matches == 1 && f.disks.iter().eq([&p[0]]), "{f:?}");
    let m = r.places.iter().find(|m| m.volume == "hd3" && m.label.starts_with("A1")).unwrap();
    let hd3 = &set.get("hd3").unwrap().dev;
    assert!(hd3.read_vec(m.offset, m.len as usize).unwrap().ends_with(b"219-09-9999"));
    assert_eq!(at("hd2", "D1").unwrap().path, raw::FREE.as_bytes());
    // hello is live, so it is not free space.
    assert!(at("hd1", "A1").is_none() && at("hd1", "C1i").is_none());
    assert!(r.signs.iter().any(|s| s.volume == "hd3" && s.detail.starts_with("clears or removes logs")));
    o.add_raw(&r);

    let ids = [(p[0].clone(), aromnt::diskid::DiskId { wwn: vec!["naa.123".into()], ..Default::default() })];
    let about = pii_report::About { ids: &ids.into(), targets: &targets, time: "now" };
    let dir = t.0.join("report");
    std::fs::create_dir(&dir).unwrap();
    pii_report::write(&dir, &o, &about).unwrap();
    for f in ["pii_report.txt", "pii_report.html", "findings.tsv"] {
        let s = std::fs::read_to_string(dir.join(f)).unwrap();
        assert!(s.contains("naa.123") && s.contains("/hello") && s.contains("hd2"), "{f}");
        for value in ["219-09", "4111", "Example-Only"] {
            assert!(!s.contains(value), "{f} shows a value");
        }
    }

    // Pack an image and a report, unpack with a separate reader, compare.
    let items = [(&p[0], "images/a.img"), (&dir.join("findings.tsv"), "report/findings.tsv")]
        .map(|(f, to)| package::Item { from: f.clone(), to: to.into(), sha256: None });
    let xz = t.0.join("out.tar.xz");
    let packed = package::create(&xz, "case", &items, false).unwrap();
    assert!(packed.size < packed.unpacked / 5, "{} of {}", packed.size, packed.unpacked);
    assert!(package::create(&xz, "case", &items, false).is_err());
    let r = lzma_rust2::XzReader::new(std::fs::File::open(&xz).unwrap(), true);
    let mut names = vec![];
    for e in tar::Archive::new(r).entries().unwrap() {
        let mut e = e.unwrap();
        names.push(e.path().unwrap().display().to_string());
        let mut b = vec![];
        std::io::Read::read_to_end(&mut e, &mut b).unwrap();
        if names.len() == 1 {
            assert!(b == std::fs::read(&p[0]).unwrap());
        }
    }
    assert_eq!(names, ["case/images/a.img", "case/report/findings.tsv", "case/MANIFEST.sha256"]);
}

#[test]
fn striped_volume() {
    let data = pattern(9, 4 * PP);
    let map = vec![vec![(0, 1)], vec![(1, 0)], vec![(0, 0)], vec![(1, 2)]];
    let spec = LvSpec { name: "st", data: &data, map, stripe: Some((16, 2)) };
    let (_t, p) = Tmp::new("stripe", &vg(&[4, 4], &[spec]));
    let s = Set::open(&p, &Options::default()).unwrap();
    let d = &s.get("st").unwrap().dev;
    assert!(d.read_vec(0, 4 * PP).unwrap() == data);
    assert!(d.read_vec(65_000, 200_000).unwrap() == data[65_000..265_000]);
}

/// Damaged evidence is normal: any corruption must give errors, never a panic,
/// hang or runaway allocation.
#[test]
fn corruption_never_panics() {
    let mut x = 0x9E3779B97F4A7C15u64;
    let mut rnd = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let walk = |f: &dyn Fs| {
        for ino in (0..40).chain([2051]) {
            let _ = f.stat(ino);
            let _ = f.readdir(ino);
            let _ = f.parent(ino);
            let _ = f.readlink(ino);
            if let Ok(m) = f.map(ino) {
                let _ = m.read(f.dev(), 0, 65536);
                let _ = m.read(f.dev(), m.size.saturating_sub(100), 4096);
            }
        }
    };
    // Regions holding metadata, so that flips matter.
    let (a, b) = (jfs2(2048).0, jfs1(16 << 20, 1024).0);
    let j2: Vec<_> = [
        (0x8000, 256),
        (11 * 4096 + 16 * 512, 512),
        (25 * 4096 + 3072, 16),
        (32 * 4096, 5120),
        (40 * 4096, 512),
        (60 * 4096, 12288),
        (70 * 4096, 32768),
    ]
    .into();
    let j1: Vec<_> =
        [(0x1000, 64), (32 * 4096, 3072), (200 * 4096, 512), (203 * 4096, 4096), (229 * 4096, 12288)].into();
    let mut opened = 0;
    for (img, regions, two) in [(a, j2, true), (b, j1, false)] {
        let mut img = Mem(img);
        for _ in 0..1500 {
            let mut undo = vec![];
            for _ in 0..1 + rnd(6) {
                let (o, n) = regions[rnd(regions.len())];
                let at = o + rnd(n);
                undo.push((at, img.0[at]));
                img.0[at] = [0, 0xff, 0x80, rnd(256) as u8][rnd(4)];
            }
            let dev: Arc<Mem> = Arc::new(std::mem::replace(&mut img, Mem(vec![])));
            let f = if two {
                Jfs2::open(dev.clone()).map(|f| Box::new(f) as Box<dyn Fs>)
            } else {
                Jfs1::open(dev.clone()).map(|f| Box::new(f) as Box<dyn Fs>)
            };
            if let Ok(f) = f {
                opened += 1;
                walk(&*f);
                let _ = deleted::find(&*f);
            }
            img = Arc::into_inner(dev).unwrap();
            for (at, v) in undo.into_iter().rev() {
                img.0[at] = v;
            }
        }
    }
    assert!(opened > 1000, "only {opened} images opened; the test is not reaching the readers");

    let mut d = Mem(sample_vg().swap_remove(0).0);
    for _ in 0..1500 {
        let at = [7 * 512, 136 * 512, 137 * 512, 153 * 512][rnd(4)] + rnd(512);
        let old = std::mem::replace(&mut d.0[at], rnd(256) as u8);
        if let Ok(Some(r)) = lvm::read_pv(&d) {
            let _ = lvm::read_vg(&[(&r, &d)]);
        }
        d.0[at] = old;
    }
}

/// Writes the sample disks for tests/fuse.sh.
#[test]
#[ignore]
fn write_sample_disks() {
    let dir = PathBuf::from(std::env::var("AROMNT_OUT").expect("AROMNT_OUT"));
    for (n, d) in sample_vg_with_pii().into_iter().enumerate() {
        std::fs::write(dir.join(format!("disk{n}.img")), d.0).unwrap();
    }
}
