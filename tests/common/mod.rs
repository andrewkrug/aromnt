//! Builds small AIX-style images from the layouts in docs/FORMATS.md.
//! These prove the code matches our reading of the format, not that the reading
//! is right: for that, see the captured-bytes tests and docs/FORMATS.md.
#![allow(dead_code, clippy::too_many_arguments)]

pub const NOW: u64 = 1_700_000_000;

pub struct Img(pub Vec<u8>);
impl Img {
    pub fn new(len: usize) -> Self {
        Self(vec![0; len])
    }
    pub fn put(&mut self, o: usize, b: &[u8]) {
        self.0[o..o + b.len()].copy_from_slice(b);
    }
    pub fn p16(&mut self, o: usize, v: u16) {
        self.put(o, &v.to_be_bytes());
    }
    pub fn p32(&mut self, o: usize, v: u32) {
        self.put(o, &v.to_be_bytes());
    }
    pub fn p64(&mut self, o: usize, v: u64) {
        self.put(o, &v.to_be_bytes());
    }
}

/// Deterministic, position-dependent file contents.
pub fn pattern(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

// ---------------------------------------------------------------- JFS2

const B: usize = 4096;

fn pxd(i: &mut Img, o: usize, len: u32, addr: u32) {
    i.p32(o, len << 8);
    i.p32(o + 4, addr);
}

fn xad(i: &mut Img, o: usize, flag: u8, off: u32, len: u32, addr: u32) {
    i.0[o] = flag;
    i.p32(o + 4, off);
    pxd(i, o + 8, len, addr);
}

fn xroot(i: &mut Img, at: usize, flag: u8, xads: &[(u8, u32, u32, u32)]) {
    let r = at + 224;
    i.0[r + 16] = flag;
    i.p16(r + 18, 2 + xads.len() as u16);
    i.p16(r + 20, 18);
    for (n, &(f, off, len, addr)) in xads.iter().enumerate() {
        xad(i, r + 32 + n * 16, f, off, len, addr);
    }
}

const NLINK: usize = 56;

pub fn inode2(
    i: &mut Img,
    at: usize,
    fileset_ext: u32,
    ino: u32,
    mode: u32,
    nlink: u32,
    size: u64,
    nblk: u64,
) {
    i.p64(at, ino as u64);
    i.p32(at + 8, 1);
    i.p32(at + 12, 7);
    i.p32(at + 16, 0x4192531f);
    pxd(i, at + 24, 4, fileset_ext);
    i.p64(at + 32, size);
    i.p64(at + 40, nblk);
    i.p32(at + 48, 201);
    i.p32(at + 52, 1);
    i.p32(at + NLINK, nlink);
    i.p32(at + 60, mode);
    for n in 0..4 {
        i.p64(at + 64 + n * 16, NOW + n as u64);
        i.p32(at + 72 + n * 16, 500 + n as u32);
    }
}

/// From what real disks have to the order of Linux JFS, as (from, length, to).
const TO_LINUX: [(usize, usize, usize); 7] =
    [(4, 4, 8), (12, 4, 12), (16, 4, 0), (24, 24, 16), (56, 4, 40), (48, 8, 44), (60, 68, 52)];

/// Put the fields of all inodes in the order of Linux JFS, then move them as given, and give the
/// aggregate inode fileset 1.
pub fn jfs2_other_layout(i: &mut Img, moves: &[(usize, usize, usize)]) {
    let table = 11 * B + 16 * 512;
    let extents = (0..64).map(|n| if n < 32 { 32 * B + n * 512 } else { 40 * B + (n - 32) * 512 });
    for at in extents.chain([table]).collect::<Vec<_>>() {
        for (n, moves) in [&TO_LINUX[..], moves].into_iter().enumerate() {
            let old = i.0[at..at + 224].to_vec();
            i.0[at..at + 224].fill(0);
            for &(from, len, to) in moves {
                i.put(at + to, &old[from..from + len]);
            }
            if n == 0 && old.iter().any(|&b| b != 0) {
                i.p32(at + 4, if at == table { 1 } else { 16 });
            }
        }
    }
}

/// Write one directory entry using `slots` (first is the head); returns slots used.
fn dirent(i: &mut Img, page: usize, first: usize, ino: u64, name: &[u8]) -> usize {
    let h = page + first * 32;
    i.p64(h, ino);
    i.0[h + 9] = name.len() as u8;
    let (a, mut rest) = name.split_at(name.len().min(22));
    i.put(h + 10, a);
    let (mut link, mut s) = (h + 8, first);
    while !rest.is_empty() {
        s += 1;
        i.0[link] = s as u8;
        let (a, r) = rest.split_at(rest.len().min(30));
        i.0[page + s * 32 + 1] = a.len() as u8;
        i.put(page + s * 32 + 2, a);
        (link, rest) = (page + s * 32, r);
    }
    i.0[link] = 0xff;
    s - first + 1
}

pub const BIG_EXTENTS: u32 = 600;

pub fn dir_name(n: usize) -> String {
    format!("entry_{n:04}_{}", "x".repeat(n % 90))
}

pub fn jfs2(blocks: usize) -> Img {
    let mut i = Img::new(blocks * B);
    for sb in [0x8000, 0xF000] {
        i.put(sb, b"J2FS");
        i.p32(sb + 4, 2);
        i.p64(sb + 8, NOW);
        i.put(sb + 24, b"/home");
        i.p64(sb + 56, (blocks * 8) as u64);
        for (n, v) in [4096, 12, 512, 9, 3, 8192, 0x100, 2].into_iter().enumerate() {
            i.p32(sb + 64 + n * 4, v); // the last: dirty
        }
        pxd(&mut i, sb + 96, 4, 11);
    }
    // Aggregate inode table at block 11; inode 16 maps the inode map, in two extents.
    let a16 = 11 * B + 16 * 512;
    inode2(&mut i, a16, 11, 16, 0o100000, 1, 8192, 2);
    xroot(&mut i, a16, 0x83, &[(0, 0, 1, 20), (0, 1, 1, 25)]);
    pxd(&mut i, 25 * B + 3072, 4, 32);
    pxd(&mut i, 25 * B + 3080, 4, 40);

    let at = |ino: usize| if ino < 32 { 32 * B + ino * 512 } else { 40 * B + (ino - 32) * 512 };
    let ext = |ino: u32| if ino < 32 { 32 } else { 40 };
    macro_rules! ino {
        ($n:expr, $mode:expr, $nl:expr, $size:expr, $nb:expr) => {
            inode2(&mut i, at($n), ext($n as u32), $n as u32, $mode, $nl, $size as u64, $nb)
        };
    }

    // Root directory: entries inline in the inode.
    ino!(2, 0o040755, 3, 0, 0);
    let r = at(2) + 224;
    i.p64(r, 2);
    i.0[r + 16] = 0x83;
    let names: [(&[u8], u64); 6] =
        [(b"big", 6), (b"dir", 32), (b"hello", 4), (b"link", 5), (b"longlink", 7), (b"prealloc", 8)];
    i.0[r + 17] = 6;
    for (n, (name, ino)) in names.iter().enumerate() {
        i.0[r + 24 + n] = 1 + n as u8;
        dirent(&mut i, r, 1 + n, *ino, name);
    }

    ino!(4, 0x281a4, 1, 5000, 2);
    xroot(&mut i, at(4), 0x83, &[(0, 0, 2, 50)]);
    i.put(50 * B, &pattern(4, 5000));

    ino!(5, 0o120777, 1, 9, 0);
    i.0[at(5) + 240] = 0x80;
    i.put(at(5) + 256, b"dir/hello");

    let long = "a/".repeat(150);
    ino!(7, 0o120777, 1, long.len(), 1);
    xroot(&mut i, at(7), 0x83, &[(0, 0, 1, 52)]);
    i.put(52 * B, long.as_bytes());

    // Allocated but not recorded: stale bytes on disk must not be returned.
    ino!(8, 0o100600, 1, 8192, 2);
    xroot(&mut i, at(8), 0x83, &[(0, 0, 1, 53), (8, 1, 1, 54)]);
    i.put(53 * B, &pattern(8, B));
    i.put(54 * B, &[0xEE; B]);

    // 600 one-block extents with a hole after each: two levels of extent tree.
    ino!(6, 0o100644, 1, BIG_EXTENTS as usize * 2 * B, BIG_EXTENTS as u64);
    let data = pattern(6, BIG_EXTENTS as usize * B);
    let mut root = vec![];
    for (l, chunk) in (0..BIG_EXTENTS).collect::<Vec<_>>().chunks(254).enumerate() {
        let page = 60 + l;
        i.0[page * B + 16] = 0x02;
        i.p16(page * B + 18, 2 + chunk.len() as u16);
        i.p16(page * B + 20, 256);
        for (n, &e) in chunk.iter().enumerate() {
            // Physically reversed, so order mistakes show.
            let addr = 1000 + BIG_EXTENTS - 1 - e;
            xad(&mut i, page * B + 32 + n * 16, 0, e * 2, 1, addr);
            i.put(addr as usize * B, &data[e as usize * B..(e as usize + 1) * B]);
        }
        root.push((0, chunk[0] * 2, 1, page as u32));
    }
    xroot(&mut i, at(6), 0x85, &root);

    // A 200-entry directory: internal root, leaf pages, names spanning slots.
    ino!(32, 0o040750, 2, 0, 0);
    let r = at(32) + 224;
    i.p64(r, 2);
    let (mut page, mut slot, mut n_in, mut leaves) = (70usize, 5usize, 0usize, vec![0usize]);
    let init = |i: &mut Img, p: usize| {
        i.0[p * B + 16] = 0x02;
        i.0[p * B + 20] = 128;
        i.0[p * B + 21] = 1;
    };
    init(&mut i, page);
    for n in 0..200 {
        let name = dir_name(n);
        if slot + 5 > 128 {
            i.0[page * B + 17] = n_in as u8;
            page += 1;
            (slot, n_in) = (5, 0);
            leaves.push(n);
            init(&mut i, page);
        }
        i.0[page * B + 32 + n_in] = slot as u8;
        slot += dirent(&mut i, page * B, slot, 4, name.as_bytes());
        n_in += 1;
    }
    i.0[page * B + 17] = n_in as u8;
    assert!(leaves.len() <= 8);
    i.0[r + 16] = 0x85;
    i.0[r + 17] = leaves.len() as u8;
    for l in 0..leaves.len() {
        i.0[r + 24 + l] = 1 + l as u8;
        let e = r + (1 + l) * 32;
        pxd(&mut i, e, 1, 70 + l as u32);
        i.0[e + 8] = 0xff;
    }
    i
}

/// Delete /big as AIX does: drop it from the sorted table, chain its slot onto the
/// free list (first two bytes only) and zero the link count.
pub fn jfs2_delete_big(i: &mut Img) {
    let r = 32 * B + 2 * 512 + 224;
    i.0[r + 17] = 5;
    i.0.copy_within(r + 25..r + 30, r + 24);
    i.put(r + 32, &[7, 0]);
    i.p32(32 * B + 6 * 512 + NLINK, 0);
}

/// Delete /single: its space joins the previous entry; link count goes to 0.
pub fn jfs1_delete_single(i: &mut Img) {
    let d = 200 * B; // ".", "..", "small", "single": 12 + 12 + 16
    assert_eq!(&i.0[d + 48..d + 54], b"single");
    i.p16(d + 24 + 4, 16 + 16);
    i.p16(32 * B + 18 * 128 + 8, 0);
}

// ---------------------------------------------------------------- JFS1

/// `frag` bytes per fragment. Inodes: 2 root, 17 small, 18 single-indirect,
/// 19 double (4 KiB units), 20 double (128 KiB units), 21 link, 22 >4 GiB,
/// and one in the second allocation group.
pub fn jfs1(bytes: usize, frag: usize) -> Img {
    let mut i = Img::new(bytes);
    let per = B / frag;
    let agsize = 2048 * per; // 8 MiB groups
    let iag = 2048usize;
    for sb in [0x1000, 0x1F000] {
        i.put(sb, &[0x65, 0x87, 0x21, 0x43]);
        i.p32(sb + 8, agsize as u32);
        i.p32(sb + 16, (bytes / 512) as u32);
        i.p16(sb + 20, 4096);
        i.put(sb + 24, b"/home");
        i.put(sb + 30, b"hd1");
        i.p32(sb + 48, 1);
        i.p32(sb + 52, frag as u32);
        i.p32(sb + 56, iag as u32);
    }
    let at = |n: usize| if n < iag { 32 * B + n * 128 } else { (n / iag) * agsize * frag + (n % iag) * 128 };
    let far = iag + 3;
    let mk = |i: &mut Img, n: usize, mode: u32, nl: u16, size: u32, nb: u32| {
        let a = at(n);
        i.p32(a + 4, mode);
        i.p16(a + 8, nl);
        i.p32(a + 12, 100);
        i.p32(a + 16, 1);
        i.p32(a + 20, size);
        i.p32(a + 24, nb);
        for (k, o) in [28, 36, 44].into_iter().enumerate() {
            i.p32(a + o, NOW as u32 + k as u32);
        }
    };
    // Block allocator: whole blocks from 200 up (AG 0 inodes end at block 96).
    let mut next = 200usize;
    let mut alloc = |n: usize| {
        next += n;
        assert!(next < 2048, "synthetic image overflows AG 0");
        next - n
    };
    let da = |blk: usize| (blk * per) as u32;

    mk(&mut i, 2, 0o040755, 2, 512, 8);
    let d = alloc(1);
    i.p32(at(2) + 80, da(d));
    let ents: [(&[u8], usize); 9] = [
        (b".", 2),
        (b"..", 2),
        (b"small", 17),
        (b"single", 18),
        (b"double", 19),
        (b"large", 20),
        (b"link", 21),
        (b"huge", 22),
        (b"far", far),
    ];
    let mut o = d * B;
    for (n, (name, ino)) in ents.iter().enumerate() {
        let len = if n == ents.len() - 1 { d * B + 512 - o } else { (8 + name.len() + 4) & !3 };
        i.p32(o, *ino as u32);
        i.p16(o + 4, len as u16);
        i.p16(o + 6, name.len() as u16);
        i.put(o + 8, name);
        o += len;
    }

    // One full block and a tail in the fewest fragments, not block-aligned.
    let small = pattern(17, 4096 + 700);
    mk(&mut i, 17, 0o100640, 1, small.len() as u32, 0);
    let (b0, b1) = (alloc(1), alloc(1));
    let tail_frags = 700usize.div_ceil(frag);
    let start = if per > tail_frags { 1 } else { 0 };
    i.p32(at(17) + 80, da(b0));
    i.p32(at(17) + 84, (da(b1) + start as u32) | (((per - tail_frags) as u32) << 28));
    i.put(b0 * B, &small[..B]);
    i.put(b1 * B + start * frag, &small[B..]);

    let single = pattern(18, 100_000);
    mk(&mut i, 18, 0o100644, 1, 100_000, 0);
    let ind = alloc(1);
    i.p32(at(18) + 116, da(ind));
    for (k, c) in single.chunks(B).enumerate() {
        let b = alloc(1);
        i.p32(ind * B + k * 4, da(b));
        i.put(b * B, c);
    }

    // First 4 MiB is a hole except block 0; then the last blocks, 4 KiB units.
    let size = 5 * (1 << 20) + 123;
    mk(&mut i, 19, 0o100644, 1, size, 0);
    let (dbl, i0, i1) = (alloc(1), alloc(1), alloc(1));
    i.p32(at(19) + 116, da(dbl));
    i.p32(dbl * B, 0x1234); // segment id, not an address
    i.p32(dbl * B + 4, da(i0));
    i.p32(dbl * B + 12, da(i1));
    let b = alloc(1);
    i.p32(i0 * B, da(b));
    i.put(b * B, &pattern(190, B));
    let b = alloc(2);
    i.p32(i1 * B + 255 * 4, da(b));
    i.p32(i1 * B + 256 * 4, da(b + 1));
    i.put(b * B, &pattern(191, B + 123));

    // 4 MiB + 200 KiB: two 128 KiB units past 4 MiB.
    let size = 4 * (1 << 20) + 200 * 1024;
    mk(&mut i, 20, 0o100644, 1, size, 0);
    let (dbl, i1) = (alloc(1), alloc(1));
    i.p32(at(20) + 116, da(dbl));
    i.p32(dbl * B + 12, da(i1));
    let (u0, u1) = (alloc(32), alloc(32));
    i.p32(i1 * B, da(u1)); // reversed on disk
    i.p32(i1 * B + 4, da(u0));
    let p = pattern(20, 200 * 1024);
    i.put(u1 * B, &p[..128 * 1024]);
    i.put(u0 * B, &p[128 * 1024..]);

    mk(&mut i, 21, 0o120777, 1, 6, 0);
    i.put(at(21) + 80, b"single");

    // 4 GiB + 1000 bytes, only the last unit mapped; di_size keeps 1000.
    mk(&mut i, 22, 0o100600, 1, 1000, 9000);
    let (dbl, il) = (alloc(1), alloc(1));
    i.p32(at(22) + 116, da(dbl));
    let unit = ((1u64 << 32) - (4 << 20)) / (128 << 10);
    let (l2, k) = (1 + unit / 1024, unit % 1024);
    i.p32(dbl * B + l2 as usize * 8 + 4, da(il));
    let u = alloc(32);
    i.p32(il * B + k as usize * 4, da(u));
    i.put(u * B, &pattern(22, 1000));

    mk(&mut i, far, 0o100644, 1, 10, 0);
    let b = alloc(1);
    i.p32(at(far) + 80, da(b));
    i.put(b * B, b"far inode\n");
    i
}

// ---------------------------------------------------------------- LVM

pub const PP: usize = 1 << 20;
pub const PART1: usize = 4352;

pub struct LvSpec<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
    /// For each LP, its copies as (pv index, pp index), both 0-based.
    pub map: Vec<Vec<(usize, usize)>>,
    /// (log2 strip, width); `data` is then laid out striped.
    pub stripe: Option<(u16, u16)>,
}

pub fn vg(pps: &[usize], lvs: &[LvSpec]) -> Vec<Img> {
    const LEN: usize = 2098;
    let mut v = Img::new(LEN * 512);
    v.p32(0, NOW as u32);
    v.p32(4, 42);
    v.p32((LEN - 1) * 512, NOW as u32);
    v.p32((LEN - 1) * 512 + 4, 42);
    let vgid = |i: &mut Img, o: usize| {
        i.p32(o, 0x00c8b12c);
        i.p32(o + 4, 0x00004c00);
        i.p32(o + 8, 0x0000011c);
        i.p32(o + 12, 0xe3c7d496);
    };
    vgid(&mut v, 8);
    v.p16(24, lvs.len() as u16);
    v.p16(26, 256);
    v.p16(28, 20);
    v.p16(30, pps.len() as u16);
    v.p16(32, 2 * pps.len() as u16);
    v.p16(34, LEN as u16);
    let mut pvh = vec![];
    let mut s = 17;
    for (n, &c) in pps.iter().enumerate() {
        let h = s * 512;
        v.p32(h, 0x00c8b12c);
        v.p32(h + 4, 0xaaaa0000 + n as u32);
        v.p16(h + 16, c as u16);
        v.0[h + 18] = 1;
        v.p32(h + 20, PART1 as u32);
        v.p16(h + 24, 2);
        v.p16(h + 26, n as u16 + 1);
        pvh.push(h);
        s += (32 * (c + 1)).div_ceil(512);
    }
    let mut disks: Vec<Img> = pps.iter().map(|&c| Img::new(PART1 * 512 + c * PP)).collect();
    for (l, lv) in lvs.iter().enumerate() {
        let e = 512 + l * 32;
        v.p16(e, l as u16);
        v.p32(e + 4, 1016);
        v.p32(e + 12, lv.map.len() as u32);
        if let Some((sh, w)) = lv.stripe {
            v.p16(e + 20, sh);
            v.p16(e + 22, w);
        }
        v.put((LEN - 33) * 512 + l * 64, lv.name.as_bytes());
        for (lp, copies) in lv.map.iter().enumerate() {
            for (c, &(pv, pp)) in copies.iter().enumerate() {
                let p = pvh[pv] + 32 * (pp + 1);
                v.p16(p, l as u16 + 1);
                v.p32(p + 4, lp as u32 + 1);
                v.0[p + 8] = c as u8 * 2 + 1;
                v.0[p + 9] = 1;
                if lv.stripe.is_none() {
                    let a = (lp * PP).min(lv.data.len());
                    let b = (a + PP).min(lv.data.len());
                    disks[pv].put(PART1 * 512 + pp * PP, &lv.data[a..b]);
                }
            }
        }
        if let Some((sh, w)) = lv.stripe {
            // Write strip by strip, round-robin over each group of `w` LPs.
            let (sz, w) = (1usize << sh, w as usize);
            for (n, c) in lv.data.chunks(sz).enumerate() {
                let (group, in_group) = (n / (w * PP / sz), n % (w * PP / sz));
                let (pv, pp) = lv.map[group * w + in_group % w][0];
                disks[pv].put(PART1 * 512 + pp * PP + in_group / w * sz, c);
            }
        }
    }
    for (n, d) in disks.iter_mut().enumerate() {
        d.p32(0, 0xc9c2d4c1);
        d.p32(128, 0x00c8b12c);
        d.p32(132, 0xaaaa0000 + n as u32);
        for rec in [7 * 512, 70 * 512] {
            d.put(rec, b"_LVM");
            vgid(d, rec + 4);
            d.p32(rec + 20, 4344);
            d.p32(rec + 24, LEN as u32);
            d.p32(rec + 28, 136);
            d.p32(rec + 32, 2242);
            d.p16(rec + 44, n as u16 + 1);
            d.p16(rec + 46, 20);
            d.p32(rec + 48, 8);
            d.p32(rec + 52, 128);
            d.p32(rec + 56, 2234);
            d.p16(rec + 60, 1);
        }
        for psn in [136, 2242] {
            d.put(psn * 512, &v.0);
        }
    }
    disks
}

/// The volume group used by both the tests and the FUSE check: hd1 (jfs2,
/// scattered over two disks), hd2 (jfs, mirrored), hd3 (contiguous raw).
pub fn sample_vg() -> Vec<Img> {
    build_vg(jfs2(2048), jfs1(16 << 20, 1024), &pattern(3, 2 * PP))
}

pub fn sample_vg_with_deletions() -> Vec<Img> {
    let (mut a, mut b) = (jfs2(2048), jfs1(16 << 20, 1024));
    jfs2_delete_big(&mut a);
    jfs1_delete_single(&mut b);
    build_vg(a, b, &pattern(3, 2 * PP))
}

/// Made-up personal data.
pub const PII_LIVE: &str = "name: Test Person\nSSN: 219-09-9999\ncard 4111 1111 1111 1111\n";
pub const PII_DELETED: &str = "user=svc_backup\npassword=Example-Only-1\ndiagnosis: none\n";

/// Replace the start of a file's data, known by its pattern, with text.
fn overwrite(i: &mut Img, old: &[u8], text: &str) {
    let at = i.0.windows(512).step_by(512).position(|w| w == &old[..512]).unwrap() * 512;
    i.0[at..at + old.len()].fill(b' ');
    i.put(at, text.as_bytes());
}

/// Personal data in hd1:/hello, and in hd2:/single, which is deleted.
/// Made up.
pub const SECRET_RAW: &str = "\npostgres://alice:Example-Only-7Qzw4@db.example.com:5432/pay\nSSN: 219-09-9999\ncat /dev/null > /var/adm/wtmp\n";

pub fn sample_vg_with_pii() -> Vec<Img> {
    let (mut a, mut b) = (jfs2(2048), jfs1(16 << 20, 1024));
    overwrite(&mut a, &pattern(4, 5000), PII_LIVE);
    for (n, c) in pattern(18, 100_000).chunks(B).enumerate() {
        overwrite(&mut b, c, if n == 0 { PII_DELETED } else { "" });
    }
    jfs2_delete_big(&mut a);
    jfs1_delete_single(&mut b);
    // As in paging space: a credential between bytes that mean nothing.
    let mut c = pattern(3, 2 * PP);
    c[5000..5000 + SECRET_RAW.len()].copy_from_slice(SECRET_RAW.as_bytes());
    build_vg(a, b, &c)
}

fn build_vg(a: Img, b: Img, c: &[u8]) -> Vec<Img> {
    vg(
        &[40, 30],
        &[
            LvSpec {
                name: "hd1",
                data: &a.0,
                map: vec![(0, 9), (1, 3), (0, 2), (1, 4), (0, 3), (0, 1), (1, 0), (0, 30)]
                    .into_iter()
                    .map(|p| vec![p])
                    .collect(),
                stripe: None,
            },
            LvSpec {
                name: "hd2",
                data: &b.0,
                map: (0..16).map(|n| vec![(0, 10 + n), (1, 10 + n)]).collect(),
                stripe: None,
            },
            LvSpec { name: "hd3", data: c, map: vec![vec![(0, 35)], vec![(0, 36)]], stripe: None },
        ],
    )
}
