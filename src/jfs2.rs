//! AIX JFS2 (enhanced JFS).
//!
//! Shares ancestry with Linux JFS but is big-endian and differs in detail: 64-bit
//! inode numbers and single-byte names in directory entries, a 64-bit "..", and
//! 64-bit timestamps. IBM publishes no layout; that of the superblock and inodes is from a
//! dump of a real filesystem of superblock version 2, and anything not directly evidenced
//! (see docs/FORMATS.md) is checked against self-describing metadata on open.

use crate::dev::{be16, be32, be64, Dev, ReadAt};
use crate::fs::*;
use anyhow::{bail, ensure, Context, Result};
use std::collections::HashSet;

const SUPER1: u64 = 0x8000;
const SUPER2: u64 = 0xF000;
/// Where the first extent of the aggregate inode table has been seen: 32 inodes.
const AIT: u64 = 0xB000;
const INODE: usize = 512;
const INODE_EXTENT: u64 = 32 * INODE as u64;
const FILESET_INO: u64 = 16;
/// The area in which the table is looked for if it is not there.
const AREA: (u64, u64) = (0x9000, 0x20000);
const PAGE: usize = 4096;
const BT_ROOT: u8 = 0x01;
const BT_LEAF: u8 = 0x02;
const BT_INTERNAL: u8 = 0x04;
const XAD_NOTRECORDED: u8 = 0x08;
const MAX_DEPTH: usize = 12;

/// Position of the 24-bit length in the first word of an extent descriptor.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PxdFmt {
    LenHigh,
    LenLow,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum TimeFmt {
    /// 64-bit seconds, 32-bit nanoseconds, padding.
    T64,
    T32,
    Unknown,
}

/// Offsets of the fields of an inode. If the root directory does not have the known ones, they
/// are found out.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Layout {
    number: usize,
    /// None if no field has the fileset number in all inodes.
    fileset: Option<usize>,
    size: usize,
    nblocks: usize,
    nlink: usize,
    uid: usize,
    gid: usize,
    mode: usize,
    time: usize,
    /// Of the xtree or dtree root.
    root: usize,
}

/// As on real disks. The order of owner and group is not proven.
const AIX: Layout = Layout {
    number: 4, // low half of 64 bits
    fileset: None,
    size: 32,
    nblocks: 40,
    uid: 48,
    gid: 52,
    nlink: 56,
    mode: 60,
    time: 64,
    root: 224,
};

/// The order of Linux JFS, which has the same ancestor. Where the search starts for others.
const EXPECTED: Layout = Layout {
    number: 8,
    fileset: Some(4),
    size: 24,
    nblocks: 32,
    nlink: 40,
    uid: 44,
    gid: 48,
    mode: 52,
    time: 56,
    root: 224,
};

pub struct Jfs2 {
    dev: Dev,
    bsize: u64,
    size: u64,
    pxd: PxdFmt,
    time: TimeFmt,
    /// Offset of the inode extent array in an IAG page.
    inoext: usize,
    /// Page of the inode map that has the first inodes.
    first_iag: u64,
    at: Layout,
    imap: FileMap,
    notes: Vec<String>,
}

pub fn probe(dev: &dyn ReadAt) -> bool {
    [SUPER1, SUPER2].iter().any(|&o| dev.read_vec(o, 4).is_ok_and(|b| b == b"J2FS"))
}

fn state_name(s: u32) -> String {
    match s {
        0 => "clean".into(),
        1 => "was mounted when captured".into(),
        s => format!("not clean (state {s:#x})"),
    }
}

impl Jfs2 {
    pub fn open(dev: Dev) -> Result<Self> {
        let mut notes = vec![];
        let mut sb = dev.read_vec(SUPER1, 512)?;
        if &sb[..4] != b"J2FS" {
            sb = dev.read_vec(SUPER2, 512)?;
            ensure!(&sb[..4] == b"J2FS", "no JFS2 superblock");
            notes.push("primary superblock is damaged; using the secondary".into());
        }
        // The block size, its logarithm, the sector size and its logarithm.
        let block = be32(&sb, 64);
        let known = (512..=4096).contains(&block)
            && block.is_power_of_two()
            && [be32(&sb, 68), be32(&sb, 72), be32(&sb, 76)] == [block.trailing_zeros(), 512, 9];
        let size =
            be64(&sb, if known { 56 } else { 8 }).checked_mul(512).context("corrupt filesystem size")?;
        notes.push(format!("superblock version {}", be32(&sb, 4)));
        let name = sb[24..30].split(|&c| c == 0).next().unwrap_or_default();
        if known && !name.is_empty() {
            notes.push(format!("mount point starts with {} (6 characters are kept)", name.escape_ascii()));
        }
        if size > dev.size() {
            notes.push(format!("filesystem ({size} bytes) is larger than its volume ({})", dev.size()));
        }

        let mut fs = Self {
            dev,
            bsize: 4096,
            size,
            pxd: PxdFmt::LenHigh,
            time: TimeFmt::Unknown,
            inoext: 3072,
            first_iag: 1,
            at: EXPECTED,
            imap: FileMap::default(),
            notes: vec![],
        };
        let (inodes, fields_known) = fs.find_root(&sb, known)?;
        let bsize = fs.bsize;

        // l2bsize, l2bfactor, pbsize, l2pbsize sit together in the superblock and
        // locate the fields after them.
        let l2 = bsize.trailing_zeros() as u16;
        let mut sig = vec![];
        sig.extend(l2.to_be_bytes());
        sig.extend((l2 - 9).to_be_bytes());
        sig.extend(512u32.to_be_bytes());
        sig.extend(9u16.to_be_bytes());
        let state = (16..256)
            .step_by(2)
            .find(|&o| sb[o..].starts_with(&sig))
            .filter(|&o| be32(&sb, o + 12).is_power_of_two() && be32(&sb, o + 12) >= 8192)
            .map(|o| be32(&sb, o + 20))
            .or_else(|| known.then(|| be32(&sb, 92)))
            .filter(|s| *s <= 0xf);
        notes.push(match state {
            Some(0) => "state: clean".into(),
            Some(s) => format!(
                "state: {}; the journal is NOT replayed, so recent metadata changes may be missing",
                state_name(s)
            ),
            None => "state: could not be determined; treat metadata as possibly unreplayed".into(),
        });

        notes.append(&mut fs.notes);
        fs.notes = notes;
        if fields_known {
            fs.notes.push("owner and group may be the wrong way round: check with a file you know".into());
        } else {
            fs.find_fields(&inodes)?;
        }
        Ok(fs)
    }

    /// Follow the chain from the aggregate inode table over the inode map to the root directory,
    /// and return the 32 inodes that it is among, and whether they have the known layout.
    ///
    /// Which bit order, block size and offsets are right is found by trying: a wrong one does not
    /// lead to an inode 2 that is a directory and its own parent, with inodes 3, 4 and so on after it.
    fn find_root(&mut self, sb: &[u8], known: bool) -> Result<(Vec<u8>, bool)> {
        let end = AREA.1.min(self.dev.size());
        ensure!(end > AIT + INODE_EXTENT, "volume is too small");
        let area = self.dev.read_vec(AREA.0, (end - AREA.0) as usize)?;
        // The expected places first.
        let block = if known { be32(sb, 64) } else { be32(sb, 16) } as u64;
        let table = if known { pxd_at(sb, 96, PxdFmt::LenHigh).1.saturating_mul(block) } else { AIT };
        let table = if (AREA.0..end - INODE_EXTENT).contains(&table) { table } else { AIT };
        let expected = table + FILESET_INO * INODE as u64;
        let mut slots: Vec<u64> = (AREA.0..end - INODE as u64 + 1).step_by(INODE).collect();
        slots.sort_by_key(|&o| (o != expected, o.abs_diff(expected)));
        let mut sizes = [4096u64, 2048, 1024, 512];
        sizes.sort_by_key(|&b| b != block);
        let roots = std::iter::once(EXPECTED.root).chain((64..=INODE - 64).step_by(8));
        let roots: Vec<usize> = roots.collect();
        for slot in slots {
            let ino = &area[(slot - AREA.0) as usize..][..INODE];
            for &root in roots.iter().filter(|&&r| ino[r + 16] & BT_ROOT != 0) {
                for (pxd, &bsize) in
                    [PxdFmt::LenHigh, PxdFmt::LenLow].iter().flat_map(|p| sizes.iter().map(move |b| (*p, b)))
                {
                    (self.pxd, self.bsize, self.at.root) = (pxd, bsize, root);
                    let Ok(Some(mut map)) = self.xtree(ino) else { continue };
                    map.size = map.extents.last().map_or(0, |e| e.off + e.len);
                    if map.size < 2 * PAGE as u64 || map.extents[0].off != 0 {
                        continue;
                    }
                    self.imap = map;
                    if let Some(found) = self.root_in_map() {
                        if slot != expected {
                            self.notes.push(format!("inode of the inode map is at {slot:#x}"));
                        }
                        return Ok(found);
                    }
                }
            }
        }
        bail!("no way found from the aggregate inode table to the root directory; unknown JFS2 variant")
    }

    /// Look in the first pages of a possible inode map for the extent with the root directory.
    fn root_in_map(&mut self) -> Option<(Vec<u8>, bool)> {
        for page in [1, 0, 2, 3] {
            let Ok(iag) = self.imap.read(&*self.dev, page * PAGE as u64, PAGE) else { continue };
            if iag.len() < PAGE {
                continue;
            }
            for o in std::iter::once(3072).chain((0..=PAGE - 1024).step_by(8)) {
                let (len, addr) = pxd_at(&iag, o, self.pxd);
                if len.checked_mul(self.bsize) != Some(INODE_EXTENT) || addr == 0 {
                    continue;
                }
                let Ok(ext) = self.page(addr, INODE_EXTENT as usize) else { continue };
                let r = &ext[ROOT_INO as usize * INODE..][..INODE];
                let t = self.at.root;
                if be64(r, t) != ROOT_INO || r[t + 16] & BT_ROOT == 0 {
                    continue;
                }
                if is_aix_root(r) {
                    (self.at, self.time, self.inoext, self.first_iag) = (AIX, TimeFmt::T64, o, page);
                    return Some((ext, true));
                }
                if let Some(n) = number_field(&ext, t) {
                    (self.at.number, self.inoext, self.first_iag) = (n, o, page);
                    return Some((ext, false));
                }
            }
        }
        None
    }

    /// Find the fields of inodes by what must be true of them. `first` has the root directory.
    fn find_fields(&mut self, first: &[u8]) -> Result<()> {
        let (number, root) = (self.at.number, self.at.root);
        // Inodes in use, from all over the first page of the map.
        let mut all: Vec<Vec<u8>> = vec![];
        let iag = self.imap.read(&*self.dev, self.first_iag * PAGE as u64, PAGE)?;
        for x in 0..128 {
            let (len, addr) = pxd_at(&iag, (self.inoext + x * 8).min(PAGE - 8), self.pxd);
            if len == 0 || addr == 0 || all.len() > 1000 {
                continue;
            }
            let Ok(ext) = self.page(addr, INODE_EXTENT as usize) else { continue };
            let live = ext.chunks(INODE).enumerate().filter(|(n, i)| {
                let ino = x * 32 + n;
                ino >= ROOT_INO as usize && be32(i, number) as usize == ino
            });
            all.extend(live.map(|(_, i)| i.to_vec()));
        }
        let dir = &first[ROOT_INO as usize * INODE..][..INODE];
        let words = || (0..root - 3).step_by(4);
        // If the inode number is not where it was expected, the rest has probably moved with it.
        let moved: Vec<isize> = {
            let d = number as isize - EXPECTED.number as isize;
            [d, d + 4, d - 4, 0].into()
        };
        let first_try = |f: usize| -> Vec<usize> {
            let near = moved.iter().filter_map(|d| f.checked_add_signed(*d)).filter(|&o| o + 8 <= root);
            near.chain(words()).collect()
        };

        self.at.fileset = first_try(4)
            .into_iter()
            .find(|&o| o != number && all.iter().all(|i| be32(i, o) as u64 == FILESET_INO));

        // The type in the mode has to agree with what the tree root is.
        let kinds = [0o010000, 0o020000, S_IFDIR, 0o060000, S_IFREG, S_IFLNK, 0o140000];
        let fits = |o: usize| {
            all.iter()
                .filter(|i| {
                    let m = be32(i, o);
                    let tree = i[root + 16] & BT_ROOT != 0;
                    let is_dir = tree && be64(i, root) != 0 && be64(i, root) <= u32::MAX as u64;
                    let t = m & S_IFMT;
                    kinds.contains(&t) && (t != S_IFDIR || is_dir)
                })
                .count()
        };
        let mode = first_try(EXPECTED.mode)
            .into_iter()
            .find(|&o| be32(dir, o) & S_IFMT == S_IFDIR && fits(o) * 10 >= all.len() * 9);
        let Some(mode) = mode else { bail!("no field of the inodes fits as the mode; unknown JFS2 variant") };
        self.at.mode = mode;

        // Size and block count, against the extents of regular files.
        let mut files = vec![];
        for i in all.iter().filter(|i| be32(i, mode) & S_IFMT == S_IFREG) {
            let Ok(Some((m, pages))) = self.xtree_pages(i) else { continue };
            let Some(last) = m.extents.last() else { continue };
            let blocks = m.extents.iter().map(|e| e.len).sum::<u64>() / self.bsize;
            files.push((i, last.off, last.off + last.len, blocks, pages.len() as u64));
        }
        let best = |f: usize, ok: &dyn Fn(usize) -> usize| {
            let mut best = (0, None);
            for o in first_try(f).into_iter().filter(|o| *o != number && *o != mode) {
                let n = ok(o);
                if n > best.0 {
                    best = (n, Some(o));
                }
            }
            // Not every file fits: some have space beyond their end, or holes there.
            best.1.filter(|_| best.0 * 2 > files.len())
        };
        let size = best(EXPECTED.size, &|o| {
            files.iter().filter(|(i, from, to, ..)| (from + 1..=*to).contains(&be64(i, o))).count()
        });
        let blocks = best(EXPECTED.nblocks, &|o| {
            files.iter().filter(|(i, _, _, n, t)| [*n, n + t].contains(&be64(i, o))).count()
        });
        let shift = mode as isize - EXPECTED.mode as isize;
        let by_mode = |f: usize| f.checked_add_signed(shift).filter(|&o| o + 8 <= root);
        let mut unsure = vec![];
        let mut or_guess = |found: Option<usize>, f: usize, what: &'static str| {
            found.or_else(|| {
                unsure.push(what);
                by_mode(f)
            })
        };
        let size = or_guess(size, EXPECTED.size, "size").context("size field not found")?;
        self.at.size = size;
        self.at.nblocks = or_guess(blocks, EXPECTED.nblocks, "block count").unwrap_or(size);

        // The root directory has a link from itself, its parent and each subdirectory.
        let entries = match self.scan_dir_in(dir, ROOT_INO) {
            Ok(d) => d.entries,
            Err(e) => {
                self.notes.push(format!("the root directory cannot be read: {e:#}"));
                vec![]
            }
        };
        let mut subdirs = 0;
        for e in &entries {
            subdirs += self.inode(e.ino).is_ok_and(|(_, i)| be32(&i, mode) & S_IFMT == S_IFDIR) as u32;
        }
        let free = |o: &usize| ![number, mode, size, self.at.nblocks].contains(o);
        let small = |o: usize| all.iter().filter(|i| be32(i, o) > 0xffff).count() * 10 <= all.len();
        let links = first_try(EXPECTED.nlink)
            .into_iter()
            .filter(free)
            .find(|&o| be32(dir, o) == 2 + subdirs && small(o))
            .or_else(|| {
                // Or: directories have at least 2, and most files have 1.
                let fits = |o: usize| {
                    let ok = |i: &&Vec<u8>| match be32(i, mode) & S_IFMT {
                        S_IFDIR => (2..0x10000).contains(&be32(i, o)),
                        _ => be32(i, o) == 1,
                    };
                    all.iter().filter(ok).count() * 4 >= all.len() * 3
                };
                first_try(EXPECTED.nlink).into_iter().filter(free).find(|&o| be32(dir, o) >= 2 && fits(o))
            });
        let nlink = or_guess(links, EXPECTED.nlink, "link count").context("link count not found")?;
        self.at.nlink = nlink;
        // Nothing proves which these are, unless they lie between the two others as expected.
        (self.at.uid, self.at.gid) = (nlink + 4, nlink + 8);
        if mode != nlink + 12 {
            unsure.push("owner and group");
        }

        let time = [TimeFmt::T64, TimeFmt::T32].into_iter().find_map(|f| {
            let len = if f == TimeFmt::T64 { 64 } else { 32 };
            let mut best = (0, None);
            for o in by_mode(EXPECTED.time).into_iter().chain(first_try(EXPECTED.time)) {
                if o + len > root {
                    continue;
                }
                let set = |i: &[u8]| (0..4).filter(|&n| plausible(&time_at(i, o, n, f))).count();
                let zero = (0..4).filter(|&n| time_at(dir, o, n, f).sec == 0).count();
                // Of all places that fit, the one where most are set: one next to it has fewer.
                let n: usize = all.iter().take(200).map(|i| set(i)).sum();
                if set(dir) >= 2 && set(dir) + zero == 4 && n > best.0 {
                    best = (n, Some((f, o)));
                }
            }
            best.1
        });
        match time {
            Some((f, o)) => {
                (self.time, self.at.time) = (f, o);
                if f == TimeFmt::T32 {
                    self.notes.push("this volume uses 32-bit timestamps".into());
                }
            }
            None => self.notes.push(
                "TIMESTAMPS NOT DECODED: the root inode's do not match a known layout; all are shown as 0"
                    .into(),
            ),
        }
        if self.at != EXPECTED || self.inoext != 3072 || self.first_iag != 1 {
            self.notes.push(format!(
                "inode layout found from the contents: {:?}, inode map page {}, extents at {}",
                self.at, self.first_iag, self.inoext
            ));
            if !unsure.is_empty() && !files.is_empty() {
                self.notes.push(format!("UNSURE about the inode fields for: {}", unsure.join(", ")));
            }
        }
        Ok(())
    }

    /// Read a directory from its inode.
    fn scan_dir_in(&self, i: &[u8], ino: u64) -> Result<DirScan> {
        let r = &i[self.at.root..];
        let (kind, n) = (r[16] & (BT_LEAF | BT_INTERNAL), r[17] as usize);
        ensure!(
            r[16] & BT_ROOT != 0 && (kind == BT_LEAF || kind == BT_INTERNAL) && n <= 8,
            "inode {ino}: corrupt directory root"
        );
        let mut out = DirScan::default();
        self.walk_dtree(r, &r[24..24 + n], kind == BT_LEAF, 0, &mut HashSet::new(), &mut out)
            .with_context(|| format!("directory inode {ino}"))?;
        Ok(out)
    }

    fn page(&self, block: u64, len: usize) -> Result<Vec<u8>> {
        let off = block.checked_mul(self.bsize).context("corrupt block address")?;
        self.dev.read_vec(off, len)
    }

    fn inode(&self, ino: u64) -> Result<(u64, Vec<u8>)> {
        let iag_off = (ino / 4096 + self.first_iag).checked_mul(PAGE as u64).context("bad inode number")?;
        ensure!(iag_off < self.imap.size, "inode {ino} is beyond the inode map");
        let iag = self.imap.read(&*self.dev, iag_off, PAGE)?;
        ensure!(iag.len() == PAGE, "inode map is truncated");
        let (len, addr) = pxd_at(&iag, self.inoext + (ino % 4096 / 32) as usize * 8, self.pxd);
        ensure!(addr != 0 && len != 0, "inode {ino} is not allocated");
        let off = addr * self.bsize + ino % 32 * INODE as u64;
        let i = self.dev.read_vec(off, INODE)?;
        let n = be32(&i, self.at.number);
        ensure!(n == ino as u32, "inode {ino}: found inode number {n} at {off:#x}");
        Ok((off, i))
    }

    /// The inode's extent map, or None if the inode does not hold a B+-tree root.
    fn xtree(&self, i: &[u8]) -> Result<Option<FileMap>> {
        Ok(self.xtree_pages(i)?.map(|x| x.0))
    }

    /// As `xtree`, plus the block numbers of the tree's own pages.
    fn xtree_pages(&self, i: &[u8]) -> Result<Option<(FileMap, HashSet<u64>)>> {
        let r = &i[self.at.root..];
        let (flag, next, max) = (r[16], be16(r, 18) as usize, be16(r, 20) as usize);
        let kind = flag & (BT_LEAF | BT_INTERNAL);
        if flag & BT_ROOT == 0
            || !(kind == BT_LEAF || kind == BT_INTERNAL)
            || !(2..=18).contains(&max)
            || !(2..=max).contains(&next)
        {
            return Ok(None);
        }
        let mut m = FileMap { size: be64(i, self.at.size), ..Default::default() };
        let mut seen = HashSet::new();
        self.walk_xtree(r, next, kind == BT_LEAF, 0, &mut seen, &mut m.extents)?;
        Ok(Some((m.finish()?, seen)))
    }

    fn walk_xtree(
        &self,
        p: &[u8],
        next: usize,
        leaf: bool,
        depth: usize,
        seen: &mut HashSet<u64>,
        out: &mut Vec<Extent>,
    ) -> Result<()> {
        ensure!(depth < MAX_DEPTH, "extent tree is too deep");
        for n in 2..next {
            let x = &p[n * 16..(n + 1) * 16];
            let (len, addr) = pxd_at(x, 8, self.pxd);
            if leaf {
                let block = (x[3] as u64) << 32 | be32(x, 4) as u64;
                out.push(Extent {
                    off: block * self.bsize,
                    len: len * self.bsize,
                    src: if x[0] & XAD_NOTRECORDED != 0 { Src::Zero } else { Src::At(addr * self.bsize) },
                });
                continue;
            }
            ensure!(seen.insert(addr), "extent tree loops at block {addr}");
            let c = self.page(addr, PAGE)?;
            let (kind, cn, cm) =
                (c[16] & (BT_LEAF | BT_INTERNAL), be16(&c, 18) as usize, be16(&c, 20) as usize);
            ensure!(
                (kind == BT_LEAF || kind == BT_INTERNAL) && cm <= 256 && (2..=cm).contains(&cn),
                "corrupt extent tree page at block {addr}"
            );
            self.walk_xtree(&c, cn, kind == BT_LEAF, depth + 1, seen, out)?;
        }
        Ok(())
    }

    /// Visit every entry of a directory page. `p` is an array of 32-byte slots.
    fn walk_dtree(
        &self,
        p: &[u8],
        stbl: &[u8],
        leaf: bool,
        depth: usize,
        seen: &mut HashSet<u64>,
        out: &mut DirScan,
    ) -> Result<()> {
        ensure!(depth < MAX_DEPTH, "directory tree is too deep");
        let slots = p.len() / 32;
        let mut used = vec![false; slots];
        used[0] = true;
        if depth > 0 {
            // The sorted table starts at slot 1 and is as long as its page needs.
            let at = p[21] as usize;
            (at..at + slots.div_ceil(32)).filter(|&s| s < slots).for_each(|s| used[s] = true);
        }
        for &s in stbl {
            ensure!(s != 0 && (s as usize) < slots, "corrupt directory: slot {s}");
            let e = &p[s as usize * 32..][..32];
            if !leaf {
                let (len, addr) = pxd_at(e, 0, self.pxd);
                let bytes = (len * self.bsize) as usize;
                ensure!((512..=PAGE).contains(&bytes), "corrupt directory page length {bytes}");
                ensure!(seen.insert(addr), "directory tree loops at block {addr}");
                let c = self.page(addr, bytes)?;
                out.pages.push((addr * self.bsize, bytes as u64));
                let kind = c[16] & (BT_LEAF | BT_INTERNAL);
                let (n, at) = (c[17] as usize, c[21] as usize * 32);
                ensure!(
                    (kind == BT_LEAF || kind == BT_INTERNAL) && at >= 32 && at + n <= bytes,
                    "corrupt directory page at block {addr}"
                );
                self.walk_dtree(&c, &c[at..at + n], kind == BT_LEAF, depth + 1, seen, out)?;
                continue;
            }
            // Head slot: inode(8) next(1) length(1) name(22);
            // continuation slots: next(1) count(1) name(30).
            let want = e[9] as usize;
            let mut name = e[10..10 + want.min(22)].to_vec();
            let mut next = e[8] as i8;
            used[s as usize] = true;
            for _ in 0..slots {
                if name.len() >= want {
                    break;
                }
                ensure!(next > 0 && (next as usize) < slots, "corrupt directory: name chain");
                let c = &p[next as usize * 32..][..32];
                used[next as usize] = true;
                name.extend(&c[2..2 + (want - name.len()).min(30)]);
                next = c[0] as i8;
            }
            ensure!(!name.is_empty() && name.len() == want, "corrupt directory: bad name length");
            out.entries.push(DirEnt { name, ino: be64(e, 0) });
        }
        if leaf {
            out.stale.extend((1..slots).filter(|&s| !used[s]).filter_map(|s| stale_entry(p, s, &used)));
        }
        Ok(())
    }
}

/// Freeing a slot overwrites only its first two bytes (free-list link and count),
/// which in an entry's head slot are the always-zero top of the inode number.
fn stale_entry(p: &[u8], s: usize, used: &[bool]) -> Option<DirEnt> {
    let e = &p[s * 32..][..32];
    let ino = be64(e, 0) & 0xffff_ffff_ffff;
    let want = e[9] as usize;
    let mut name = e[10..10 + want.min(22)].to_vec();
    let mut next = e[8] as i8;
    while name.len() < want {
        // Continuation slots may since have been reused; keep what is left.
        if next <= 0 || used.get(next as usize) != Some(&false) || name.len() > 255 {
            break;
        }
        let c = &p[next as usize * 32..][..32];
        name.extend(&c[2..2 + (want - name.len()).min(30)]);
        next = c[0] as i8;
    }
    (ino != 0 && plausible_name(&name)).then_some(DirEnt { name, ino })
}

/// Set, and between 1990 and 2100.
fn plausible(t: &Time) -> bool {
    t.nsec < 1_000_000_000 && (631_152_000..4_102_444_800).contains(&t.sec)
}

/// Whether this inode is the root directory in the known layout. That it is a directory and its
/// own parent is one thing; number, type, links and times must fit too. Other inodes are not
/// asked: there may be none, and those never used can hold anything.
fn is_aix_root(i: &[u8]) -> bool {
    let times = (0..4).map(|n| time_at(i, AIX.time, n, TimeFmt::T64));
    be64(i, 0) == ROOT_INO
        && be32(i, AIX.mode) & S_IFMT == S_IFDIR
        && (2..=0xffff).contains(&be32(i, AIX.nlink))
        && be64(i, AIX.root) == ROOT_INO
        && times.clone().all(|t| t.sec == 0 || plausible(&t))
        && times.filter(plausible).count() >= 2
}

/// Offset at which each of 32 inodes has its number. Those never used can hold anything.
fn number_field(ext: &[u8], root: usize) -> Option<usize> {
    std::iter::once(EXPECTED.number).chain((0..root - 3).step_by(4)).find(|&o| {
        let n = |k: usize| be32(ext, k * INODE + o) as usize;
        let used: Vec<usize> = (3..32).filter(|k| ext[k * INODE..][..root].iter().any(|&b| b != 0)).collect();
        n(ROOT_INO as usize) == ROOT_INO as usize
            && !used.is_empty()
            && used.iter().filter(|&&k| n(k) == k).count() * 4 >= used.len() * 3
    })
}

/// Structures of a filesystem that could not be read, to find out why. No file contents.
pub fn diagnose(dev: &dyn ReadAt) -> String {
    let mut out = String::new();
    let mut dump = |what: &str, at: u64, len: usize| {
        let Ok(b) = dev.read_vec(at, len) else { return };
        if b.iter().all(|&c| c == 0) {
            return;
        }
        out += &format!("{what}\n");
        for (n, l) in b.chunks(32).enumerate().filter(|(_, l)| l.iter().any(|&c| c != 0)) {
            let w: Vec<String> = l.chunks(4).map(crate::lvm::hex).collect();
            out += &format!("{:08x} {}\n", at + n as u64 * 32, w.join(" "));
        }
    };
    dump("superblock", SUPER1, 256);
    let expected = AIT + FILESET_INO * INODE as u64;
    dump("expected inode of the inode map", expected, INODE);
    // Where the maps would be, by their addresses in 4 KiB blocks. The expected one first.
    let mut maps = vec![];
    let mut slots: Vec<u64> = (AREA.0..AREA.1).step_by(INODE).collect();
    slots.sort_by_key(|&at| (at != expected, at));
    for &at in &slots {
        let Ok(i) = dev.read_vec(at, INODE) else { continue };
        if i[EXPECTED.root + 16] & BT_ROOT != 0 {
            for o in [44, 60] {
                let m = be32(&i, EXPECTED.root + o) as u64 * PAGE as u64;
                if m != 0 && !maps.contains(&m) {
                    maps.push(m);
                }
            }
        }
    }
    for m in maps.into_iter().take(12) {
        for p in [m, m + PAGE as u64] {
            dump("possible inode map page", p, 128);
            dump("its extents", p + 3072, 64);
            let first = dev.read_vec(p + 3072, 8).map_or(0, |b| be32(&b, 4) as u64) * PAGE as u64;
            if first != 0 {
                for n in 2..6 {
                    dump("possible first inodes", first + n * INODE as u64, 288);
                }
            }
        }
    }
    // Long, and seldom of use.
    for at in slots {
        dump("possible inode", at, 128);
    }
    out
}

/// (length, address), both in filesystem blocks.
fn pxd_at(b: &[u8], o: usize, f: PxdFmt) -> (u64, u64) {
    let w = be32(b, o) as u64;
    let (len, hi) = match f {
        PxdFmt::LenHigh => (w >> 8, w & 0xff),
        PxdFmt::LenLow => (w & 0xff_ffff, w >> 24),
    };
    (len, hi << 32 | be32(b, o + 4) as u64)
}

/// The nth of atime, ctime, mtime, otime.
fn time_at(i: &[u8], at: usize, n: usize, f: TimeFmt) -> Time {
    match f {
        TimeFmt::T64 => Time { sec: be64(i, at + n * 16) as i64, nsec: be32(i, at + 8 + n * 16) },
        TimeFmt::T32 => Time { sec: be32(i, at + n * 8) as i64, nsec: be32(i, at + 4 + n * 8) },
        TimeFmt::Unknown => Time::default(),
    }
}

impl Fs for Jfs2 {
    fn kind(&self) -> &'static str {
        "jfs2"
    }
    fn dev(&self) -> &dyn ReadAt {
        &*self.dev
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn block_size(&self) -> u32 {
        self.bsize as u32
    }
    fn notes(&self) -> &[String] {
        &self.notes
    }

    fn stat(&self, ino: u64) -> Result<Attr> {
        let (_, i) = self.inode(ino)?;
        Ok(Attr {
            ino,
            mode: be32(&i, self.at.mode) & 0xffff,
            nlink: be32(&i, self.at.nlink),
            uid: be32(&i, self.at.uid),
            gid: be32(&i, self.at.gid),
            size: be64(&i, self.at.size),
            blocks: be64(&i, self.at.nblocks).saturating_mul(self.bsize / 512),
            atime: time_at(&i, self.at.time, 0, self.time),
            ctime: time_at(&i, self.at.time, 1, self.time),
            mtime: time_at(&i, self.at.time, 2, self.time),
            otime: Some(time_at(&i, self.at.time, 3, self.time)),
        })
    }

    fn readdir(&self, ino: u64) -> Result<Vec<DirEnt>> {
        Ok(self.scan_dir(ino)?.entries)
    }

    fn footprint(&self, ino: u64) -> Result<Vec<(u64, u64)>> {
        let (_, i) = self.inode(ino)?;
        match be32(&i, self.at.mode) & S_IFMT {
            S_IFDIR => Ok(self.scan_dir(ino)?.pages),
            S_IFREG | S_IFLNK => {
                let Some((m, pages)) = self.xtree_pages(&i)? else { return Ok(vec![]) };
                let data = m.extents.iter().filter_map(|e| match e.src {
                    Src::At(a) => Some((a, e.len)),
                    _ => None,
                });
                Ok(data.chain(pages.iter().map(|b| (b * self.bsize, PAGE as u64))).collect())
            }
            _ => Ok(vec![]),
        }
    }

    fn for_each_inode(&self, f: &mut dyn FnMut(u64, u32, u32)) -> Result<u64> {
        let mut bad = 0;
        // Follow mapped extents only: a corrupt map can span a vast, empty range.
        let mut iags = vec![];
        for e in &self.imap.extents {
            match e.src {
                Src::At(a) if a.saturating_add(e.len) <= self.dev.size() => {
                    iags.extend(
                        e.off.div_ceil(PAGE as u64).max(self.first_iag)
                            ..(e.off + e.len).div_ceil(PAGE as u64),
                    );
                }
                _ => bad += 1,
            }
        }
        iags.dedup();
        for iag in iags.into_iter().map(|p| p - self.first_iag) {
            let Ok(page) = self.imap.read(&*self.dev, (iag + self.first_iag) * PAGE as u64, PAGE) else {
                bad += 1;
                continue;
            };
            for x in 0..128u64 {
                let (len, addr) = pxd_at(&page, self.inoext + x as usize * 8, self.pxd);
                if len == 0 || addr == 0 {
                    continue;
                }
                let Ok(ext) = self.page(addr, INODE_EXTENT as usize) else {
                    bad += 1;
                    continue;
                };
                for (n, i) in ext.chunks(INODE).enumerate() {
                    let ino = iag * 4096 + x * 32 + n as u64;
                    let mode = be32(i, self.at.mode) & 0xffff;
                    // 0 and 1 are reserved.
                    if ino >= ROOT_INO
                        && be32(i, self.at.number) == ino as u32
                        && self.at.fileset.is_none_or(|o| be32(i, o) as u64 == FILESET_INO)
                        && mode & S_IFMT != 0
                    {
                        f(ino, be32(i, self.at.nlink), mode);
                    }
                }
            }
        }
        Ok(bad)
    }

    fn scan_dir(&self, ino: u64) -> Result<DirScan> {
        let (_, i) = self.inode(ino)?;
        ensure!(be32(&i, self.at.mode) & S_IFMT == S_IFDIR, "inode {ino} is not a directory");
        self.scan_dir_in(&i, ino)
    }

    fn parent(&self, ino: u64) -> Result<u64> {
        Ok(be64(&self.inode(ino)?.1, self.at.root))
    }

    fn map(&self, ino: u64) -> Result<FileMap> {
        let (_, i) = self.inode(ino)?;
        ensure!(be32(&i, self.at.mode) & S_IFMT != S_IFDIR, "inode {ino} is a directory");
        let size = be64(&i, self.at.size);
        if let Some(m) = self.xtree(&i).with_context(|| format!("inode {ino}"))? {
            // A map with nothing in it but a non-zero size is a sparse file, but
            // a symlink cannot be sparse.
            if !(m.extents.is_empty() && size > 0 && be32(&i, self.at.mode) & S_IFMT == S_IFLNK) {
                return Ok(m);
            }
        }
        let room = INODE - (self.at.root + 32);
        ensure!(size <= room as u64, "inode {ino}: no valid extent map");
        let data = i[self.at.root + 32..][..size as usize].to_vec();
        ensure!(
            be32(&i, self.at.mode) & S_IFMT != S_IFLNK || !data.contains(&0),
            "inode {ino}: symlink target is not where expected"
        );
        Ok(FileMap { size, inline: Some(data), extents: vec![] })
    }

    fn raw_inode(&self, ino: u64) -> Result<(u64, Vec<u8>)> {
        self.inode(ino)
    }
}
