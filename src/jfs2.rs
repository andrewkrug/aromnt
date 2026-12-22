//! AIX JFS2 (enhanced JFS).
//!
//! Shares ancestry with Linux JFS but is big-endian and differs in detail: 64-bit
//! inode numbers and single-byte names in directory entries, a 64-bit "..", and
//! 64-bit timestamps. IBM publishes no layout, so anything not directly evidenced
//! (see docs/FORMATS.md) is checked against self-describing metadata on open.

use crate::dev::{be16, be32, be64, Dev, ReadAt};
use crate::fs::*;
use anyhow::{bail, ensure, Context, Result};
use std::collections::HashSet;

const SUPER1: u64 = 0x8000;
const SUPER2: u64 = 0xF000;
/// First extent of the aggregate inode table: 32 inodes.
const AIT: u64 = 0xB000;
const INODE: usize = 512;
const INODE_EXTENT: u64 = 32 * INODE as u64;
const FILESET_INO: u64 = 16;
const PAGE: usize = 4096;
/// Offset of the xtree/dtree root within an inode.
const ROOT: usize = 224;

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

pub struct Jfs2 {
    dev: Dev,
    bsize: u64,
    size: u64,
    pxd: PxdFmt,
    time: TimeFmt,
    /// Offset of the inode extent array in an IAG page.
    inoext: usize,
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
        let size = be64(&sb, 8).checked_mul(512).context("corrupt filesystem size")?;
        notes.push(format!("superblock version {}", be32(&sb, 4)));
        if size > dev.size() {
            notes.push(format!("filesystem ({size} bytes) is larger than its volume ({})", dev.size()));
        }

        // Each aggregate inode records its own extent: known to start at AIT and
        // to hold 32 inodes. That fixes both the block size and the bit order.
        let ino = dev.read_vec(AIT + FILESET_INO * INODE as u64, INODE)?;
        ensure!(
            be32(&ino, 8) as u64 == FILESET_INO,
            "aggregate inode table not found where expected (inode number {})",
            be32(&ino, 8)
        );
        let (pxd, bsize) = [PxdFmt::LenHigh, PxdFmt::LenLow]
            .into_iter()
            .find_map(|f| {
                let (len, addr) = pxd_at(&ino, 16, f);
                [512u64, 1024, 2048, 4096]
                    .into_iter()
                    .find(|b| len * b == INODE_EXTENT && addr * b == AIT)
                    .map(|b| (f, b))
            })
            .context("aggregate inode does not describe its own location; unknown JFS2 variant")?;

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
            .filter(|s| *s <= 0xf);
        notes.push(match state {
            Some(0) => "state: clean".into(),
            Some(s) => format!(
                "state: {}; the journal is NOT replayed, so recent metadata changes may be missing",
                state_name(s)
            ),
            None => "state: could not be determined; treat metadata as possibly unreplayed".into(),
        });

        let mut fs = Self {
            dev,
            bsize,
            size,
            pxd,
            time: TimeFmt::Unknown,
            inoext: 3072,
            imap: FileMap::default(),
            notes,
        };
        let mut imap = fs.xtree(&ino)?.context("fileset inode has no extent map")?;
        imap.size = imap.extents.last().map_or(0, |e| e.off + e.len);
        ensure!(imap.size >= 2 * PAGE as u64, "inode map is too small");
        fs.imap = imap;
        fs.calibrate()?;
        Ok(fs)
    }

    /// Confirm inode-map and inode layouts against the root directory.
    fn calibrate(&mut self) -> Result<()> {
        let iag = self.imap.read(&*self.dev, PAGE as u64, PAGE)?;
        let root = std::iter::once(3072).chain((0..PAGE - 8).step_by(8)).find_map(|o| {
            let (len, addr) = pxd_at(&iag, o, self.pxd);
            if len * self.bsize != INODE_EXTENT {
                return None;
            }
            let i = self.dev.read_vec(addr * self.bsize + ROOT_INO * INODE as u64, INODE).ok()?;
            (be32(&i, 8) as u64 == ROOT_INO && be32(&i, 4) as u64 == FILESET_INO).then_some((o, i))
        });
        let Some((o, root)) = root else { bail!("root directory inode not found through the inode map") };
        if o != 3072 {
            self.notes.push(format!("inode map keeps extents at an unexpected offset ({o})"));
        }
        self.inoext = o;
        let mode = be32(&root, 52);
        ensure!(
            mode & S_IFMT == S_IFDIR && be64(&root, ROOT) == ROOT_INO,
            "root inode does not match the known JFS2 layout (mode {mode:#o}, parent {}); \
             refusing to guess. Raw inode: {}",
            be64(&root, ROOT),
            crate::lvm::hex(&root[..256])
        );
        self.time = [TimeFmt::T64, TimeFmt::T32]
            .into_iter()
            .find(|&f| {
                let t: Vec<Time> = (0..4).map(|n| time_at(&root, n, f)).collect();
                // 1990 to 2100
                let good =
                    |t: &&Time| t.nsec < 1_000_000_000 && (631_152_000..4_102_444_800).contains(&t.sec);
                let set = t.iter().filter(good).count();
                set >= 2 && set + t.iter().filter(|t| t.sec == 0).count() == 4
            })
            .unwrap_or(TimeFmt::Unknown);
        match self.time {
            TimeFmt::T64 => {}
            TimeFmt::T32 => self.notes.push("this volume uses 32-bit timestamps".into()),
            TimeFmt::Unknown => self.notes.push(
                "TIMESTAMPS NOT DECODED: the root inode's do not match a known layout; all are shown as 0"
                    .into(),
            ),
        }
        Ok(())
    }

    fn page(&self, block: u64, len: usize) -> Result<Vec<u8>> {
        let off = block.checked_mul(self.bsize).context("corrupt block address")?;
        self.dev.read_vec(off, len)
    }

    fn inode(&self, ino: u64) -> Result<(u64, Vec<u8>)> {
        let iag_off = (ino / 4096 + 1).checked_mul(PAGE as u64).context("bad inode number")?;
        ensure!(iag_off < self.imap.size, "inode {ino} is beyond the inode map");
        let iag = self.imap.read(&*self.dev, iag_off, PAGE)?;
        ensure!(iag.len() == PAGE, "inode map is truncated");
        let (len, addr) = pxd_at(&iag, self.inoext + (ino % 4096 / 32) as usize * 8, self.pxd);
        ensure!(addr != 0 && len != 0, "inode {ino} is not allocated");
        let off = addr * self.bsize + ino % 32 * INODE as u64;
        let i = self.dev.read_vec(off, INODE)?;
        ensure!(be32(&i, 8) == ino as u32, "inode {ino}: found inode number {} at {off:#x}", be32(&i, 8));
        Ok((off, i))
    }

    /// The inode's extent map, or None if the inode does not hold a B+-tree root.
    fn xtree(&self, i: &[u8]) -> Result<Option<FileMap>> {
        Ok(self.xtree_pages(i)?.map(|x| x.0))
    }

    /// As `xtree`, plus the block numbers of the tree's own pages.
    fn xtree_pages(&self, i: &[u8]) -> Result<Option<(FileMap, HashSet<u64>)>> {
        let r = &i[ROOT..];
        let (flag, next, max) = (r[16], be16(r, 18) as usize, be16(r, 20) as usize);
        let kind = flag & (BT_LEAF | BT_INTERNAL);
        if flag & BT_ROOT == 0
            || !(kind == BT_LEAF || kind == BT_INTERNAL)
            || !(2..=18).contains(&max)
            || !(2..=max).contains(&next)
        {
            return Ok(None);
        }
        let mut m = FileMap { size: be64(i, 24), ..Default::default() };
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
fn time_at(i: &[u8], n: usize, f: TimeFmt) -> Time {
    match f {
        TimeFmt::T64 => Time { sec: be64(i, 56 + n * 16) as i64, nsec: be32(i, 64 + n * 16) },
        TimeFmt::T32 => Time { sec: be32(i, 56 + n * 8) as i64, nsec: be32(i, 60 + n * 8) },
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
            mode: be32(&i, 52) & 0xffff,
            nlink: be32(&i, 40),
            uid: be32(&i, 44),
            gid: be32(&i, 48),
            size: be64(&i, 24),
            blocks: be64(&i, 32).saturating_mul(self.bsize / 512),
            atime: time_at(&i, 0, self.time),
            ctime: time_at(&i, 1, self.time),
            mtime: time_at(&i, 2, self.time),
            otime: Some(time_at(&i, 3, self.time)),
        })
    }

    fn readdir(&self, ino: u64) -> Result<Vec<DirEnt>> {
        Ok(self.scan_dir(ino)?.entries)
    }

    fn footprint(&self, ino: u64) -> Result<Vec<(u64, u64)>> {
        let (_, i) = self.inode(ino)?;
        match be32(&i, 52) & S_IFMT {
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
                    iags.extend(e.off.div_ceil(PAGE as u64).max(1)..(e.off + e.len).div_ceil(PAGE as u64));
                }
                _ => bad += 1,
            }
        }
        iags.dedup();
        for iag in iags.into_iter().map(|p| p - 1) {
            let Ok(page) = self.imap.read(&*self.dev, (iag + 1) * PAGE as u64, PAGE) else {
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
                    let mode = be32(i, 52) & 0xffff;
                    // 0, 1 and 3 are reserved.
                    if (ino == ROOT_INO || ino > 3)
                        && be32(i, 8) == ino as u32
                        && be32(i, 4) as u64 == FILESET_INO
                        && mode & S_IFMT != 0
                    {
                        f(ino, be32(i, 40), mode);
                    }
                }
            }
        }
        Ok(bad)
    }

    fn scan_dir(&self, ino: u64) -> Result<DirScan> {
        let (_, i) = self.inode(ino)?;
        ensure!(be32(&i, 52) & S_IFMT == S_IFDIR, "inode {ino} is not a directory");
        let r = &i[ROOT..];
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

    fn parent(&self, ino: u64) -> Result<u64> {
        Ok(be64(&self.inode(ino)?.1, ROOT))
    }

    fn map(&self, ino: u64) -> Result<FileMap> {
        let (_, i) = self.inode(ino)?;
        ensure!(be32(&i, 52) & S_IFMT != S_IFDIR, "inode {ino} is a directory");
        let size = be64(&i, 24);
        if let Some(m) = self.xtree(&i).with_context(|| format!("inode {ino}"))? {
            // A map with nothing in it but a non-zero size is a sparse file, but
            // a symlink cannot be sparse.
            if !(m.extents.is_empty() && size > 0 && be32(&i, 52) & S_IFMT == S_IFLNK) {
                return Ok(m);
            }
        }
        let room = INODE - (ROOT + 32);
        ensure!(size <= room as u64, "inode {ino}: no valid extent map");
        let data = i[ROOT + 32..][..size as usize].to_vec();
        ensure!(
            be32(&i, 52) & S_IFMT != S_IFLNK || !data.contains(&0),
            "inode {ino}: symlink target is not where expected"
        );
        Ok(FileMap { size, inline: Some(data), extents: vec![] })
    }

    fn raw_inode(&self, ino: u64) -> Result<(u64, Vec<u8>)> {
        self.inode(ino)
    }
}
