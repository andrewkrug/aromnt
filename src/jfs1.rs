//! AIX JFS (JFS1). Layout from IBM's published filsys.h and ino.h, "JFS File
//! System Layout" and "JFS File Space Allocation".

use crate::dev::{be16, be32, text, Dev, ReadAt};
use crate::fs::*;
use anyhow::{ensure, Context, Result};

const BLOCK: u64 = 4096;
const SUPER1: u64 = BLOCK;
const SUPER2: u64 = 31 * BLOCK;
const INODES_B: u64 = 32 * BLOCK;
const INODE: usize = 128;
const NDADDR: u64 = 8;
const NINDIR: u64 = 1024;
/// Files in large-file-enabled filesystems use 128 KiB units past the first 4 MiB.
const BIG_UNIT: u64 = 32 * BLOCK;
const MIB4: u64 = NINDIR * BLOCK;
const PRIVATE: usize = 80;

// Magic bytes as shown by IBM support, plus the variant printed in filsys.h.
const V3: [[u8; 4]; 2] = [[0x43, 0x21, 0x87, 0x65], [0x42, 0x21, 0x87, 0x65]];
const V3P: [[u8; 4]; 2] = [[0x65, 0x87, 0x21, 0x43], [0x65, 0x87, 0x21, 0x42]];

pub struct Jfs1 {
    dev: Dev,
    size: u64,
    frag: u64,
    agsize: u64,
    iagsize: u64,
    /// fsv3p: fragments, compression or large files may be in use.
    v3p: bool,
    notes: Vec<String>,
}

fn is_magic(b: &[u8]) -> bool {
    V3.iter().chain(&V3P).any(|m| b.starts_with(m))
}

pub fn probe(dev: &dyn ReadAt) -> bool {
    [SUPER1, SUPER2].iter().any(|&o| dev.read_vec(o, 4).is_ok_and(|b| is_magic(&b)))
}

impl Jfs1 {
    pub fn open(dev: Dev) -> Result<Self> {
        let mut notes = vec![];
        let mut sb = dev.read_vec(SUPER1, 512)?;
        if !is_magic(&sb) {
            sb = dev.read_vec(SUPER2, 512)?;
            ensure!(is_magic(&sb), "no JFS superblock");
            notes.push("primary superblock is damaged; using the secondary".into());
        }
        let v3p = V3P.iter().any(|m| sb.starts_with(m));
        let agsize = be32(&sb, 8) as u64;
        let size = be32(&sb, 16) as u64 * 512;
        let (frag, iagsize) =
            if v3p { (be32(&sb, 52) as u64, be32(&sb, 56) as u64) } else { (BLOCK, agsize) };
        ensure!([512, 1024, 2048, 4096].contains(&frag), "implausible fragment size {frag}");
        // Each group must hold its own inodes, which also bounds an inode walk.
        ensure!(iagsize > 0 && iagsize * INODE as u64 <= agsize * frag, "implausible allocation group size");
        let (name, pack) = (text(&sb[24..30]), text(&sb[30..36]));
        if !(name.is_empty() && pack.is_empty()) {
            notes.push(format!("name {name:?}, volume {pack:?}"));
        }
        if v3p && be32(&sb, 60) > 0 {
            notes.push("compressed filesystem: compressed blocks give read errors".into());
        }
        notes.push(match sb[40] {
            0 => "state: clean".into(),
            s => format!(
                "state: {}; the journal is NOT replayed, so recent metadata changes may be missing",
                if s == 1 { "was mounted when captured" } else { "mounted dirty" }
            ),
        });
        let fs = Self { dev, size, frag, agsize, iagsize, v3p, notes };
        ensure!(fs.stat(ROOT_INO)?.is_dir(), "root inode is not a directory");
        Ok(fs)
    }

    fn inode_offset(&self, ino: u64) -> u64 {
        let (ag, idx) = (ino / self.iagsize, ino % self.iagsize);
        let base = if ag == 0 { INODES_B } else { ag * self.agsize * self.frag };
        base + idx * INODE as u64
    }

    fn inode(&self, ino: u64) -> Result<(u64, Vec<u8>)> {
        ensure!(ino <= u32::MAX as u64, "inode {ino} is outside the filesystem");
        let off = self.inode_offset(ino);
        ensure!(off + INODE as u64 <= self.size, "inode {ino} is outside the filesystem");
        Ok((off, self.dev.read_vec(off, INODE)?))
    }

    /// Decode a disk address. The top nibble holds how many fragments short of a
    /// full block the allocation is.
    fn addr(&self, a: u32) -> Option<(u64, u64)> {
        if a == 0 {
            return None;
        }
        let short = (a >> 28 & 7) as u64 * self.frag;
        Some(((a & 0x0fff_ffff) as u64 * self.frag, BLOCK.saturating_sub(short)))
    }

    fn block(&self, a: u32) -> Result<Option<Vec<u8>>> {
        match self.addr(a) {
            None => Ok(None),
            Some((o, _)) => self.dev.read_vec(o, BLOCK as usize).map(Some),
        }
    }

    /// Second-level indirect pointers. Each is a (segment id, disk address) pair.
    fn double(&self, a: u32) -> Result<Vec<(u64, Vec<u8>)>> {
        let Some(b) = self.block(a)? else { return Ok(vec![]) };
        let mut out = vec![];
        for i in 0..512 {
            if let Some(p) = self.block(be32(&b, i * 8 + 4))? {
                out.push((i as u64, p));
            }
        }
        Ok(out)
    }

    fn build_map(&self, i: &[u8]) -> Result<FileMap> {
        let mut size = be32(i, 20) as u64;
        let mode = be32(i, 4);
        let mut m = FileMap { size, ..Default::default() };
        if mode & S_IFMT == S_IFLNK && size < 48 {
            m.inline = Some(i[PRIVATE..PRIVATE + size as usize].to_vec());
            return Ok(m);
        }
        let rindirect = be32(i, PRIVATE + 36);
        let regular = mode & S_IFMT == S_IFREG;
        // di_size holds only the low 32 bits. No file of up to 4 MiB can use this
        // many blocks (in any unit), so one that does is really larger than 4 GiB.
        let wrapped = regular && self.v3p && rindirect != 0 && size <= MIB4 && be32(i, 24) > 8300;
        if size <= NDADDR * BLOCK && !wrapped {
            for n in 0..NDADDR {
                self.push(&mut m, n * BLOCK, BLOCK, be32(i, PRIVATE + n as usize * 4), size);
            }
            return m.finish();
        }
        let single = |fs: &Self, m: &mut FileMap, p: &[u8], base: u64, unit: u64, size: u64| {
            for k in 0..NINDIR {
                fs.push(m, base + k * unit, unit, be32(p, k as usize * 4), size);
            }
        };
        if size <= MIB4 && !wrapped {
            if let Some(p) = self.block(rindirect)? {
                single(self, &mut m, &p, 0, BLOCK, size);
            }
            return m.finish();
        }

        let l2 = self.double(rindirect)?;
        let last = |p: &[u8]| (0..NINDIR).rev().find(|&k| be32(p, k as usize * 4) != 0).unwrap_or(0);
        let mut big = false;
        if let (true, Some((top, p))) = (regular && self.v3p, l2.last()) {
            let top = (*top, last(p));
            // Last (indirect block, slot) a file of this size uses.
            let small_end = |s: u64| ((s - 1) / MIB4, (s - 1) % MIB4 / BLOCK);
            let big_end = |s: u64| {
                if s <= MIB4 {
                    small_end(s)
                } else {
                    let u = (s - 1 - MIB4) / BIG_UNIT;
                    (1 + u / NINDIR, u % NINDIR)
                }
            };
            let sizes = (0..16u64).map(|hi| size | hi << 32).filter(|&s| s > 0);
            if size > 0 && small_end(size) == top {
                big = false;
            } else if let Some(s) = sizes.clone().find(|&s| big_end(s) == top) {
                (big, size) = (true, s);
            } else if self.tightly_packed(&l2) {
                big = false; // sparse tail, 4 KiB units
            } else {
                // Sparse tail, 128 KiB units: smallest size covering what is mapped.
                big = true;
                size = sizes.clone().find(|&s| big_end(s) >= top).unwrap_or(size);
            }
        }
        m.size = size;
        for (n, p) in &l2 {
            if *n == 0 || !big {
                single(self, &mut m, p, n * MIB4, BLOCK, size);
            } else {
                single(self, &mut m, p, MIB4 + (n - 1) * NINDIR * BIG_UNIT, BIG_UNIT, size);
            }
        }
        m.finish()
    }

    /// Do any two mapped blocks past 4 MiB sit closer than one 128 KiB unit?
    fn tightly_packed(&self, l2: &[(u64, Vec<u8>)]) -> bool {
        let mut a: Vec<u64> = l2
            .iter()
            .filter(|(n, _)| *n > 0)
            .flat_map(|(_, p)| (0..NINDIR as usize).filter_map(|k| self.addr(be32(p, k * 4)).map(|x| x.0)))
            .collect();
        a.sort_unstable();
        a.windows(2).any(|w| w[1] - w[0] < BIG_UNIT)
    }

    fn push(&self, m: &mut FileMap, off: u64, unit: u64, a: u32, size: u64) {
        let Some((at, len)) = self.addr(a) else { return };
        if off >= size {
            return;
        }
        // A short allocation is normal for the last block only; elsewhere it means
        // the block is stored compressed.
        let need = unit.min(size - off);
        let src = if unit == BLOCK && len < need { Src::Compressed } else { Src::At(at) };
        m.extents.push(Extent { off, len: need, src });
    }

    fn dir(&self, ino: u64) -> Result<DirScan> {
        let (_, i) = self.inode(ino)?;
        ensure!(be32(&i, 4) & S_IFMT == S_IFDIR, "inode {ino} is not a directory");
        let m = self.build_map(&i)?;
        ensure!(m.size <= 1 << 30, "implausible directory size {}", m.size);
        let d = m.read(&*self.dev, 0, m.size as usize)?;
        let pages = m.extents.iter().filter_map(|e| match e.src {
            Src::At(a) => Some((a, e.len)),
            _ => None,
        });
        let mut out = DirScan { pages: pages.collect(), ..Default::default() };
        // Entries never cross a 512-byte record.
        for (r, rec) in d.chunks(512).enumerate() {
            let mut o = 0;
            while o + 8 <= rec.len() {
                let (e_ino, len, n) = (be32(rec, o), be16(rec, o + 4) as usize, be16(rec, o + 6) as usize);
                ensure!(
                    len >= 8 && o + len <= rec.len() && (e_ino == 0 || (n <= 255 && 8 + n <= len)),
                    "directory inode {ino}: corrupt entry in record {r}"
                );
                if e_ino != 0 {
                    out.entries.push(DirEnt { name: rec[o + 8..o + 8 + n].to_vec(), ino: e_ino as u64 });
                }
                // Deleting an entry adds its space to the one before, contents intact.
                let mut s = o + if e_ino == 0 { 8 } else { (8 + n + 4) & !3 };
                while s + 12 <= o + len {
                    let (i, l, n) = (be32(rec, s), be16(rec, s + 4) as usize, be16(rec, s + 6) as usize);
                    let ok = i != 0
                        && (1..=255).contains(&n)
                        && l >= 8 + n
                        && l % 4 == 0
                        && s + l <= rec.len()
                        && plausible_name(&rec[s + 8..s + 8 + n]);
                    if ok {
                        out.stale.push(DirEnt { name: rec[s + 8..s + 8 + n].to_vec(), ino: i as u64 });
                    }
                    s += if ok { (8 + n + 4) & !3 } else { 4 };
                }
                o += len;
            }
        }
        Ok(out)
    }
}

impl Fs for Jfs1 {
    fn kind(&self) -> &'static str {
        "jfs"
    }
    fn dev(&self) -> &dyn ReadAt {
        &*self.dev
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn block_size(&self) -> u32 {
        self.frag as u32
    }
    fn notes(&self) -> &[String] {
        &self.notes
    }

    fn stat(&self, ino: u64) -> Result<Attr> {
        let (_, i) = self.inode(ino)?;
        let t = |o| Time { sec: be32(&i, o) as i32 as i64, nsec: be32(&i, o + 4) };
        let mode = be32(&i, 4) & 0xffff;
        let (mut size, mut blocks) = (be32(&i, 20) as u64, 0);
        // Regular files may have lost high size bits; the map recovers them. If the
        // map is corrupt, still report the rest of the inode.
        if matches!(mode & S_IFMT, S_IFREG | S_IFDIR | S_IFLNK) {
            if let Ok(m) = self.build_map(&i) {
                size = m.size;
                blocks = m.extents.iter().map(|e| e.len.div_ceil(self.frag) * (self.frag / 512)).sum();
            }
        }
        Ok(Attr {
            ino,
            mode,
            nlink: be16(&i, 8) as u32,
            uid: be32(&i, 12),
            gid: be32(&i, 16),
            size,
            blocks,
            mtime: t(28),
            atime: t(36),
            ctime: t(44),
            otime: None,
        })
    }

    fn readdir(&self, ino: u64) -> Result<Vec<DirEnt>> {
        let mut d = self.dir(ino)?.entries;
        d.retain(|e| e.name != b"." && e.name != b"..");
        Ok(d)
    }

    fn parent(&self, ino: u64) -> Result<u64> {
        let d = self.dir(ino)?.entries;
        d.iter().find(|e| e.name == b"..").map(|e| e.ino).context("directory has no ..")
    }

    fn scan_dir(&self, ino: u64) -> Result<DirScan> {
        self.dir(ino)
    }

    fn footprint(&self, ino: u64) -> Result<Vec<(u64, u64)>> {
        let (_, i) = self.inode(ino)?;
        if !matches!(be32(&i, 4) & S_IFMT, S_IFREG | S_IFDIR | S_IFLNK) {
            return Ok(vec![]);
        }
        let m = self.build_map(&i)?;
        let mut out: Vec<(u64, u64)> = m
            .extents
            .iter()
            .filter_map(|e| match e.src {
                Src::At(a) => Some((a, e.len)),
                _ => None,
            })
            .collect();
        if m.inline.is_none() && m.size > NDADDR * BLOCK {
            let root = be32(&i, PRIVATE + 36);
            out.extend(self.addr(root));
            if m.size > MIB4 {
                if let Some(b) = self.block(root)? {
                    out.extend((0..512).filter_map(|k| self.addr(be32(&b, k * 8 + 4))));
                }
            }
        }
        Ok(out)
    }

    fn for_each_inode(&self, f: &mut dyn FnMut(u64, u32, u32)) -> Result<u64> {
        const BATCH: u64 = 1024;
        let groups = self.size.min(self.dev.size()).div_ceil(self.agsize * self.frag);
        let (mut ino, mut bad) = (0, 0);
        while ino < groups * self.iagsize {
            // Inodes are contiguous only within an allocation group.
            let n = BATCH.min(self.iagsize - ino % self.iagsize);
            let first = self.inode_offset(ino);
            match self.dev.read_vec(first, n as usize * INODE) {
                Ok(b) => {
                    for (k, i) in b.chunks(INODE).enumerate() {
                        let (ino, mode) = (ino + k as u64, be32(i, 4) & 0xffff);
                        // Up to 16 are reserved, apart from the root.
                        if (ino == ROOT_INO || ino > 16) && mode & S_IFMT != 0 {
                            f(ino, be16(i, 8) as u32, mode);
                        }
                    }
                }
                Err(_) => bad += 1,
            }
            ino += n;
        }
        Ok(bad)
    }

    fn map(&self, ino: u64) -> Result<FileMap> {
        let (_, i) = self.inode(ino)?;
        self.build_map(&i).with_context(|| format!("inode {ino}"))
    }

    fn raw_inode(&self, ino: u64) -> Result<(u64, Vec<u8>)> {
        self.inode(ino)
    }
}
