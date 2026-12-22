//! Types shared by the JFS and JFS2 readers.

use crate::dev::ReadAt;
use anyhow::{bail, ensure, Result};

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFREG: u32 = 0o100000;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Time {
    pub sec: i64,
    pub nsec: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Attr {
    pub ino: u64,
    /// Low 16 bits of the on-disk mode: type and permissions.
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Allocated space in 512-byte units.
    pub blocks: u64,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    /// Creation time; JFS2 only.
    pub otime: Option<Time>,
}

impl Attr {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DirEnt {
    pub name: Vec<u8>,
    pub ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Src {
    /// Byte offset in the volume.
    At(u64),
    /// Allocated but never written: reads as zeros, as on AIX.
    Zero,
    /// Data we know we cannot decode (JFS compression).
    Compressed,
}

#[derive(Clone, Copy, Debug)]
pub struct Extent {
    pub off: u64,
    pub len: u64,
    pub src: Src,
}

/// Where a file's bytes live. Gaps between extents are holes.
#[derive(Debug, Default)]
pub struct FileMap {
    pub size: u64,
    pub inline: Option<Vec<u8>>,
    pub extents: Vec<Extent>,
}

impl FileMap {
    pub fn read(&self, dev: &dyn ReadAt, off: u64, len: usize) -> Result<Vec<u8>> {
        if off >= self.size {
            return Ok(vec![]);
        }
        let len = (len as u64).min(self.size - off) as usize;
        if let Some(d) = &self.inline {
            ensure!(d.len() as u64 >= self.size, "inline data is truncated");
            return Ok(d[off as usize..off as usize + len].to_vec());
        }
        let mut out = vec![0; len];
        let end = off + len as u64;
        let first = self.extents.partition_point(|e| e.off + e.len <= off);
        for e in self.extents[first..].iter().take_while(|e| e.off < end) {
            let (a, b) = (e.off.max(off), (e.off + e.len).min(end));
            let dst = &mut out[(a - off) as usize..(b - off) as usize];
            match e.src {
                Src::At(p) => dev.read_at(p + (a - e.off), dst)?,
                Src::Zero => {}
                Src::Compressed => bail!("block is JFS-compressed, which is not supported"),
            }
        }
        Ok(out)
    }

    /// Sort and reject maps whose extents overlap or overflow.
    pub fn finish(mut self) -> Result<Self> {
        self.extents.sort_by_key(|e| e.off);
        for e in &self.extents {
            ensure!(e.off.checked_add(e.len).is_some(), "corrupt extent");
        }
        for w in self.extents.windows(2) {
            ensure!(w[0].off + w[0].len <= w[1].off, "corrupt map: overlapping extents");
        }
        Ok(self)
    }
}

#[derive(Debug, Default)]
pub struct DirScan {
    pub entries: Vec<DirEnt>,
    /// Entries still legible in freed directory space. May be wrong or outdated.
    pub stale: Vec<DirEnt>,
    /// (byte offset, length) of directory pages outside the inode.
    pub pages: Vec<(u64, u64)>,
}

/// Is this believable as a leftover name?
pub fn plausible_name(n: &[u8]) -> bool {
    !n.is_empty() && !n.iter().any(|&c| c < 0x20 || c == b'/' || c == 0x7f)
}

pub trait Fs: Send + Sync {
    fn kind(&self) -> &'static str;
    fn dev(&self) -> &dyn ReadAt;
    fn size(&self) -> u64;
    fn block_size(&self) -> u32;
    /// Human-readable facts and warnings found while opening.
    fn notes(&self) -> &[String];
    fn stat(&self, ino: u64) -> Result<Attr>;
    /// Entries, excluding "." and "..".
    fn readdir(&self, ino: u64) -> Result<Vec<DirEnt>>;
    fn parent(&self, ino: u64) -> Result<u64>;
    fn map(&self, ino: u64) -> Result<FileMap>;
    /// Raw on-disk inode and its byte offset in the volume.
    fn raw_inode(&self, ino: u64) -> Result<(u64, Vec<u8>)>;

    /// Live and leftover entries of a directory, which may itself be deleted.
    fn scan_dir(&self, ino: u64) -> Result<DirScan>;
    /// Byte ranges holding this inode's data and block-map or directory pages.
    fn footprint(&self, ino: u64) -> Result<Vec<(u64, u64)>>;
    /// Call `f(inode, link count, mode)` for each user inode ever used.
    /// Returns how many inodes or inode extents could not be read.
    fn for_each_inode(&self, f: &mut dyn FnMut(u64, u32, u32)) -> Result<u64>;

    fn readlink(&self, ino: u64) -> Result<Vec<u8>> {
        ensure!(self.stat(ino)?.mode & S_IFMT == S_IFLNK, "not a symlink");
        let m = self.map(ino)?;
        ensure!(m.size <= 4096, "implausible symlink length {}", m.size);
        m.read(self.dev(), 0, m.size as usize)
    }

    fn resolve(&self, path: &str) -> Result<u64> {
        let mut ino = ROOT_INO;
        for c in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
            match self.readdir(ino)?.into_iter().find(|e| e.name == c.as_bytes()) {
                Some(e) => ino = e.ino,
                None => bail!("{path}: no such file ({c:?} not found)"),
            }
        }
        Ok(ino)
    }
}

/// Root directory inode in both JFS and JFS2.
pub const ROOT_INO: u64 = 2;
