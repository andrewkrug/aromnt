//! Read-only block sources. Nothing in this crate opens evidence for writing.

use anyhow::{ensure, Context, Result};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub trait ReadAt: Send + Sync {
    fn size(&self) -> u64;
    /// Fill `buf` completely from `off`, or fail. Never pads with zeros.
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()>;

    /// Add the disks or images that hold these bytes, counting every mirror copy.
    fn origin(&self, _off: u64, _len: u64, _out: &mut BTreeSet<PathBuf>) {}

    fn read_vec(&self, off: u64, len: usize) -> Result<Vec<u8>> {
        let end = off.checked_add(len as u64);
        ensure!(
            end.is_some_and(|e| e <= self.size()),
            "read of {len} bytes at {off:#x} is past the end of the source ({:#x})",
            self.size()
        );
        let mut v = vec![0; len];
        self.read_at(off, &mut v)?;
        Ok(v)
    }
}

pub type Dev = Arc<dyn ReadAt>;

pub struct FileDev {
    f: File,
    size: u64,
    path: PathBuf,
}

impl FileDev {
    pub fn open(p: &Path) -> Result<Self> {
        // File::open is O_RDONLY.
        let mut f = File::open(p).with_context(|| format!("opening {}", p.display()))?;
        let size = f.seek(SeekFrom::End(0)).with_context(|| format!("sizing {}", p.display()))?;
        ensure!(size > 0, "{} is empty or not a disk/image", p.display());
        Ok(Self { f, size, path: p.into() })
    }
}

impl ReadAt for FileDev {
    fn size(&self) -> u64 {
        self.size
    }
    fn origin(&self, _: u64, _: u64, out: &mut BTreeSet<PathBuf>) {
        out.insert(self.path.clone());
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        self.f.read_exact_at(buf, off).with_context(|| format!("reading {} bytes at {off:#x}", buf.len()))
    }
}

/// A window onto another source.
pub struct Slice {
    pub inner: Dev,
    pub start: u64,
    pub len: u64,
}

impl ReadAt for Slice {
    fn size(&self) -> u64 {
        self.len
    }
    fn origin(&self, off: u64, len: u64, out: &mut BTreeSet<PathBuf>) {
        self.inner.origin(self.start.saturating_add(off), len, out);
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        ensure!(
            off.checked_add(buf.len() as u64).is_some_and(|e| e <= self.len),
            "read past the end of volume"
        );
        self.inner.read_at(self.start + off, buf)
    }
}

// Big-endian field access. Callers pass offsets that are in range for the
// fixed-size records they have already read.
pub fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes(b[o..o + 2].try_into().unwrap())
}
pub fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
pub fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}
/// NUL-terminated text field.
pub fn text(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into_owned()
}
