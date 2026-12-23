//! Compressed images that can be read at any place.
//!
//! An image is a row of small, independent .xz streams, which the format allows: `xz -dc`
//! unpacks them as one file, and the index in each lets this code go straight to a block.

use crate::dev::{Dev, FileDev, ReadAt};
use anyhow::{bail, ensure, Context, Result};
use lzma_rust2::{XzOptions, XzReader, XzWriter};
use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Uncompressed size of a block.
pub const BLOCK: usize = 4 << 20;
/// Larger blocks, as other programs make, are too slow to read in pieces.
const MAX_BLOCK: u64 = 64 << 20;
const CACHED: usize = 32;
const MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0];

/// One block as a complete .xz stream. Higher presets are ten times slower and gain little.
pub fn pack(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut opt = XzOptions::with_preset(1);
    opt.lzma_options.dict_size = BLOCK as u32;
    let mut w = XzWriter::new(vec![], opt)?;
    w.write_all(data)?;
    w.finish()
}

struct Block {
    /// Where its data starts in the image.
    at: u64,
    len: u64,
    /// Its stream in the file.
    file_at: u64,
    file_len: u64,
}

pub struct XzDev {
    f: File,
    path: PathBuf,
    size: u64,
    blocks: Vec<Block>,
    cache: Mutex<VecDeque<(usize, Arc<Vec<u8>>)>>,
}

/// A disk or image, compressed or not.
pub fn open(path: &Path) -> Result<Dev> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut head = [0; 6];
    if f.metadata()?.is_file() && f.read_exact_at(&mut head, 0).is_ok() && head == MAGIC {
        return Ok(Arc::new(
            XzDev::new(f, path, None).with_context(|| format!("reading the index of {}", path.display()))?,
        ));
    }
    Ok(Arc::new(FileDev::open(path)?))
}

/// A number in the index: 7 bits in each byte, lowest first.
fn number(b: &mut &[u8]) -> Result<u64> {
    let mut n = 0;
    for i in 0..9 {
        let (&c, rest) = b.split_first().context("index cut short")?;
        *b = rest;
        n |= ((c & 0x7F) as u64) << (7 * i);
        if c & 0x80 == 0 {
            return Ok(n);
        }
    }
    bail!("bad number in the index")
}

impl XzDev {
    /// The whole blocks of an image that was being written when something stopped that.
    pub fn unfinished(path: &Path) -> Result<Option<Self>> {
        const WINDOW: u64 = 1 << 20;
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let size = f.metadata()?.len();
        let mut end = size;
        // A stream ends with "YZ", and then the next one starts or the file ends.
        while end > 0 {
            let from = end.saturating_sub(WINDOW);
            let mut b = vec![0; ((end + 6).min(size) - from) as usize];
            f.read_exact_at(&mut b, from)?;
            for i in (2..=(end - from) as usize).rev() {
                let next = &b[i..];
                if b[i - 2..i] == *b"YZ" && (from + i as u64 == size || next.starts_with(&MAGIC)) {
                    if let Ok(d) = Self::new(f.try_clone()?, path, Some(from + i as u64)) {
                        return Ok(Some(d));
                    }
                }
            }
            if from == 0 {
                break;
            }
            end = from + 1;
        }
        Ok(None)
    }

    /// A complete image.
    pub fn whole(f: File, path: &Path) -> Result<Self> {
        Self::new(f, path, None)
    }

    /// Size in the file of the blocks before `at`.
    pub fn packed_len(&self, at: u64) -> u64 {
        self.blocks.iter().take_while(|b| b.at < at).map(|b| b.file_len).sum()
    }

    /// Goes through the streams from the last, which ends at `end`, to the first.
    fn new(f: File, path: &Path, end: Option<u64>) -> Result<Self> {
        let mut end = end.unwrap_or(f.metadata()?.len());
        let (mut blocks, mut size) = (vec![], 0u64);
        while end > 0 {
            // Footer, and an index for one block, which is at most 24 bytes here.
            let mut tail = [0; 36];
            ensure!(end >= 60, "cut short");
            f.read_exact_at(&mut tail, end - 36)?;
            let (index, footer) = tail.split_at(24);
            ensure!(footer[10..] == *b"YZ", "no end of stream at byte {end}; is the file complete?");
            let index_len = (u32::from_le_bytes(footer[4..8].try_into()?) as u64 + 1) * 4;
            let whole = "cannot be read in place; unpack it first with `xz -dk`";
            ensure!(index_len <= 24, "has several blocks in a stream and {whole}");
            let mut i = &index[24 - index_len as usize..];
            ensure!(
                number(&mut i)? == 0 && number(&mut i)? == 1,
                "has several blocks in a stream and {whole}"
            );
            let packed = number(&mut i)?;
            let len = number(&mut i)?;
            ensure!((1..=MAX_BLOCK).contains(&len), "has large blocks and {whole}");
            ensure!(packed <= MAX_BLOCK * 2, "bad block size");
            let file_len = 12 + packed.next_multiple_of(4) + index_len + 12;
            ensure!(file_len <= end, "bad block size");
            end -= file_len;
            size = size.checked_add(len).context("bad size")?;
            blocks.push(Block { at: 0, len, file_at: end, file_len });
        }
        blocks.reverse();
        let mut at = 0;
        for b in &mut blocks {
            b.at = at;
            at += b.len;
        }
        Ok(Self { f, path: path.into(), size, blocks, cache: Mutex::default() })
    }

    fn block(&self, n: usize) -> Result<Arc<Vec<u8>>> {
        {
            let mut c = self.cache.lock().unwrap();
            if let Some(i) = c.iter().position(|b| b.0 == n) {
                let b = c.remove(i).context("cache")?;
                c.push_back(b.clone());
                return Ok(b.1);
            }
        }
        let b = &self.blocks[n];
        let what = || format!("block at byte {:#x} of {}", b.at, self.path.display());
        let mut packed = vec![0; b.file_len as usize];
        self.f.read_exact_at(&mut packed, b.file_at).with_context(what)?;
        let mut data = Vec::with_capacity(b.len as usize);
        // One more than expected, so that the check at the end is made as well.
        XzReader::new(&packed[..], false).take(b.len + 1).read_to_end(&mut data).with_context(what)?;
        ensure!(data.len() as u64 == b.len, "{}: wrong size", what());
        let data = Arc::new(data);
        let mut c = self.cache.lock().unwrap();
        if c.len() >= CACHED {
            c.pop_front();
        }
        c.push_back((n, data.clone()));
        Ok(data)
    }
}

impl ReadAt for XzDev {
    fn size(&self) -> u64 {
        self.size
    }
    fn origin(&self, _: u64, _: u64, out: &mut BTreeSet<PathBuf>) {
        out.insert(self.path.clone());
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        ensure!(
            off.checked_add(buf.len() as u64).is_some_and(|e| e <= self.size),
            "read past the end of {}",
            self.path.display()
        );
        let (mut off, mut buf) = (off, buf);
        while !buf.is_empty() {
            let n = self.blocks.partition_point(|b| b.at <= off) - 1;
            let data = self.block(n)?;
            let from = (off - self.blocks[n].at) as usize;
            let len = buf.len().min(data.len() - from);
            let (now, rest) = buf.split_at_mut(len);
            now.copy_from_slice(&data[from..from + len]);
            (off, buf) = (off + len as u64, rest);
        }
        Ok(())
    }
}
