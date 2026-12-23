//! One compressed archive (.tar.xz) of the results, to hand over.

use anyhow::{ensure, Context, Result};
use lzma_rust2::{XzOptions, XzWriterMt};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroU64;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct Item {
    pub from: PathBuf,
    /// Path in the archive, below its top directory.
    pub to: String,
    /// If already known.
    pub sha256: Option<String>,
}

pub struct Packed {
    pub sha256: String,
    pub size: u64,
    pub unpacked: u64,
}

struct Hashing<W> {
    inner: W,
    hash: Sha256,
    n: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(b)?;
        self.hash.update(&b[..n]);
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Reads a file, hashing it and showing progress over the whole archive.
struct Source<'a> {
    f: File,
    hash: Sha256,
    done: &'a mut u64,
    total: u64,
    start: Instant,
    last: &'a mut Instant,
}

impl Read for Source<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.f.read(b)?;
        self.hash.update(&b[..n]);
        *self.done += n as u64;
        if self.last.elapsed() >= Duration::from_secs(5) {
            *self.last = Instant::now();
            let secs = self.start.elapsed().as_secs().max(1);
            eprintln!(
                "compressing: {}% of {} MiB, {} MiB/s",
                *self.done as u128 * 100 / self.total.max(1) as u128,
                self.total >> 20,
                (*self.done >> 20) / secs
            );
        }
        Ok(n)
    }
}

/// Memory that can be used without swapping.
fn available_memory() -> u64 {
    let kib = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        let l = s
            .lines()
            .find(|l| l.starts_with("MemAvailable:"))?
            .split_whitespace()
            .nth(1)?
            .parse::<u64>()
            .ok()?;
        Some(l * 1024)
    });
    kib.unwrap_or(4 << 30)
}

/// Write `items` under the directory `top`, with a MANIFEST.sha256 of all of them.
/// The file appears under its name only when it is complete.
pub fn create(to: &Path, top: &str, items: &[Item]) -> Result<Packed> {
    let mut partial = to.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    ensure!(std::fs::symlink_metadata(to).is_err(), "{} already exists; not overwriting", to.display());
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)
        .with_context(|| format!("creating {}", partial.display()))?;
    let mut total = 0;
    for i in items {
        total += std::fs::metadata(&i.from).with_context(|| i.from.display().to_string())?.len();
    }

    // Strongest preset. Its dictionary makes each thread need about 16 times that much
    // memory, so use a smaller one, and fewer threads, where data or memory is short.
    let memory = available_memory() / 2;
    let mut opt = XzOptions::with_preset(9);
    let mut dict = 64u32 << 20;
    while dict > 1 << 20 && (dict as u64 / 2 >= total || dict as u64 * 16 > memory) {
        dict /= 2;
    }
    opt.lzma_options.dict_size = dict;
    let block = dict as u64 * 3;
    opt.set_block_size(NonZeroU64::new(block));
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let threads = (memory / (dict as u64 * 16)).min(cpus).min(total.div_ceil(block)).max(1) as u32;

    let out = Hashing { inner: f, hash: Sha256::new(), n: 0 };
    let xz = XzWriterMt::new(out, opt, threads)?;
    let mut tar = tar::Builder::new(xz);
    let mtime = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let header = |size: u64| {
        let mut h = tar::Header::new_gnu();
        h.set_size(size);
        h.set_mode(0o600);
        h.set_mtime(mtime);
        h.set_entry_type(tar::EntryType::Regular);
        h
    };
    let (mut done, mut last, start) = (0, Instant::now(), Instant::now());
    let mut manifest = String::new();
    for i in items {
        let f = File::open(&i.from).with_context(|| i.from.display().to_string())?;
        let size = f.metadata()?.len();
        let mut s = Source { f, hash: Sha256::new(), done: &mut done, total, start, last: &mut last };
        tar.append_data(&mut header(size), format!("{top}/{}", i.to), &mut s)
            .with_context(|| format!("adding {} to {}", i.from.display(), partial.display()))?;
        let sum = crate::lvm::hex(&s.hash.finalize());
        ensure!(
            i.sha256.as_ref().is_none_or(|k| *k == sum),
            "{} changed since it was hashed: {sum}",
            i.from.display()
        );
        manifest += &format!("{sum}  {}\n", i.to);
    }
    tar.append_data(
        &mut header(manifest.len() as u64),
        format!("{top}/MANIFEST.sha256"),
        manifest.as_bytes(),
    )?;
    let out = tar.into_inner()?.finish()?;
    out.inner.sync_all()?;
    let sha256 = crate::lvm::hex(&out.hash.finalize());
    std::fs::rename(&partial, to)?;
    let name = to.file_name().context("archive has no name")?.to_string_lossy();
    let mut sum = to.as_os_str().to_owned();
    sum.push(".sha256");
    std::fs::write(sum, format!("{sha256}  {name}\n"))?;
    Ok(Packed { sha256, size: out.n, unpacked: total })
}
