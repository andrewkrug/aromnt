//! Whole-disk images, as `dd` would make them but compressed, hashed and checked.

use crate::dev::ReadAt;
use crate::xz;
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CHUNK: usize = 8 << 20;
/// Unit in which the readable parts of a damaged chunk are recovered.
const SMALL: usize = 4096;

pub struct Copied {
    /// Of the uncompressed content.
    pub sha256: String,
    /// (offset, length) of areas that could not be read. They are zeros in the image.
    pub bad: Vec<(u64, u64)>,
    /// Of the compressed file, if one was made.
    pub packed_sha256: String,
    pub packed: u64,
}

/// Copy all of `dev` to a new compressed file, then unpack that again to check it.
/// On failure the incomplete file is left in place.
pub fn copy(dev: &dyn ReadAt, to: &Path, shown: &str) -> Result<Copied> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .with_context(|| format!("creating {}", to.display()))?;
    let size = dev.size();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).min(64);
    let batch = (threads * 2 * xz::BLOCK).max(CHUNK);
    let zeros = xz::pack(&vec![0; xz::BLOCK])?;
    let (mut bad, mut hash) = (vec![], Sha256::new());
    let (mut packed_hash, mut packed) = (Sha256::new(), 0u64);
    let mut progress = Progress::new(format!("imaging and compressing {shown}"), size);
    let (mut pos, mut cur) = (0, read(dev, 0, batch, &mut bad));
    while !cur.is_empty() {
        let next_at = pos + cur.len() as u64;
        let blocks: Vec<&[u8]> = cur.chunks(xz::BLOCK).collect();
        let done: Vec<Mutex<Option<std::io::Result<Vec<u8>>>>> =
            blocks.iter().map(|_| Mutex::default()).collect();
        let turn = AtomicUsize::new(0);
        // Hash, compress and read ahead at the same time.
        let next = std::thread::scope(|s| {
            s.spawn(|| hash.update(&cur));
            for _ in 0..threads {
                s.spawn(|| loop {
                    let n = turn.fetch_add(1, Relaxed);
                    let Some(b) = blocks.get(n) else { break };
                    let empty = b.len() == xz::BLOCK && b.iter().all(|&c| c == 0);
                    let r = if empty { Ok(zeros.clone()) } else { xz::pack(b) };
                    *done[n].lock().unwrap() = Some(r);
                });
            }
            read(dev, next_at, batch, &mut bad)
        });
        for d in done {
            let b = d.into_inner().unwrap().context("a block was not compressed")??;
            f.write_all(&b).with_context(|| format!("writing {}", to.display()))?;
            packed_hash.update(&b);
            packed += b.len() as u64;
        }
        (pos, cur) = (next_at, next);
        progress.at(pos);
    }
    f.sync_all().with_context(|| format!("writing {}", to.display()))?;
    drop_cache(&f);
    let sha256 = hex(hash);
    let again = hash_all(&*xz::open(to)?, &format!("verifying {}", to.display()));
    ensure!(
        again.bad.is_empty() && again.sha256 == sha256,
        "{} reads back differently: {}, not {sha256}",
        to.display(),
        again.sha256
    );
    Ok(Copied { sha256, bad, packed_sha256: hex(packed_hash), packed })
}

/// SHA-256 of a whole disk or image as it is now, with unreadable areas as zeros.
pub fn hash(path: &Path, what: &str) -> Result<Copied> {
    drop_cache(&File::open(path).with_context(|| format!("opening {}", path.display()))?);
    Ok(hash_all(&*xz::open(path)?, &format!("{what} {}", path.display())))
}

fn hash_all(dev: &dyn ReadAt, what: &str) -> Copied {
    let mut progress = Progress::new(what.into(), dev.size());
    let (mut bad, mut hash) = (vec![], Sha256::new());
    let (mut pos, mut cur) = (0, read(dev, 0, CHUNK, &mut bad));
    while !cur.is_empty() {
        let next_at = pos + cur.len() as u64;
        let next = std::thread::scope(|s| {
            let r = s.spawn(|| read(dev, next_at, CHUNK, &mut bad));
            hash.update(&cur);
            r.join().expect("reading thread")
        });
        (pos, cur) = (next_at, next);
        progress.at(pos);
    }
    Copied { sha256: hex(hash), bad, packed_sha256: String::new(), packed: 0 }
}

fn hex(h: Sha256) -> String {
    crate::lvm::hex(&h.finalize())
}

/// The next part, with what cannot be read zeroed and recorded. Empty at the end.
fn read(dev: &dyn ReadAt, off: u64, len: usize, bad: &mut Vec<(u64, u64)>) -> Vec<u8> {
    let mut buf = vec![0; (dev.size() - off).min(len as u64) as usize];
    for (n, chunk) in buf.chunks_mut(CHUNK).enumerate() {
        let off = off + (n * CHUNK) as u64;
        if dev.read_at(off, chunk).is_ok() {
            continue;
        }
        for (i, b) in chunk.chunks_mut(SMALL).enumerate() {
            let at = off + (i * SMALL) as u64;
            if dev.read_at(at, b).is_err() {
                b.fill(0);
                match bad.last_mut() {
                    Some(l) if l.0 + l.1 == at => l.1 += b.len() as u64,
                    _ => bad.push((at, b.len() as u64)),
                }
            }
        }
    }
    buf
}

/// Forget cached pages, so that verification reads the disk and not memory.
fn drop_cache(_f: &File) {
    #[cfg(target_os = "linux")]
    // SAFETY: advice on an open descriptor.
    unsafe {
        use std::os::unix::io::AsRawFd;
        libc::posix_fadvise(_f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
}

struct Progress {
    what: String,
    size: u64,
    start: Instant,
    last: Instant,
}

impl Progress {
    fn new(what: String, size: u64) -> Self {
        Self { what, size, start: Instant::now(), last: Instant::now() }
    }
    fn at(&mut self, pos: u64) {
        if self.last.elapsed() < Duration::from_secs(5) || pos == 0 {
            return;
        }
        self.last = Instant::now();
        let secs = self.start.elapsed().as_secs().max(1);
        let left = (self.size - pos) as u128 * secs as u128 / pos as u128 / 60;
        eprintln!(
            "{}: {}% of {} GiB, {} MiB/s, about {left} min left",
            self.what,
            pos as u128 * 100 / self.size as u128,
            self.size >> 30,
            (pos >> 20) / secs
        );
    }
}
