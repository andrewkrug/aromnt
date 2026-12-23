//! Raw, whole-disk images, as `dd` would make them, hashed and checked.

use crate::dev::{FileDev, ReadAt};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const CHUNK: usize = 8 << 20;
/// Unit in which the readable parts of a damaged chunk are recovered.
const SMALL: usize = 4096;

pub struct Copied {
    pub sha256: String,
    /// (offset, length) of areas that could not be read. They are zeros in the image.
    pub bad: Vec<(u64, u64)>,
}

/// Copy all of `dev` to a new file, then read the file back to check it.
/// Blocks of zeros become holes. On failure the incomplete file is left in place.
pub fn copy(dev: &dyn ReadAt, to: &Path, shown: &str) -> Result<Copied> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .with_context(|| format!("creating {}", to.display()))?;
    let size = dev.size();
    f.set_len(size).with_context(|| format!("sizing {}", to.display()))?;
    let mut bad = vec![];
    let mut hash = Sha256::new();
    let mut progress = Progress::new(format!("imaging {shown}"), size);
    let (mut pos, mut cur) = (0, read(dev, 0, &mut bad));
    while !cur.is_empty() {
        let next_at = pos + cur.len() as u64;
        // Hash, write and read ahead at the same time.
        let (next, wrote) = std::thread::scope(|s| {
            let h = s.spawn(|| hash.update(&cur));
            let r = s.spawn(|| read(dev, next_at, &mut bad));
            let w = write_sparse(&mut f, pos, &cur);
            h.join().expect("hashing thread");
            (r.join().expect("reading thread"), w)
        });
        wrote.with_context(|| format!("writing {}", to.display()))?;
        (pos, cur) = (next_at, next);
        progress.at(pos);
    }
    f.sync_all().with_context(|| format!("writing {}", to.display()))?;
    let sha256 = hex(hash);

    drop_cache(&f);
    f.seek(SeekFrom::Start(0))?;
    let (mut again, mut buf, mut pos) = (Sha256::new(), vec![0; CHUNK], 0);
    let mut progress = Progress::new(format!("verifying {}", to.display()), size);
    loop {
        let n = f.read(&mut buf).with_context(|| format!("verifying {}", to.display()))?;
        if n == 0 {
            break;
        }
        again.update(&buf[..n]);
        pos += n as u64;
        progress.at(pos);
    }
    let again = hex(again);
    ensure!(again == sha256, "{} reads back differently: {again}, not {sha256}", to.display());
    Ok(Copied { sha256, bad })
}

/// SHA-256 of a whole disk or image as it is now, with unreadable areas as zeros.
pub fn hash(path: &Path, what: &str) -> Result<Copied> {
    drop_cache(&File::open(path).with_context(|| format!("opening {}", path.display()))?);
    let dev = FileDev::open(path)?;
    let mut progress = Progress::new(format!("{what} {}", path.display()), dev.size());
    let (mut bad, mut hash) = (vec![], Sha256::new());
    let (mut pos, mut cur) = (0, read(&dev, 0, &mut bad));
    while !cur.is_empty() {
        let next_at = pos + cur.len() as u64;
        let next = std::thread::scope(|s| {
            let r = s.spawn(|| read(&dev, next_at, &mut bad));
            hash.update(&cur);
            r.join().expect("reading thread")
        });
        (pos, cur) = (next_at, next);
        progress.at(pos);
    }
    Ok(Copied { sha256: hex(hash), bad })
}

fn hex(h: Sha256) -> String {
    crate::lvm::hex(&h.finalize())
}

/// The next chunk, with unreadable parts zeroed and recorded. Empty at the end.
fn read(dev: &dyn ReadAt, off: u64, bad: &mut Vec<(u64, u64)>) -> Vec<u8> {
    let mut buf = vec![0; (dev.size() - off).min(CHUNK as u64) as usize];
    if buf.is_empty() || dev.read_at(off, &mut buf).is_ok() {
        return buf;
    }
    for (i, b) in buf.chunks_mut(SMALL).enumerate() {
        let at = off + (i * SMALL) as u64;
        if dev.read_at(at, b).is_err() {
            b.fill(0);
            match bad.last_mut() {
                Some(l) if l.0 + l.1 == at => l.1 += b.len() as u64,
                _ => bad.push((at, b.len() as u64)),
            }
        }
    }
    buf
}

/// The file already has its full length, so zeros need no writing.
fn write_sparse(f: &mut File, pos: u64, data: &[u8]) -> std::io::Result<()> {
    const PIECE: usize = 64 << 10;
    for (i, p) in data.chunks(PIECE).enumerate() {
        if p.iter().any(|&b| b != 0) {
            f.seek(SeekFrom::Start(pos + (i * PIECE) as u64))?;
            f.write_all(p)?;
        }
    }
    Ok(())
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
