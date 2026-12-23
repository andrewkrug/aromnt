//! Whole-disk images, as `dd` would make them but compressed, hashed and checked.

use crate::dev::ReadAt;
use crate::progress::{gib, say, Progress, Work};
use crate::xz::{self, XzDev};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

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

/// Copy all of `dev` to a compressed file, then unpack that again to check it. If the file is
/// there, an earlier copy was stopped, and this goes on from what is usable of it.
/// On failure the incomplete file is left in place.
pub fn copy(dev: &dyn ReadAt, to: &Path, shown: &str) -> Result<Copied> {
    let mut f = OpenOptions::new();
    f.read(true).write(true).create(true).truncate(false).mode(0o600);
    #[cfg(target_os = "linux")]
    f.custom_flags(libc::O_NOFOLLOW);
    let mut f = f.open(to).with_context(|| format!("creating {}", to.display()))?;
    f.try_lock().with_context(|| format!("{} is being written by another aromnt", to.display()))?;
    let size = dev.size();
    let threads = threads();
    let batch = (threads * 2 * xz::BLOCK).max(CHUNK);
    let zeros = xz::pack(&vec![0; xz::BLOCK])?;
    let (mut bad, mut hash) = (vec![], Sha256::new());
    let (mut packed_hash, mut packed) = (Sha256::new(), 0u64);

    let mut start = 0;
    if let Some(old) = part(to, dev)? {
        start = old.size();
        let progress =
            Progress::new(format!("checking the first part of {}", to.display()), Work::Verify, start, 0);
        let (mut pos, mut damaged) = (0, vec![]);
        while pos < start && damaged.is_empty() {
            let b = read(&old, pos, batch, threads, &mut damaged);
            // A crash of the system can leave holes. Go on from the first.
            let good = damaged.first().map_or(b.len(), |d| (d.0 - pos) as usize / xz::BLOCK * xz::BLOCK);
            hash.update(&b[..good]);
            pos += good as u64;
            progress.add(b.len() as u64);
        }
        start = pos;
        packed = old.packed_len(start);
        let mut r = (&f).take(packed);
        r.get_mut().seek(SeekFrom::Start(0))?;
        let mut b = vec![0; 1 << 20];
        loop {
            match r.read(&mut b)? {
                0 => break,
                n => packed_hash.update(&b[..n]),
            }
        }
        say(&format!("{shown}: going on from {} of {}", gib(start), gib(size)));
    }
    f.set_len(packed)?;
    f.seek(SeekFrom::Start(packed))?;

    let progress = Progress::new(format!("imaging and compressing {shown}"), Work::Copy, size, start);
    let (mut pos, mut cur) = (start, read(dev, start, batch, 1, &mut bad));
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
            read(dev, next_at, batch, 1, &mut bad)
        });
        for d in done {
            let b = d.into_inner().unwrap().context("a block was not compressed")??;
            f.write_all(&b).with_context(|| format!("writing {}", to.display()))?;
            packed_hash.update(&b);
            packed += b.len() as u64;
        }
        progress.add(next_at - pos);
        (pos, cur) = (next_at, next);
    }
    drop(progress);
    f.sync_all().with_context(|| format!("writing {}", to.display()))?;
    drop_cache(&f);
    let sha256 = hex(hash);
    // If nothing was added, all of it has just been read back.
    if start < size {
        let again = hash_all(&*xz::open(to)?, &format!("verifying {}", to.display()), Work::Verify);
        ensure!(
            again.bad.is_empty() && again.sha256 == sha256,
            "{} reads back differently: {}, not {sha256}",
            to.display(),
            again.sha256
        );
    }
    Ok(Copied { sha256, bad, packed_sha256: hex(packed_hash), packed })
}

/// What an earlier run copied from `dev`, if that is usable. Fails if it is of something else.
pub fn part(path: &Path, dev: &dyn ReadAt) -> Result<Option<XzDev>> {
    let Some(old) = XzDev::unfinished(path)? else { return Ok(None) };
    ensure!(
        same(&old, dev) && (old.size() == dev.size() || old.size().is_multiple_of(xz::BLOCK as u64)),
        "{} is not from this disk, or the disk has changed since",
        path.display()
    );
    Ok(Some(old))
}

/// Whether an image, or the first part of one, has what is on the disk, going by samples
/// from all over it. The checksums of the whole are what proves it.
pub fn same(image: &XzDev, dev: &dyn ReadAt) -> bool {
    const SAMPLES: u64 = 64;
    if image.size() > dev.size() {
        return false;
    }
    let last = image.size().saturating_sub(SMALL as u64);
    (0..=SAMPLES).all(|n| {
        let at = (last as u128 * n as u128 / SAMPLES as u128) as u64 / SMALL as u64 * SMALL as u64;
        let len = (image.size() - at).min(SMALL as u64) as usize;
        // Damage in either is found later, and is no sign of another disk.
        match (image.read_vec(at, len), dev.read_vec(at, len)) {
            (Ok(a), Ok(b)) => a == b,
            _ => true,
        }
    })
}

fn threads() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get()).min(64)
}

/// SHA-256 of a whole disk or image as it is now, with unreadable areas as zeros.
pub fn hash(path: &Path, what: &str) -> Result<Copied> {
    drop_cache(&File::open(path).with_context(|| format!("opening {}", path.display()))?);
    Ok(hash_all(&*xz::open(path)?, &format!("{what} {}", path.display()), Work::Hash))
}

fn hash_all(dev: &dyn ReadAt, what: &str, work: Work) -> Copied {
    let progress = Progress::new(what.into(), work, dev.size(), 0);
    let (mut bad, mut hash) = (vec![], Sha256::new());
    // Unpacking is what takes long, and is done by all processors.
    let (len, jobs) = if work == Work::Verify { (threads() * xz::BLOCK, threads()) } else { (CHUNK, 1) };
    let (mut pos, mut cur) = (0, read(dev, 0, len, jobs, &mut bad));
    while !cur.is_empty() {
        let next_at = pos + cur.len() as u64;
        let next = std::thread::scope(|s| {
            let r = s.spawn(|| read(dev, next_at, len, jobs, &mut bad));
            hash.update(&cur);
            r.join().expect("reading thread")
        });
        progress.add(next_at - pos);
        (pos, cur) = (next_at, next);
    }
    Copied { sha256: hex(hash), bad, packed_sha256: String::new(), packed: 0 }
}

fn hex(h: Sha256) -> String {
    crate::lvm::hex(&h.finalize())
}

/// The next part, with what cannot be read zeroed and recorded. Empty at the end.
fn read(dev: &dyn ReadAt, off: u64, len: usize, jobs: usize, bad: &mut Vec<(u64, u64)>) -> Vec<u8> {
    let mut buf = vec![0; (dev.size() - off).min(len as u64) as usize];
    let unit = if jobs > 1 { xz::BLOCK } else { CHUNK };
    let parts = Mutex::new(buf.chunks_mut(unit).enumerate());
    let found = Mutex::new(vec![]);
    let work = || loop {
        let Some((n, chunk)) = parts.lock().unwrap().next() else { break };
        let off = off + (n * unit) as u64;
        if dev.read_at(off, chunk).is_ok() {
            continue;
        }
        for (i, b) in chunk.chunks_mut(SMALL).enumerate() {
            let at = off + (i * SMALL) as u64;
            if dev.read_at(at, b).is_err() {
                b.fill(0);
                found.lock().unwrap().push((at, b.len() as u64));
            }
        }
    };
    if jobs > 1 {
        std::thread::scope(|s| (0..jobs).for_each(|_| drop(s.spawn(work))));
    } else {
        work();
    }
    let mut found = found.into_inner().unwrap();
    found.sort_unstable();
    for (at, len) in found {
        match bad.last_mut() {
            Some(l) if l.0 + l.1 == at => l.1 += len,
            _ => bad.push((at, len)),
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
