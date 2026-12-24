//! FUSE front end (Linux). The mount root has one directory per filesystem and
//! `_raw/`, which exposes every logical volume as an image file. If they come from images of
//! disks, `_disks/` has those, uncompressed.

use crate::deleted::Data;
use crate::dev::Dev;
use crate::fs::*;
use crate::volumes::Set;
use anyhow::{Context, Result};
use fuser::{
    FileAttr, FileType, Filesystem, KernelConfig, MountOption, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, Request,
};
use libc::{c_int, EIO, EISDIR, ENOENT, ENOTDIR, EROFS};
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::os::unix::{ffi::OsStrExt, fs::FileTypeExt, io::AsRawFd};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Evidence does not change, so let the kernel cache attributes.
const TTL: Duration = Duration::from_secs(3600);
const TOP: u64 = 1;
const RAW_DIR: u64 = 2;
const DEL_DIR: u64 = 3;
const DISK_DIR: u64 = 4;
const RAW_BASE: u64 = 16;
const DEL_BASE: u64 = 1 << 32;
const DISK_BASE: u64 = 1 << 33;
const RAW_NAME: &str = "_raw";
const DEL_NAME: &str = "_deleted";
const DISK_NAME: &str = "_disks";
/// FUSE inode = (volume index + 1) << 48 | on-disk inode.
const VOL_SHIFT: u32 = 48;
/// fuse_open_out flag FOPEN_KEEP_CACHE.
const KEEP_CACHE: u32 = 1 << 1;

enum Node {
    Top,
    RawDir,
    /// Has one directory of recovered files per volume.
    DelDir,
    Del(usize),
    Raw(usize),
    DiskDir,
    Disk(usize),
    File(usize, u64),
}

enum Handle {
    Raw(Dev),
    File(Arc<dyn Fs>, FileMap),
    Dir(Vec<(u64, Vec<u8>)>),
}

struct Aix {
    set: Set,
    handles: HashMap<u64, Handle>,
    next: u64,
    /// Name index of the directory last looked up in.
    names: (u64, HashMap<Vec<u8>, u64>),
}

fn log(what: &str, ino: u64, e: &anyhow::Error) -> c_int {
    eprintln!("{what} inode {}: {e:#}", ino & ((1 << VOL_SHIFT) - 1));
    EIO
}

fn sys(t: Time) -> SystemTime {
    let n = Duration::from_nanos(t.nsec.min(999_999_999) as u64);
    let base = if t.sec >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(t.sec as u64))
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(t.sec.unsigned_abs()))
    };
    base.and_then(|b| b.checked_add(n)).unwrap_or(UNIX_EPOCH)
}

fn kind(mode: u32) -> FileType {
    match mode & S_IFMT {
        S_IFDIR => FileType::Directory,
        S_IFLNK => FileType::Symlink,
        0o010000 => FileType::NamedPipe,
        0o020000 => FileType::CharDevice,
        0o060000 => FileType::BlockDevice,
        0o140000 => FileType::Socket,
        _ => FileType::RegularFile,
    }
}

fn synthetic(ino: u64, kind: FileType, size: u64) -> FileAttr {
    let dir = kind == FileType::Directory;
    FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind,
        perm: if dir { 0o555 } else { 0o444 },
        nlink: if dir { 2 } else { 1 },
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

impl Aix {
    fn node(&self, ino: u64) -> Option<Node> {
        match ino {
            TOP => Some(Node::Top),
            RAW_DIR => Some(Node::RawDir),
            DEL_DIR => Some(Node::DelDir),
            DISK_DIR => Some(Node::DiskDir),
            _ if ino >> VOL_SHIFT == 0 && ino >= DISK_BASE => {
                let i = (ino - DISK_BASE) as usize;
                (i < self.set.images.len()).then_some(Node::Disk(i))
            }
            _ if ino >> VOL_SHIFT == 0 && ino >= DEL_BASE => {
                let i = (ino - DEL_BASE) as usize;
                (i < self.set.volumes.len()).then_some(Node::Del(i))
            }
            _ if ino >> VOL_SHIFT == 0 => {
                let i = ino.checked_sub(RAW_BASE)? as usize;
                (i < self.set.volumes.len()).then_some(Node::Raw(i))
            }
            _ => {
                let v = (ino >> VOL_SHIFT) as usize - 1;
                self.fs(v)?;
                Some(Node::File(v, ino & ((1 << VOL_SHIFT) - 1)))
            }
        }
    }

    fn fs(&self, v: usize) -> Option<&Arc<dyn Fs>> {
        self.set.volumes.get(v)?.fs.as_ref()?.as_ref().ok()
    }

    fn enc(v: usize, ino: u64) -> Option<u64> {
        (ino >> VOL_SHIFT == 0).then_some((v as u64 + 1) << VOL_SHIFT | ino)
    }

    fn attr(&self, ino: u64) -> Result<FileAttr, c_int> {
        Ok(match self.node(ino).ok_or(ENOENT)? {
            Node::Top | Node::RawDir | Node::DelDir | Node::Del(_) | Node::DiskDir => {
                synthetic(ino, FileType::Directory, 0)
            }
            Node::Disk(i) => synthetic(ino, FileType::RegularFile, self.set.images[i].1.size()),
            Node::Raw(i) => synthetic(ino, FileType::RegularFile, self.set.volumes[i].dev.size()),
            Node::File(v, n) => {
                let a = self.fs(v).ok_or(ENOENT)?.stat(n).map_err(|e| log("stat", n, &e))?;
                FileAttr {
                    ino,
                    size: a.size,
                    blocks: a.blocks,
                    atime: sys(a.atime),
                    mtime: sys(a.mtime),
                    ctime: sys(a.ctime),
                    crtime: a.otime.map_or(UNIX_EPOCH, sys),
                    kind: kind(a.mode),
                    perm: (a.mode & 0o7777) as u16,
                    nlink: a.nlink,
                    uid: a.uid,
                    gid: a.gid,
                    rdev: 0,
                    blksize: 4096,
                    flags: 0,
                }
            }
        })
    }

    fn list(&self, ino: u64) -> Result<Vec<(u64, Vec<u8>)>, c_int> {
        let vols = self.set.volumes.iter().enumerate();
        let mut out = vec![(ino, b".".to_vec())];
        match self.node(ino).ok_or(ENOENT)? {
            Node::Top => {
                out.push((TOP, b"..".to_vec()));
                out.push((RAW_DIR, RAW_NAME.into()));
                if self.set.volumes.iter().any(|v| !v.deleted.is_empty()) {
                    out.push((DEL_DIR, DEL_NAME.into()));
                }
                if !self.set.images.is_empty() {
                    out.push((DISK_DIR, DISK_NAME.into()));
                }
                out.extend(
                    vols.filter(|(i, _)| self.fs(*i).is_some())
                        .filter_map(|(i, v)| Some((Self::enc(i, ROOT_INO)?, v.name.clone().into_bytes()))),
                );
            }
            Node::RawDir => {
                out.push((TOP, b"..".to_vec()));
                out.extend(vols.map(|(i, v)| (RAW_BASE + i as u64, format!("{}.img", v.name).into_bytes())));
            }
            Node::DelDir => {
                out.push((TOP, b"..".to_vec()));
                out.extend(
                    vols.filter(|(_, v)| !v.deleted.is_empty())
                        .map(|(i, v)| (DEL_BASE + i as u64, v.name.clone().into_bytes())),
                );
            }
            Node::Del(i) => {
                out.push((DEL_DIR, b"..".to_vec()));
                let files = self.set.volumes[i].deleted.iter();
                out.extend(
                    files
                        .filter(|d| d.is_file() && matches!(d.data, Data::Mapped { .. }))
                        .filter_map(|d| Some((Self::enc(i, d.attr.ino)?, d.file_name()))),
                );
            }
            Node::DiskDir => {
                out.push((TOP, b"..".to_vec()));
                let disks = self.set.images.iter().enumerate();
                out.extend(disks.map(|(i, d)| (DISK_BASE + i as u64, d.0.clone().into_bytes())));
            }
            Node::Raw(_) | Node::Disk(_) => return Err(ENOTDIR),
            Node::File(v, n) => {
                let fs = self.fs(v).ok_or(ENOENT)?;
                let up = match n {
                    ROOT_INO => Some(TOP),
                    _ => fs.parent(n).ok().and_then(|p| Self::enc(v, p)),
                };
                out.push((up.unwrap_or(ino), b"..".to_vec()));
                for e in fs.readdir(n).map_err(|e| log("readdir", n, &e))? {
                    // "/" and NUL cannot appear in a Linux directory entry.
                    if e.name.iter().any(|c| matches!(c, 0 | b'/')) {
                        eprintln!(
                            "directory inode {n}: hiding entry with illegal name {}",
                            e.name.escape_ascii()
                        );
                        continue;
                    }
                    match Self::enc(v, e.ino) {
                        Some(i) => out.push((i, e.name)),
                        None => eprintln!("directory inode {n}: hiding entry with huge inode {}", e.ino),
                    }
                }
            }
        }
        Ok(out)
    }

    fn insert(&mut self, h: Handle) -> u64 {
        self.next += 1;
        self.handles.insert(self.next, h);
        self.next
    }

    fn open_file(&self, ino: u64) -> Result<Handle, c_int> {
        match self.node(ino).ok_or(ENOENT)? {
            Node::Top | Node::RawDir | Node::DelDir | Node::Del(_) | Node::DiskDir => Err(EISDIR),
            Node::Disk(i) => Ok(Handle::Raw(self.set.images[i].1.clone())),
            Node::Raw(i) => Ok(Handle::Raw(self.set.volumes[i].dev.clone())),
            Node::File(v, n) => {
                let fs = self.fs(v).ok_or(ENOENT)?;
                let m = fs.map(n).map_err(|e| log("open", n, &e))?;
                Ok(Handle::File(fs.clone(), m))
            }
        }
    }
}

impl Filesystem for Aix {
    fn init(&mut self, _: &Request<'_>, _: &mut KernelConfig) -> Result<(), c_int> {
        Ok(())
    }

    fn lookup(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        if self.names.0 != parent {
            match self.list(parent) {
                Ok(l) => self.names = (parent, l.into_iter().skip(2).map(|(i, n)| (n, i)).collect()),
                Err(e) => return reply.error(e),
            }
        }
        let found = self.names.1.get(name.as_bytes()).ok_or(ENOENT).and_then(|&i| self.attr(i));
        match found {
            Ok(a) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&mut self, _: &Request<'_>, ino: u64, _: Option<u64>, reply: ReplyAttr) {
        match self.attr(ino) {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        }
    }

    fn readlink(&mut self, _: &Request<'_>, ino: u64, reply: ReplyData) {
        let r = match self.node(ino) {
            Some(Node::File(v, n)) => {
                self.fs(v).ok_or(ENOENT).and_then(|f| f.readlink(n).map_err(|e| log("readlink", n, &e)))
            }
            _ => Err(ENOENT),
        };
        match r {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(e),
        }
    }

    fn open(&mut self, _: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if flags & libc::O_ACCMODE != libc::O_RDONLY {
            return reply.error(EROFS);
        }
        match self.open_file(ino) {
            Ok(h) => reply.opened(self.insert(h), KEEP_CACHE),
            Err(e) => reply.error(e),
        }
    }

    #[allow(clippy::too_many_arguments)] // signature is fixed by the trait
    fn read(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        off: i64,
        size: u32,
        _: i32,
        _: Option<u64>,
        reply: ReplyData,
    ) {
        let off = off.max(0) as u64;
        let r = match self.handles.get(&fh) {
            Some(Handle::Raw(d)) => {
                let n = d.size().saturating_sub(off).min(size as u64) as usize;
                if n == 0 {
                    Ok(vec![])
                } else {
                    d.read_vec(off, n)
                }
            }
            Some(Handle::File(fs, m)) => m.read(fs.dev(), off, size as usize),
            _ => return reply.error(libc::EBADF),
        };
        match r {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(log("read", ino, &e)),
        }
    }

    fn release(
        &mut self,
        _: &Request<'_>,
        _: u64,
        fh: u64,
        _: i32,
        _: Option<u64>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        self.handles.remove(&fh);
        reply.ok();
    }

    fn opendir(&mut self, _: &Request<'_>, ino: u64, _: i32, reply: ReplyOpen) {
        match self.list(ino) {
            Ok(l) => reply.opened(self.insert(Handle::Dir(l)), 0),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(&mut self, _: &Request<'_>, _: u64, fh: u64, off: i64, mut reply: ReplyDirectory) {
        let Some(Handle::Dir(l)) = self.handles.get(&fh) else {
            return reply.error(libc::EBADF);
        };
        for (i, (ino, name)) in l.iter().enumerate().skip(off.max(0) as usize) {
            // Entries whose inode is unreadable stay visible; using them gives EIO.
            let k = self.attr(*ino).map_or(FileType::RegularFile, |a| a.kind);
            if reply.add(*ino, i as i64 + 1, k, OsStr::from_bytes(name)) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(&mut self, _: &Request<'_>, _: u64, fh: u64, _: i32, reply: ReplyEmpty) {
        self.handles.remove(&fh);
        reply.ok();
    }

    fn statfs(&mut self, _: &Request<'_>, _: u64, reply: ReplyStatfs) {
        let total: u64 = self.set.volumes.iter().map(|v| v.dev.size() / 4096).sum();
        reply.statfs(total, 0, 0, 0, 0, 4096, 255, 4096);
    }
}

const BLKROSET: u32 = 0x125d;
pub const BLKROGET: u32 = 0x125e;

/// Make the kernel refuse writes to a block device, as `blockdev --setro` does.
pub fn set_read_only(f: &std::fs::File) -> Result<()> {
    let on: c_int = 1;
    // SAFETY: BLKROSET reads one int through the pointer.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), BLKROSET as _, &on) };
    anyhow::ensure!(r == 0, "BLKROSET: {}", std::io::Error::last_os_error());
    Ok(())
}

/// Bytes that can still be written to the filesystem holding `p`.
pub fn free_space(p: &Path) -> Result<u64> {
    let c = CString::new(p.as_os_str().as_bytes())?;
    // SAFETY: statvfs fills the struct it is given.
    let v = unsafe {
        let mut v: libc::statvfs = std::mem::zeroed();
        let r = libc::statvfs(c.as_ptr(), &mut v);
        anyhow::ensure!(r == 0, "{}: {}", p.display(), std::io::Error::last_os_error());
        v
    };
    Ok(v.f_bavail as u64 * v.f_frsize as u64)
}

pub fn is_writable_block_device(p: &Path) -> bool {
    let Ok(f) = std::fs::File::open(p) else { return false };
    if !f.metadata().is_ok_and(|m| m.file_type().is_block_device()) {
        return false;
    }
    let mut ro: c_int = 0;
    // SAFETY: BLKROGET writes one int through the pointer.
    unsafe { libc::ioctl(f.as_raw_fd(), BLKROGET as _, &mut ro) == 0 && ro == 0 }
}

/// `source` is the device name shown in /proc/mounts.
pub fn mount(set: Set, at: &Path, allow_other: bool, source: &str) -> Result<()> {
    let at = at.canonicalize().with_context(|| format!("mountpoint {}", at.display()))?;
    let mut opts = vec![
        MountOption::RO,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoExec,
        MountOption::NoAtime,
        MountOption::FSName(source.into()),
        MountOption::Subtype("aromnt".into()),
    ];
    if allow_other {
        opts.push(MountOption::AllowOther);
    }
    unmount_on_signal(&at)?;
    eprintln!("mounting on {0}; unmount with `umount {0}` or Ctrl-C", at.display());
    let fs = Aix { set, handles: HashMap::new(), next: 0, names: (0, HashMap::new()) };
    fuser::mount2(fs, &at, &opts)
        .with_context(|| format!("FUSE mount on {} (needs root, or fusermount3)", at.display()))
}

/// Unmount on SIGINT/SIGTERM/SIGHUP so no dead mount is left behind.
fn unmount_on_signal(at: &Path) -> Result<()> {
    let path = CString::new(at.as_os_str().as_bytes())?;
    let at = at.to_owned();
    // SAFETY: plain libc signal-set calls on a local, initialised set. Signals are
    // blocked before any other thread exists, so only sigwait receives them.
    let set = unsafe {
        let mut s: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut s);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaddset(&mut s, sig);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &s, std::ptr::null_mut());
        s
    };
    std::thread::spawn(move || {
        let mut sig = 0;
        // SAFETY: `set` and `path` outlive the calls.
        unsafe {
            libc::sigwait(&set, &mut sig);
            if libc::umount2(path.as_ptr(), libc::MNT_DETACH) != 0 {
                let _ = std::process::Command::new("fusermount3").arg("-uz").arg(&at).status();
            }
        }
    });
    Ok(())
}
