//! `aromnt unmount`: release the mounts of `--easy` and `mount`, and nothing else.

use anyhow::{bail, ensure, Context, Result};
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Mount points of aromnt, oldest first.
fn mounts() -> Result<Vec<PathBuf>> {
    Ok(parse(&fs::read("/proc/mounts")?))
}

fn parse(table: &[u8]) -> Vec<PathBuf> {
    let ours = |l: &[u8]| -> Option<PathBuf> {
        let mut f = l.split(|&c| c == b' ');
        let (source, at, kind) = (f.next()?, f.next()?, f.next()?);
        let named = source == b"aromnt" || source.starts_with(b"aromnt:");
        (named && kind == b"fuse").then(|| unescape(at).into())
    };
    table.split(|&c| c == b'\n').filter_map(ours).collect()
}

/// The kernel writes spaces and such as \040.
fn unescape(b: &[u8]) -> OsString {
    let (mut out, mut i) = (vec![], 0);
    while i < b.len() {
        let code = b.get(i + 1..i + 4).and_then(|d| std::str::from_utf8(d).ok());
        match code.and_then(|d| u8::from_str_radix(d, 8).ok()).filter(|_| b[i] == b'\\') {
            Some(c) => {
                out.push(c);
                i += 4;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    OsString::from_vec(out)
}

/// Programs with something open below `at`.
pub fn users(at: &Path) -> Vec<String> {
    let mut out = vec![];
    for p in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = p.file_name();
        if !name.as_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let p = p.path();
        let fds = fs::read_dir(p.join("fd")).into_iter().flatten().flatten().map(|f| f.path());
        let mut links = ["cwd", "root", "exe"].map(|l| p.join(l)).into_iter().chain(fds);
        if links.any(|l| fs::read_link(l).is_ok_and(|to| to.starts_with(at))) {
            let what = fs::read_to_string(p.join("comm")).unwrap_or_default();
            out.push(format!("{} (process {})", what.trim(), name.to_string_lossy()));
        }
    }
    for l in fs::read_dir("/sys/block").into_iter().flatten().flatten() {
        let file = fs::read(l.path().join("loop/backing_file")).unwrap_or_default();
        if Path::new(OsStr::from_bytes(file.trim_ascii_end())).starts_with(at) {
            out.push(format!("loop device /dev/{}", l.file_name().to_string_lossy()));
        }
    }
    out
}

fn unmount(at: &Path) -> std::io::Result<()> {
    let c = CString::new(at.as_os_str().as_bytes())?;
    let start = Instant::now();
    loop {
        // SAFETY: a valid path. The flag keeps a link from leading to another mount.
        if unsafe { libc::umount2(c.as_ptr(), libc::UMOUNT_NOFOLLOW) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        // An aromnt that was reading from this mount needs a moment to end.
        if e.raw_os_error() != Some(libc::EBUSY) || start.elapsed() > Duration::from_secs(3) {
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn run(which: &[PathBuf]) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    ensure!(unsafe { libc::geteuid() } == 0, "unmount must be run as root");
    let all = mounts()?;
    let mut list = vec![];
    for w in which {
        // A bare name such as aix-vg1 means the one in /mnt.
        let full = std::path::absolute(w).with_context(|| w.display().to_string())?;
        let full: PathBuf = full.components().collect();
        match all.iter().find(|m| **m == full || **m == Path::new("/mnt").join(w)) {
            Some(m) => list.push(m.clone()),
            None => bail!("{} is not mounted by aromnt; nothing was unmounted", w.display()),
        }
    }
    if which.is_empty() {
        list = all.clone();
    }
    if list.is_empty() {
        println!("aromnt has nothing mounted");
        return Ok(());
    }
    // Later mounts can depend on earlier ones, as an image in _raw does.
    list.sort_by_key(|m| std::cmp::Reverse(all.iter().rposition(|a| a == m)));
    let mut failed = 0;
    for m in list {
        match unmount(&m) {
            Ok(()) => {
                println!("unmounted {}", m.display());
                // Only what --easy made, and only if it is empty.
                let name = m.file_name().unwrap_or_default().as_bytes();
                if m.parent() == Some(Path::new("/mnt")) && name.starts_with(b"aix-") {
                    let _ = fs::remove_dir(&m);
                }
            }
            Err(e) => {
                failed += 1;
                eprintln!("{} is still mounted: {e}", m.display());
                for u in users(&m) {
                    eprintln!("    in use by {u}");
                }
            }
        }
    }
    ensure!(failed == 0, "{failed} still mounted");
    println!("Disks that were set read-only stay so until a reboot, or `blockdev --setrw DISK`.");
    Ok(())
}

#[test]
fn only_our_mounts() {
    let t = b"/dev/sda1 / xfs rw 0 0\naromnt:00c8 /mnt/aix-vg1 fuse ro 0 0\nsshfs /x fuse rw 0 0\n\
              aromnt /a\\040b fuse ro 0 0\naromntx /y fuse ro 0 0\naromnt /z ext4 rw 0 0\n";
    assert_eq!(parse(t), [PathBuf::from("/mnt/aix-vg1"), PathBuf::from("/a b")]);
}
