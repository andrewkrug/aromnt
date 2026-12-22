//! `aromnt --easy`: find AIX disks, protect them, report, and leave them mounted.

use crate::{print_deleted, print_info};
use anyhow::{bail, ensure, Context, Result};
use aromnt::fusefs;
use aromnt::lvm::hex;
use aromnt::volumes::{Content, Options, Set, Source};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ROOT: &str = "/mnt";

/// Prints to the terminal and to report.txt.
struct Report(File);

impl Write for Report {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.write_all(b)?;
        // A closed terminal must not stop the run.
        let _ = std::io::stdout().write_all(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stdout().flush();
        self.0.flush()
    }
}

pub fn run(sources: &[PathBuf], dir: Option<PathBuf>) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    ensure!(unsafe { libc::geteuid() } == 0, "--easy must be run as root");
    load_fuse()?;
    let now = utc_now();
    let dir = dir.unwrap_or_else(|| format!("aromnt-report-{now}").into());
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .with_context(|| format!("creating the report directory {}", dir.display()))?;
    let dir = dir.canonicalize()?;
    let mut out = Report(File::create(dir.join("report.txt"))?);
    writeln!(out, "aromnt {} report, {now} UTC\n\nDISKS", env!("CARGO_PKG_VERSION"))?;

    let disks = if sources.is_empty() { attached_disks()? } else { sources.to_vec() };
    // Disks of one volume group belong together; a bare filesystem stands alone.
    let mut groups: BTreeMap<String, Vec<Source>> = BTreeMap::new();
    for d in disks {
        match examine(&d) {
            Ok((what, found)) => {
                writeln!(out, "{}: {what}{}", d.display(), describe(&d))?;
                if let Some((id, source)) = found {
                    groups.entry(id).or_default().push(source);
                }
            }
            Err(e) => writeln!(out, "{}: SKIPPED: {e:#}", d.display())?,
        }
    }
    if groups.is_empty() {
        bail!("no usable AIX disks found; see {}", dir.join("report.txt").display());
    }

    let (mut mounted, mut failed) = (vec![], 0);
    for (id, disks) in groups {
        match one(&id, disks, &dir, &mut out) {
            Ok(Some(at)) => mounted.push(at),
            Ok(None) => {}
            Err(e) => {
                failed += 1;
                writeln!(out, "FAILED: {e:#}")?;
            }
        }
    }

    writeln!(out, "\nMOUNTED READ-ONLY")?;
    for m in &mounted {
        writeln!(out, "{}", m.display())?;
    }
    writeln!(out, "\nReport and deleted-file lists: {}", dir.display())?;
    if !mounted.is_empty() {
        writeln!(out, "Unmount with: umount {ROOT}/aix-*")?;
    }
    ensure!(failed == 0, "{failed} volume groups or filesystems could not be processed");
    Ok(())
}

/// Report on and mount one volume group or bare filesystem.
fn one(id: &str, disks: Vec<Source>, dir: &Path, out: &mut Report) -> Result<Option<PathBuf>> {
    let shown: Vec<String> = disks.iter().map(|d| d.path.display().to_string()).collect();
    writeln!(out, "\n{}", shown.join(" "))?;
    let mut set = Set::from_sources(disks, &Options::default())?;
    eprintln!("searching for deleted files; this reads every inode and can take a while");
    set.find_deleted();

    let source = format!("aromnt:{id}");
    let existing = mounted_at(&source)?;
    let at = match &existing {
        Some(p) => p.clone(),
        None => new_mountpoint(&set, id)?,
    };
    print_info(&set, out)?;
    let sub = dir.join(at.file_name().context("mount point has no name")?);
    fs::create_dir(&sub)?;
    for v in set.volumes.iter().filter(|v| !v.deleted.is_empty()) {
        let p = sub.join(format!("deleted-{}.txt", v.name));
        let mut f = std::io::BufWriter::new(File::create(&p)?);
        print_deleted(&v.deleted, &mut f)?;
        f.flush()?;
        writeln!(out, "{} deleted files in {}: {}", v.deleted.len(), v.name, p.display())?;
    }

    if existing.is_some() {
        fs::metadata(&at).with_context(|| format!("{0} is a dead mount; run `umount {0}`", at.display()))?;
        writeln!(
            out,
            "already mounted on {0}; after adding disks, umount it and run this again",
            at.display()
        )?;
        return Ok(Some(at));
    }
    if set.volumes.is_empty() {
        let _ = fs::remove_dir(&at);
        writeln!(out, "nothing to mount")?;
        return Ok(None);
    }
    out.flush()?;
    mount_in_background(set, &at, &source, &sub.join("mount.log"))?;
    writeln!(out, "mounted on {}", at.display())?;
    Ok(Some(at))
}

/// Whole disks known to the kernel. Device-mapper devices come first, so that a
/// multipath device is preferred to its individual paths.
fn attached_disks() -> Result<Vec<PathBuf>> {
    let mut names = vec![];
    for e in fs::read_dir("/sys/block").context("listing disks")? {
        let e = e?;
        let size = fs::read_to_string(e.path().join("size")).unwrap_or_default();
        let name = e.file_name().to_string_lossy().replace('!', "/");
        let skip = ["ram", "zram", "sr", "fd"]
            .iter()
            .any(|p| name.strip_prefix(p).is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit())));
        if size.trim() != "0" && !skip {
            names.push(name);
        }
    }
    names.sort_by_key(|n| (!n.starts_with("dm-"), n.len(), n.clone()));
    Ok(names.into_iter().map(|n| Path::new("/dev").join(n)).collect())
}

/// What is on this disk, and which group it belongs to if it is an AIX one.
/// AIX disks are set read-only in the kernel; nothing else is changed.
fn examine(p: &Path) -> Result<(String, Option<(String, Source)>)> {
    let block = fs::metadata(p)?.file_type().is_block_device();
    // O_EXCL fails if the disk or a partition of it is mounted or otherwise claimed.
    // A disk that is now used by this system can still carry an old AIX label, and
    // making that read-only would be a disaster.
    let claim = if block {
        match OpenOptions::new().read(true).custom_flags(libc::O_EXCL).open(p) {
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                let by: Vec<String> = sysfs(p)
                    .and_then(|d| Ok(fs::read_dir(d.join("holders"))?))
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| format!("/dev/{}", e.file_name().to_string_lossy()))
                    .collect();
                let by = if by.is_empty() { String::new() } else { format!(" (by {})", by.join(", ")) };
                return Ok((format!("in use by this system{by}, left alone"), None));
            }
            r => Some(r?),
        }
    } else {
        None
    };
    let src = Source::open(p, &Options::default())?;
    let size = (src.offset + src.dev.size()) >> 20;
    let full = p.canonicalize()?.to_string_lossy().replace(|c: char| !c.is_ascii_alphanumeric(), "_");
    let (what, id) = match &src.content {
        Content::Pv(r) if src.offset > 0 => {
            (format!("AIX physical volume starting at byte {:#x}", src.offset), hex(&r.vgid))
        }
        Content::Pv(r) => ("AIX physical volume".into(), hex(&r.vgid)),
        Content::Fs => ("AIX filesystem without LVM".into(), full),
        Content::Found(at) => (format!("{} AIX filesystems found by searching", at.len()), full),
        Content::Other => {
            return Ok((format!("{size} MiB, searched, nothing from AIX found, left alone"), None))
        }
    };
    let state = match &claim {
        None => "opened read-only".to_string(),
        Some(f) => match protect(f, p) {
            Ok(()) => "set read-only".into(),
            Err(e) => format!("WARNING: could not be set read-only in the kernel ({e:#})"),
        },
    };
    Ok((format!("{size} MiB, {what}, {state}"), Some((id, src))))
}

/// Like `blockdev --setro`, for the disk and any partitions the kernel found on it.
fn protect(f: &File, p: &Path) -> Result<()> {
    fusefs::set_read_only(f)?;
    // Older kernels, including RHEL 8's, track this for each partition separately.
    for e in fs::read_dir(sysfs(p)?)?.flatten() {
        if e.path().join("partition").exists() {
            let part = Path::new("/dev").join(e.file_name().to_string_lossy().replace('!', "/"));
            let f = File::open(&part).with_context(|| format!("opening {}", part.display()))?;
            fusefs::set_read_only(&f)?;
        }
    }
    let mut ro = 0;
    // SAFETY: BLKROGET writes one int through the pointer.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), fusefs::BLKROGET as _, &mut ro) };
    ensure!(r == 0 && ro != 0, "the kernel still reports it as writable");
    Ok(())
}

fn sysfs(p: &Path) -> Result<PathBuf> {
    let real = p.canonicalize()?;
    let name = real.strip_prefix("/dev")?.to_string_lossy().replace('/', "!");
    Ok(Path::new("/sys/class/block").join(name))
}

/// Model and stable names, to tie the report to a physical disk.
fn describe(p: &Path) -> String {
    let mut s = String::new();
    if let Ok(m) = sysfs(p).and_then(|d| Ok(fs::read_to_string(d.join("device/model"))?)) {
        s += &format!("\n    model {}", m.trim().escape_debug());
    }
    let Ok(real) = p.canonicalize() else { return s };
    let mut ids: Vec<PathBuf> =
        fs::read_dir("/dev/disk/by-id").into_iter().flatten().flatten().map(|e| e.path()).collect();
    ids.sort();
    for i in ids.iter().filter(|i| i.canonicalize().is_ok_and(|r| r == real)) {
        s += &format!("\n    {}", i.display());
    }
    s
}

/// Where a filesystem with this source name is mounted.
fn mounted_at(source: &str) -> Result<Option<PathBuf>> {
    let m = fs::read_to_string("/proc/mounts")?;
    let line = m.lines().map(|l| l.split(' ').collect::<Vec<_>>()).find(|f| f[0] == source);
    Ok(line.map(|f| PathBuf::from(f[1])))
}

/// Create /mnt/aix-rootvg, aix-vg1 and so on. AIX does not store VG names on disk;
/// rootvg is recognised by hd4, its root filesystem.
fn new_mountpoint(set: &Set, id: &str) -> Result<PathBuf> {
    let is_vg = id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit());
    let base = if !is_vg {
        "fs"
    } else if set.volumes.iter().any(|v| v.name == "hd4") {
        "rootvg"
    } else {
        "vg"
    };
    for n in 1..1000 {
        let name = match (base, n) {
            ("rootvg", 1) => "aix-rootvg".to_string(),
            ("rootvg", _) => format!("aix-rootvg-{n}"),
            _ => format!("aix-{base}{n}"),
        };
        let p = Path::new(ROOT).join(name);
        match fs::create_dir_all(ROOT).and_then(|()| fs::create_dir(&p)) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Reuse what an earlier run left behind, but never hide files.
                if fs::read_dir(&p).is_ok_and(|mut d| d.next().is_none()) {
                    return Ok(p);
                }
            }
            Err(e) => return Err(e).with_context(|| format!("creating {}", p.display())),
        }
    }
    bail!("no free mount point name under {ROOT}")
}

/// Serve the mount from a process that outlives this one and its terminal.
fn mount_in_background(set: Set, at: &Path, source: &str, log: &Path) -> Result<()> {
    let logf = File::create(log)?;
    let null = File::open("/dev/null")?;
    // SAFETY: no other thread exists yet, so the child may go on using std.
    let pid = unsafe { libc::fork() };
    ensure!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: plain calls on descriptors that are open.
        unsafe {
            libc::setsid();
            libc::dup2(null.as_raw_fd(), 0);
            libc::dup2(logf.as_raw_fd(), 1);
            libc::dup2(logf.as_raw_fd(), 2);
        }
        let _ = std::env::set_current_dir("/");
        let r = fusefs::mount(set, at, false, source);
        if let Err(e) = &r {
            eprintln!("error: {e:#}");
        }
        std::process::exit(r.is_err() as i32);
    }
    let start = Instant::now();
    while mounted_at(source)?.is_none() {
        let mut status = 0;
        // SAFETY: waits for the child created above.
        if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } != 0 {
            bail!("mounting on {}: {}", at.display(), fs::read_to_string(log)?.trim());
        }
        ensure!(start.elapsed() < Duration::from_secs(30), "mount did not appear; see {}", log.display());
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn load_fuse() -> Result<()> {
    let known =
        || fs::read_to_string("/proc/filesystems").is_ok_and(|s| s.lines().any(|l| l.ends_with("\tfuse")));
    if !known() {
        let _ = std::process::Command::new("modprobe").arg("fuse").status();
        ensure!(known(), "the kernel's fuse module is not available");
    }
    Ok(())
}

fn utc_now() -> String {
    // SAFETY: gmtime_r fills the struct it is given.
    let t = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut t: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&now, &mut t);
        t
    };
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec
    )
}
