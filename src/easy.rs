//! `aromnt --easy`: find AIX disks, protect them, report, and leave them mounted.

use crate::{print_deleted, print_info};
use anyhow::{bail, ensure, Context, Result};
use aromnt::dev::{FileDev, ReadAt};
use aromnt::diskid::DiskId;
use aromnt::fusefs;
use aromnt::hunt;
use aromnt::image;
use aromnt::lvm::hex;
use aromnt::package::{self, Item};
use aromnt::pii::{self, Target};
use aromnt::pii_report::{self, About, Ids};
use aromnt::raw;
use aromnt::volumes::{Content, Options, Set, Source};
use std::collections::{BTreeMap, BTreeSet};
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

pub struct Choices {
    /// Each run makes its own directory in here.
    pub output: PathBuf,
    pub images: Option<PathBuf>,
    pub pii: bool,
    pub hunt: bool,
    pub raw: bool,
    pub package: bool,
}

/// A volume group or bare filesystem that has been reported on.
struct Kept {
    name: String,
    id: String,
    set: Set,
    at: Option<PathBuf>,
}

pub fn run(sources: &[PathBuf], want: Choices) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    ensure!(unsafe { libc::geteuid() } == 0, "--easy must be run as root");
    load_fuse()?;
    let now = utc_now();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&want.output)
        .with_context(|| format!("creating the output directory {}", want.output.display()))?;
    let dir = want.output.join(format!("aromnt-report-{now}"));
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
    let mut ids = Ids::new();
    for d in disks {
        match examine(&d) {
            Ok((what, found)) => {
                let id = DiskId::of(&d);
                writeln!(out, "{}: {what}", d.display())?;
                for l in id.lines() {
                    writeln!(out, "    {l}")?;
                }
                if let Some((group, source)) = found {
                    ids.insert(d, id);
                    groups.entry(group).or_default().push(source);
                }
            }
            Err(e) => writeln!(out, "{}: SKIPPED: {e:#}", d.display())?,
        }
    }
    if groups.is_empty() {
        bail!("no usable AIX disks found; see {}", dir.join("report.txt").display());
    }
    let plan = match &want.images {
        Some(d) => plan_images(groups.values().flatten(), d)?,
        None => vec![],
    };
    let archive = dir_archive(&dir, want.images.as_deref())?;
    if want.package {
        ensure!(fs::symlink_metadata(&archive).is_err(), "{} already exists", archive.display());
    }

    let (mut kept, mut problems) = (vec![], vec![]);
    for (id, disks) in groups {
        match one(&id, disks, &dir, &mut out) {
            Ok(k) => kept.push(k),
            Err(e) => {
                writeln!(out, "FAILED: {e:#}")?;
                problems.push("a volume group or filesystem could not be processed");
            }
        }
    }
    writeln!(out, "\nMOUNTED READ-ONLY")?;
    for m in kept.iter().filter_map(|k| k.at.as_ref()) {
        writeln!(out, "{}", m.display())?;
    }
    writeln!(out, "\nBROWSE THE FILES")?;
    for (k, at) in kept.iter().filter_map(|k| Some((k, k.at.as_ref()?))) {
        for v in k.set.volumes.iter().filter(|v| matches!(v.fs, Some(Ok(_)))) {
            writeln!(out, "{}", at.join(&v.name).display())?;
        }
    }
    writeln!(out, "\nReport and deleted-file lists: {}", dir.display())?;
    if kept.iter().any(|k| k.at.is_some()) {
        writeln!(
            out,
            "_raw in each mount has the same volumes as single files, for tools that need an image"
        )?;
        writeln!(out, "Unmount with: aromnt unmount")?;
        eprintln!("the mounts can be used while the rest runs");
    }

    let targets: Vec<Target> = kept
        .iter()
        .map(|k| Target { name: k.name.clone(), vgid: k.id.clone(), set: &k.set, mount: k.at.clone() })
        .collect();
    let cfg = pii::Config::from_env(dir.join("pii/tmp"));
    let raw = if want.raw && (want.pii || want.hunt) {
        raw::scan(&targets, cfg.jobs, want.pii, want.hunt)
    } else {
        raw::Outcome {
            notes: vec!["volumes without a filesystem, and free space: NOT SEARCHED (--no-raw)".into()],
            ..Default::default()
        }
    };
    writeln!(out, "\nSIGNS OF INTRUSION, TAMPERING OR COVER-UP")?;
    if want.hunt {
        let p = dir.join("signs");
        fs::create_dir(&p)?;
        let mut found = hunt::hunt(&targets);
        found.add_raw(&raw);
        hunt::write(&p, &found, &targets, &ids, &now)?;
        hunt::summary(&found, &mut out)?;
        writeln!(out, "Details and timeline: {}", p.display())?;
    } else {
        writeln!(out, "not looked for (--no-hunt)")?;
    }
    let mut restricted = 0;
    if want.pii {
        let p = dir.join("pii");
        fs::create_dir(&p)?;
        let mut found = pii::scan(&targets, &cfg);
        found.add_raw(&raw);
        let _ = fs::remove_dir_all(p.join("tmp"));
        let about = About { ids: &ids, targets: &targets, time: &now };
        pii_report::write(&p, &found, &about)?;
        let mut f = std::io::BufWriter::new(File::create(p.join("raw_matches.tsv"))?);
        raw::write_places(&raw, &ids, &mut f)?;
        f.flush()?;
        writeln!(out, "\nPERSONAL DATA, SECRETS AND MALWARE")?;
        pii_report::summary(&found, &about, &mut out)?;
        writeln!(out, "Details: {}", p.display())?;
        restricted = pii_report::unique(&found.restricted);
    } else {
        writeln!(out, "\nPERSONAL DATA, SECRETS AND MALWARE\nnot searched (--no-pii)")?;
    }

    let mut images = vec![];
    if !plan.is_empty() {
        writeln!(out, "\nIMAGES")?;
    }
    for (disk, to) in &plan {
        match image_one(disk, to, &ids[disk], &mut out) {
            Ok(i) => {
                if !i.clean {
                    problems.push("an image has unreadable areas or hashes that differ");
                }
                images.push(i);
            }
            Err(e) => {
                writeln!(out, "FAILED: {}: {e:#}", disk.display())?;
                problems.push("an image could not be made");
            }
        }
    }

    if restricted > 0 {
        writeln!(
            out,
            "\nNO ARCHIVE WAS MADE: {restricted} files are on the CSAM hash list. Do not copy or send this \
             evidence. Go through your legal reporting process."
        )?;
        problems.push("files matched the CSAM hash list");
    } else if want.package {
        // The report must be complete before it is packed.
        writeln!(
            out,
            "\nProblems: {}",
            if problems.is_empty() { "none".into() } else { problems.join("; ") }
        )?;
        match pack(&dir, &archive, &ids, &targets, &images, &now) {
            Ok(p) => {
                let o = &mut std::io::stdout();
                writeln!(o, "\nARCHIVE TO HAND OVER\n{}", archive.display())?;
                writeln!(
                    o,
                    "    {} MiB, from {} MiB; SHA-256 {}",
                    p.size.div_ceil(1 << 20),
                    p.unpacked.div_ceil(1 << 20),
                    p.sha256
                )?;
                writeln!(
                    o,
                    "    It is not encrypted. It starts with AGENTS.md, a guide for whoever analyses it."
                )?;
            }
            Err(e) => {
                writeln!(out, "FAILED: archive: {e:#}")?;
                problems.push("the archive could not be made");
            }
        }
    }
    ensure!(problems.is_empty(), "{}", problems.join("; "));
    Ok(())
}

fn dir_archive(dir: &Path, images: Option<&Path>) -> Result<PathBuf> {
    let name =
        format!("{}.tar.xz", dir.file_name().context("report directory has no name")?.to_string_lossy());
    Ok(match images {
        Some(d) => d.canonicalize()?.join(name),
        None => dir.with_file_name(name),
    })
}

/// Everything in the report directory, the images, and a guide to it all.
fn pack(
    dir: &Path,
    to: &Path,
    ids: &Ids,
    targets: &[Target],
    images: &[Image],
    now: &str,
) -> Result<package::Packed> {
    let guide = dir.join("AGENTS.md");
    fs::write(&guide, agents_md(ids, targets, images, now))?;
    let mut items = vec![Item { from: guide.clone(), to: "AGENTS.md".into(), sha256: None }];
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        let mut entries: Vec<_> = fs::read_dir(&d)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            if e.file_type()?.is_dir() {
                dirs.push(p);
            } else if p != guide {
                let rel = p.strip_prefix(dir)?.to_string_lossy().into_owned();
                items.push(Item { from: p, to: format!("report/{rel}"), sha256: None });
            }
        }
    }
    for i in images {
        for p in &i.files {
            let name = p.file_name().context("image has no name")?.to_string_lossy();
            let sha256 = (*p == i.path).then(|| i.sha256.clone());
            items.push(Item { from: p.clone(), to: format!("images/{name}"), sha256 });
        }
    }
    let top = dir.file_name().context("report directory has no name")?.to_string_lossy().into_owned();
    package::create(to, &top, &items)
}

fn agents_md(ids: &Ids, targets: &[Target], images: &[Image], now: &str) -> String {
    // Names come from the evidence: keep them from breaking out of the table.
    let c = |s: &str| s.replace(['|', '`', '\n', '\r'], "_");
    let mut s = include_str!("agents.md").to_string();
    s += &format!("## This case\n\nCollected {now} UTC with aromnt {}.\n\n", env!("CARGO_PKG_VERSION"));
    s += "### Disks\n\n| Disk | Block device | WWN | LUN | Serial | Model |\n|---|---|---|---|---|---|\n";
    for d in ids.values() {
        s += &format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            c(&d.path.display().to_string()),
            c(&d.block_id()),
            c(&d.wwns()),
            c(&d.luns()),
            c(&d.serial.join(", ")),
            c(d.model.as_deref().unwrap_or(""))
        );
    }
    s += "\n### Volumes\n\n| Group | VG identifier | Volume | Content | Deleted files | Disks |\n|---|---|---|---|---|---|\n";
    for t in targets {
        for v in &t.set.volumes {
            let mut on = BTreeSet::new();
            v.dev.origin(0, v.dev.size(), &mut on);
            let on: Vec<String> = on.iter().map(|p| p.display().to_string()).collect();
            let what = match &v.fs {
                None => "no JFS/JFS2 filesystem",
                Some(Err(_)) => "unreadable filesystem",
                Some(Ok(f)) => f.kind(),
            };
            s += &format!(
                "| {} | {} | {} | {what} | {} | {} |\n",
                t.name,
                t.vgid,
                c(&v.name),
                v.deleted.len(),
                c(&on.join(", "))
            );
        }
    }
    s += "\n### Images\n\n";
    if images.is_empty() {
        s += "None in this package. Work from the report, and ask for images if you need file contents.\n";
    } else {
        s += "| Image | Disk | WWN | LUN | SHA-256 | Complete |\n|---|---|---|---|---|---|\n";
        for i in images {
            let d = &ids[&i.disk];
            s += &format!(
                "| images/{} | {} | {} | {} | {} | {} |\n",
                c(&i.path.file_name().unwrap_or_default().to_string_lossy()),
                c(&i.disk.display().to_string()),
                c(&d.wwns()),
                c(&d.luns()),
                i.sha256,
                if i.clean { "yes" } else { "NO, see its info.txt" }
            );
        }
    }
    s
}

/// Choose a file for each disk, and check now what would otherwise fail hours later.
fn plan_images<'a>(disks: impl Iterator<Item = &'a Source>, dir: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let dir = dir.canonicalize()?;
    let (mut plan, mut need) = (vec![], 0);
    for s in disks {
        let name = s.path.file_name().context("disk has no name")?.to_string_lossy().into_owned();
        let to = dir.join(if name.ends_with(".img") { name } else { name + ".img" });
        for p in ["", ".partial", ".sha256", ".info.txt", ".errors.txt"].map(|x| suffixed(&to, x)) {
            ensure!(fs::symlink_metadata(&p).is_err(), "{} already exists; not overwriting", p.display());
        }
        ensure!(plan.iter().all(|(_, t)| *t != to), "two disks would both be saved as {}", to.display());
        need += s.offset + s.dev.size();
        plan.push((s.path.clone(), to));
    }
    let free = fusefs::free_space(&dir)?;
    ensure!(
        free >= need,
        "{} has {} MiB free, but the images can take {} MiB",
        dir.display(),
        free >> 20,
        need.div_ceil(1 << 20)
    );
    if free < need * 2 {
        eprintln!("note: if the data does not compress well, there may be no room for the archive as well");
    }
    Ok(plan)
}

fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut n = p.as_os_str().to_owned();
    n.push(s);
    n.into()
}

struct Image {
    disk: PathBuf,
    path: PathBuf,
    /// The image and the files that belong to it.
    files: Vec<PathBuf>,
    sha256: String,
    /// Everything was read, and the disk had the same hash before, during and after.
    clean: bool,
}

fn image_one(disk: &Path, to: &Path, id: &DiskId, out: &mut Report) -> Result<Image> {
    let begun = utc_now();
    let partial = suffixed(to, ".partial");
    let before = image::hash(disk, "hashing before imaging:")?;
    // The whole device, even if the AIX disk starts part of the way in.
    let dev = FileDev::open(disk)?;
    let c = image::copy(&dev, &partial, &disk.display().to_string())?;
    let after = image::hash(disk, "hashing after imaging:")?;
    fs::rename(&partial, to)?;
    let same = before.sha256 == c.sha256 && after.sha256 == c.sha256;
    let name = to.file_name().context("image has no name")?.to_string_lossy();

    let mut info = format!("{} -> {}\n", disk.display(), to.display());
    for l in id.lines() {
        info += &format!("    {l}\n");
    }
    info += &format!("    size: {} bytes\n    imaged: {begun} to {} UTC\n", dev.size(), utc_now());
    info += &format!("    SHA-256 of disk before: {}\n", before.sha256);
    info += &format!("    SHA-256 of image:       {} (read back and checked)\n", c.sha256);
    info += &format!("    SHA-256 of disk after:  {}\n", after.sha256);
    info += if same {
        "    MATCH: all three are the same\n"
    } else {
        "    WARNING: HASHES DIFFER. The disk changed or did not read the same way each time.\n"
    };
    let mut files = vec![to.to_path_buf()];
    let mut side = |ext: &str, text: &str| -> Result<PathBuf> {
        let p = suffixed(to, ext);
        fs::write(&p, text)?;
        files.push(p.clone());
        Ok(p)
    };
    if !c.bad.is_empty() {
        let lines: String = c.bad.iter().map(|(o, l)| format!("{o} {l}\n")).collect();
        let list = side(
            ".errors.txt",
            &format!("# unreadable areas, zeros in the image: byte offset, length\n{lines}"),
        )?;
        info += &format!(
            "    WARNING: {} bytes could not be read and are zeros in the image: {}\n",
            c.bad.iter().map(|b| b.1).sum::<u64>(),
            list.display()
        );
    }
    side(".sha256", &format!("{}  {name}\n", c.sha256))?;
    side(".info.txt", &info)?;
    out.write_all(info.as_bytes())?;
    Ok(Image {
        disk: disk.into(),
        path: to.into(),
        files,
        sha256: c.sha256,
        clean: same && c.bad.is_empty() && before.bad.is_empty() && after.bad.is_empty(),
    })
}

/// Report on and mount one volume group or bare filesystem.
fn one(id: &str, disks: Vec<Source>, dir: &Path, out: &mut Report) -> Result<Kept> {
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
    let name = at.file_name().context("mount point has no name")?.to_string_lossy().into_owned();
    let sub = dir.join(&name);
    let keep = |set, at| Kept { name, id: id.into(), set, at };
    fs::create_dir(&sub)?;
    for v in set.volumes.iter().filter(|v| !v.deleted.is_empty()) {
        let p = sub.join(format!("deleted-{}.txt", v.name));
        let mut f = std::io::BufWriter::new(File::create(&p)?);
        print_deleted(&v.deleted, &mut f)?;
        f.flush()?;
        writeln!(out, "{} deleted files in {}: {}", v.deleted.len(), v.name, p.display())?;
    }

    if existing.is_some() {
        fs::metadata(&at)
            .with_context(|| format!("{0} is a dead mount; run `aromnt unmount {0}`", at.display()))?;
        writeln!(
            out,
            "already mounted on {0}; after adding disks, run `aromnt unmount {0}` and run this again",
            at.display()
        )?;
        return Ok(keep(set, Some(at)));
    }
    if set.volumes.is_empty() {
        let _ = fs::remove_dir(&at);
        writeln!(out, "nothing to mount")?;
        return Ok(keep(set, None));
    }
    out.flush()?;
    let set = mount_in_background(set, &at, &source, &sub.join("mount.log"))?;
    writeln!(out, "mounted on {}", at.display())?;
    Ok(keep(set, Some(at)))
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

/// Serve the mount from a process that outlives this one and its terminal. Both keep `set`.
fn mount_in_background(set: Set, at: &Path, source: &str, log: &Path) -> Result<Set> {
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
    Ok(set)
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
