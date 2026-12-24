//! What `--easy` needs to go on after it was stopped, and to do nothing twice.

use crate::easy::suffixed;
use anyhow::{bail, ensure, Context, Result};
use aromnt::dev::ReadAt;
use aromnt::diskid::DiskId;
use aromnt::image;
use aromnt::journal::Journal;
use aromnt::xz::{self, XzDev};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

/// In the report directory; left out of the archive.
pub const STATE: &str = ".state";

/// A report directory, new or from a run with the same disks, options and version.
pub struct Run {
    pub dir: PathBuf,
    /// When it was first started, and each time it went on.
    pub starts: Vec<String>,
    pub done: Option<String>,
    book: Journal,
    /// Held as long as this process lives, and not by the mounts it leaves behind.
    _lock: File,
}

impl Run {
    pub fn find(output: &Path, key: &Value, now: &str, fresh: bool) -> Result<Self> {
        let mut all: Vec<PathBuf> = fs::read_dir(output)?.flatten().map(|e| e.path()).collect();
        all.retain(|p| p.join(STATE).join("run").is_file());
        all.sort();
        let mut old = None;
        for dir in all.into_iter().rev().filter(|_| !fresh) {
            // Opened only to look: it may be in use.
            let text = fs::read_to_string(dir.join(STATE).join("run")).unwrap_or_default();
            if text.lines().any(|l| serde_json::from_str(l).is_ok_and(|v: Value| v == json!(["key", key]))) {
                old = Some(dir);
                break;
            }
        }
        let is_new = old.is_none();
        let dir = old.unwrap_or_else(|| {
            let name = |n| match n {
                1 => format!("aromnt-report-{now}"),
                n => format!("aromnt-report-{now}-{n}"),
            };
            // Two can start in one second.
            (1..100).map(|n| output.join(name(n))).find(|d| !d.exists()).unwrap_or(output.join(name(100)))
        });
        let state = dir.join(STATE);
        if is_new {
            for d in [&dir, &state] {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(d)
                    .with_context(|| format!("creating the report directory {}", d.display()))?;
            }
        }
        let _lock = lock(&state.join("lock"))
            .with_context(|| format!("another aromnt is working on {}", dir.display()))?;
        let book = Journal::open(&state.join("run"))?;
        let mut starts: Vec<String> =
            book.get("starts").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
        let done = book.get("done").and_then(|v| Some(v.as_str()?.to_string()));
        if done.is_none() {
            starts.push(now.into());
            book.put("starts", json!(starts));
            book.put("key", key.clone());
        }
        Ok(Self { dir: dir.canonicalize()?, starts, done, book, _lock })
    }

    pub fn resumed(&self) -> bool {
        self.starts.len() > 1
    }

    pub fn journal(&self, name: &str) -> Result<Journal> {
        Journal::open(&self.dir.join(STATE).join(name))
    }

    /// Nothing more will be written until it is started again, even if there were problems.
    pub fn ended(&self) -> Result<()> {
        self.book.put("ended", json!(self.starts.len()));
        self.book.sync()
    }

    pub fn finish(&self, now: &str) -> Result<()> {
        self.book.put("done", now.into());
        self.book.sync()
    }
}

/// A lock that a forked child does not inherit.
fn lock(p: &Path) -> Result<File> {
    let f = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(p)?;
    // SAFETY: a valid descriptor and a struct for which zero means the whole file.
    let r = unsafe {
        let mut l: libc::flock = std::mem::zeroed();
        l.l_type = libc::F_WRLCK as _;
        libc::fcntl(f.as_raw_fd(), libc::F_SETLK, &l)
    };
    ensure!(r == 0, "{}", std::io::Error::last_os_error());
    Ok(f)
}

// ------------------------------------------------------------------ images

/// An image that is complete, as its manifest describes it.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    disk: String,
    wwn: Option<String>,
    size: u64,
    pub sha256: String,
    pub packed_sha256: String,
    pub clean: bool,
    pub taken: String,
}

/// Read what this program wrote, as comments, before each checksum.
pub fn entries(manifest: &str) -> Vec<Entry> {
    let mut out = vec![];
    let mut about: Vec<&str> = vec![];
    for l in manifest.lines() {
        if let Some(c) = l.strip_prefix("# ") {
            if !c.starts_with(' ') {
                about.clear();
            }
            about.push(c);
            continue;
        }
        let of = |k: &str| about.iter().find_map(|c| c.trim_start().strip_prefix(k)).map(str::trim);
        let first = |k| of(k).and_then(|v| v.split_whitespace().next());
        let entry = || {
            let (sum, name) = l.split_once("  ")?;
            Some(Entry {
                name: name.into(),
                disk: about.first()?.split_once(": all of ")?.1.into(),
                wwn: of("WWN:").filter(|w| !w.starts_with("not reported")).map(Into::into),
                size: first("size:")?.parse().ok()?,
                sha256: first("SHA-256 of image:")?.into(),
                packed_sha256: sum.into(),
                clean: of("MATCH:").is_some() && of("WARNING:").is_none(),
                taken: of("imaged:")?.into(),
            })
        };
        out.extend(entry());
        about.clear();
    }
    out
}

/// By WWN, or if there is none, by path. The caller also compares contents.
fn is(disk: &Path, id: &DiskId, was: &str, wwn: Option<&str>) -> bool {
    match (id.wwn.first(), wwn) {
        (Some(_), Some(w)) => w.split(", ").any(|w| id.wwn.iter().any(|i| i == w)),
        (None, None) => disk == Path::new(was),
        _ => false,
    }
}

pub enum Plan {
    /// Nothing is there yet, or this much of it.
    Copy(u64),
    Keep(Entry),
}

/// Where the image of a disk goes, and what an earlier run has done of it. Never the place of
/// another disk's image.
pub fn place(
    dir: &Path,
    manifest: &Path,
    disk: &Path,
    id: &DiskId,
    size: u64,
    taken: &BTreeSet<PathBuf>,
) -> Result<(PathBuf, Plan)> {
    let dev = xz::open(disk)?;
    let known = entries(&fs::read_to_string(manifest).unwrap_or_default());
    for e in known.iter().filter(|e| e.size == size && is(disk, id, &e.disk, e.wwn.as_deref())) {
        let p = dir.join(&e.name);
        let whole = File::open(&p).ok().and_then(|f| XzDev::whole(f, &p).ok());
        if !taken.contains(&p) && whole.is_some_and(|w| w.size() == size && image::same(&w, &*dev)) {
            return Ok((p, Plan::Keep(e.clone())));
        }
    }
    // Names can change when a system starts again, so look at what each incomplete image is of.
    let mut notes: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    notes.retain(|p| p.to_string_lossy().ends_with(".img.xz.resume"));
    notes.sort();
    for n in notes {
        let to = n.with_extension("");
        if taken.contains(&to) {
            continue;
        }
        let was = aromnt::journal::look(&n);
        let Some(d) = was.get("disk") else { continue };
        if d["size"] == size && is(disk, id, d["path"].as_str().unwrap_or(""), d["wwn"].as_str()) {
            if to.exists() {
                // Finished but for removing the notes; without an entry it would be another disk's.
                continue;
            }
            if let Some(done) = usable(&to, &*dev)? {
                return Ok((to, Plan::Copy(done)));
            }
        }
    }
    let name = disk.file_name().context("disk has no name")?.to_string_lossy().into_owned();
    let stem = name.trim_end_matches(".xz").trim_end_matches(".img");
    for n in 1..1000 {
        let to = dir.join(if n == 1 { format!("{stem}.img.xz") } else { format!("{stem}-{n}.img.xz") });
        let there = |p: &Path| fs::symlink_metadata(p).is_ok();
        if taken.contains(&to) || there(&to) || there(&suffixed(&to, ".resume")) {
            continue;
        }
        if !there(&suffixed(&to, ".partial")) {
            return Ok((to, Plan::Copy(0)));
        }
        // Version 0.8.0 kept no notes.
        if let Some(done) = usable(&to, &*dev)?.filter(|d| *d > 0) {
            return Ok((to, Plan::Copy(done)));
        }
    }
    bail!("no free name for an image of {} in {}", disk.display(), dir.display())
}

/// How much of an incomplete image can be kept. None if it is of something else.
fn usable(to: &Path, dev: &dyn ReadAt) -> Result<Option<u64>> {
    let p = suffixed(to, ".partial");
    if !p.exists() {
        return Ok(Some(0));
    }
    let by = crate::unmount::users(&p);
    ensure!(
        by.is_empty(),
        "{} is being written by {}; let that finish, or stop it",
        p.display(),
        by.join(", ")
    );
    Ok(image::part(&p, dev).ok().map(|d| d.map_or(0, |d| d.size())))
}

pub fn describe(disk: &Path, id: &DiskId, size: u64) -> Value {
    json!({"path": disk.to_string_lossy(), "wwn": id.wwn.first().map(|_| id.wwn.join(", ")), "size": size})
}

pub fn listed(manifest: &Path, name: &str) -> bool {
    entries(&fs::read_to_string(manifest).unwrap_or_default()).iter().any(|e| e.name == name)
}

#[test]
fn manifests() {
    let m = "# sda.img.xz: all of /dev/sda\n#     block device: sda (8:0)\n#     WWN: naa.1, naa.2\n#     size: 512 bytes, \
             compressed to 60\n#     imaged: 20260101-000000 to 20260101-000001 UTC\n#     SHA-256 of disk before: aa\n\
             #     SHA-256 of image:       bb (uncompressed; unpacked again and checked)\n#     SHA-256 of disk after:  aa\n\
             #     MATCH: all three are the same\ncc  sda.img.xz\n\
             # x.img.xz: all of /t/x.img\n#     block device: image file\n#     size: 7 bytes, compressed to 60\n\
             #     imaged: a to b UTC\n#     SHA-256 of image:       dd (u)\n#     WARNING: HASHES DIFFER.\nee  x.img.xz\n";
    let e = entries(m);
    assert_eq!(e.len(), 2);
    assert_eq!(
        (&*e[0].name, &*e[0].disk, e[0].size, &*e[0].sha256, &*e[0].packed_sha256),
        ("sda.img.xz", "/dev/sda", 512, "bb", "cc")
    );
    assert!(e[0].clean && !e[1].clean && e[1].wwn.is_none());
    let id = |w: &[&str]| DiskId { wwn: w.iter().map(|w| w.to_string()).collect(), ..Default::default() };
    let was = |p: &str, i: DiskId, e: &Entry| is(Path::new(p), &i, &e.disk, e.wwn.as_deref());
    // Another name after a restart, and another disk under the old name.
    assert!(was("/dev/sdf", id(&["naa.2"]), &e[0]) && !was("/dev/sda", id(&["naa.3"]), &e[0]));
    assert!(
        !was("/dev/sda", id(&[]), &e[0])
            && was("/t/x.img", id(&[]), &e[1])
            && !was("/t/y.img", id(&[]), &e[1])
    );
}
