//! Turn a set of disks or images into named volumes with filesystems.

use crate::deleted::{self, Deleted};
use crate::dev::{Dev, ReadAt, Slice};
use crate::fs::Fs;
use crate::progress::{Progress, Work};
use crate::xz;
use crate::{jfs1, jfs2, lvm};
use anyhow::{ensure, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct Volume {
    pub name: String,
    pub dev: Dev,
    /// None: no JFS/JFS2 superblock. Err: there is one, but it cannot be read.
    pub fs: Option<Result<Arc<dyn Fs>>>,
    pub notes: Vec<String>,
    /// Filled by `find_deleted`.
    pub deleted: Vec<Deleted>,
}

#[derive(Default)]
pub struct Options {
    /// Use only this mirror copy (0-based).
    pub mirror: Option<usize>,
    /// Search whole disks for filesystems, ignoring LVM.
    pub scan: bool,
}

#[derive(Default)]
pub struct Set {
    pub volumes: Vec<Volume>,
    /// Images of whole disks, by name: unlike disks, compressed ones cannot be read without this.
    pub images: Vec<(String, Dev)>,
    /// Report lines describing disks and volume groups.
    pub report: Vec<String>,
}

fn open_fs(dev: &Dev) -> Option<Result<Arc<dyn Fs>>> {
    if jfs2::probe(&**dev) {
        Some(jfs2::Jfs2::open(dev.clone()).map(|f| Arc::new(f) as Arc<dyn Fs>))
    } else if jfs1::probe(&**dev) {
        Some(jfs1::Jfs1::open(dev.clone()).map(|f| Arc::new(f) as Arc<dyn Fs>))
    } else {
        None
    }
}

pub enum Content {
    /// A disk of a volume group.
    Pv(lvm::PvRecord),
    /// A JFS or JFS2 filesystem without LVM.
    Fs,
    /// Filesystems found by searching, at these byte offsets.
    Found(Vec<u64>),
    Other,
}

fn identify(dev: &Dev) -> Result<Content> {
    Ok(match lvm::read_pv(&**dev)? {
        Some(r) => Content::Pv(r),
        None if jfs2::probe(&**dev) || jfs1::probe(&**dev) => Content::Fs,
        None => Content::Other,
    })
}

/// A disk or image, and what is on it.
pub struct Source {
    pub path: PathBuf,
    /// Starts at the AIX disk, which may be some way into the device.
    pub dev: Dev,
    pub offset: u64,
    /// All of the device.
    whole: Dev,
    pub content: Content,
    notes: Vec<String>,
}

impl Source {
    pub fn new(path: PathBuf, dev: Dev, content: Content) -> Self {
        Self { path, whole: dev.clone(), dev, offset: 0, content, notes: vec![] }
    }

    /// Looks at the start of the device, and if nothing from AIX is there, searches it.
    pub fn open(path: &Path, opt: &Options) -> Result<Self> {
        let dev = xz::open(path)?;
        let mut s = Self::new(path.into(), dev, Content::Other);
        if !opt.scan {
            s.content = identify(&s.dev)?;
        }
        if matches!(s.content, Content::Other) {
            let hits = search(&s.dev, &path.display().to_string(), !opt.scan);
            s.notes = hits.notes;
            if let Some((at, rec)) = hits.pv {
                s.notes.push(format!(
                    "  AIX physical volume found at byte offset {at:#x}; search stopped there"
                ));
                if !hits.fs.is_empty() {
                    s.notes.push(format!(
                        "  WARNING: {} filesystems before that offset are not shown; use --scan for them",
                        hits.fs.len()
                    ));
                }
                s.dev = Arc::new(Slice { inner: s.dev.clone(), start: at, len: s.dev.size() - at });
                s.offset = at;
                s.content = Content::Pv(rec);
            } else if !hits.fs.is_empty() {
                s.content = Content::Found(hits.fs);
            }
        }
        Ok(s)
    }
}

#[derive(Default)]
struct Hits {
    pv: Option<(u64, lvm::PvRecord)>,
    fs: Vec<u64>,
    notes: Vec<String>,
}

/// Read a device from the start, looking for signatures at every sector: AIX LVM labels
/// (if `want_pv`; the first good one ends the search) and pairs of JFS/JFS2 superblocks.
fn search(dev: &Dev, shown: &str, want_pv: bool) -> Hits {
    const CHUNK: u64 = 4 << 20;
    // (magic offset, backup offset)
    const JFS2: (u64, u64) = (0x8000, 0xF000);
    const JFS1: (u64, u64) = (0x1000, 0x1F000);
    let mut hits = Hits::default();
    hits.notes.push(format!("{shown}: searched {} MiB for AIX signatures", dev.size() >> 20));
    let (mut pos, mut bad, mut labels) = (0, 0u64, 0);
    let progress = Progress::new(format!("searching {shown}"), Work::Hash, dev.size(), 0);
    while pos < dev.size() {
        let len = CHUNK.min(dev.size() - pos);
        progress.add(len);
        let buf = match dev.read_vec(pos, len as usize) {
            Ok(b) => b,
            Err(_) => {
                bad += len;
                pos += len;
                continue;
            }
        };
        for (i, s) in buf.as_chunks::<512>().0.iter().enumerate() {
            let at = pos + i as u64 * 512;
            let (primary, backup) = match &s[..4] {
                b"_LVM" if want_pv => {
                    if let Some(pv) = lvm::pv_around(dev, at) {
                        hits.pv = Some(pv);
                        return hits;
                    }
                    labels += 1;
                    continue;
                }
                b"J2FS" => JFS2,
                [0x43, 0x21, 0x87, 0x65] | [0x65, 0x87, 0x21, 0x43] => JFS1,
                _ => continue,
            };
            let Some(start) = at.checked_sub(primary) else { continue };
            if !dev.read_vec(start + backup, 4).is_ok_and(|b| b == s[..4]) {
                continue;
            }
            let part: Dev = Arc::new(Slice { inner: dev.clone(), start, len: dev.size() - start });
            if matches!(open_fs(&part), Some(Ok(_))) {
                hits.fs.push(start);
            } else {
                hits.notes.push(format!("  superblock at {at:#x}, but no usable filesystem there"));
            }
        }
        pos += len;
    }
    if labels > 0 {
        hits.notes
            .push(format!("  WARNING: {labels} AIX LVM labels ignored: nothing else of a disk around them"));
    }
    if bad > 0 {
        hits.notes.push(format!("  WARNING: {bad} bytes were in unreadable chunks and not searched"));
    }
    hits
}

impl Set {
    pub fn open(paths: &[PathBuf], opt: &Options) -> Result<Self> {
        let sources = paths.iter().map(|p| Source::open(p, opt)).collect::<Result<_>>()?;
        Self::from_sources(sources, opt)
    }

    pub fn from_sources(sources: Vec<Source>, opt: &Options) -> Result<Self> {
        let mut set = Self::default();
        let mut disks: Vec<(String, Dev, lvm::PvRecord)> = vec![];
        for Source { path, dev, content, notes, whole, .. } in sources {
            let shown = path.display().to_string();
            if path.is_file() {
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let stem = name.trim_end_matches(".xz").trim_end_matches(".img");
                let free = |n: &String| !set.images.iter().any(|i| i.0 == *n);
                let mut names = (1..).map(|n| match n {
                    1 => format!("{stem}.img"),
                    n => format!("{stem}-{n}.img"),
                });
                let name = names.find(free).expect("endless");
                set.images.push((name, whole));
            }
            set.report.extend(notes);
            match content {
                Content::Pv(rec) => {
                    set.report.push(format!(
                        "{shown}: AIX physical volume, PVID {}, VGID {}, PV #{}, LVM version {}",
                        lvm::pvid(&rec.pvid),
                        lvm::hex(&rec.vgid),
                        rec.pv_num,
                        rec.version
                    ));
                    if disks.iter().any(|d| d.2.pvid == rec.pvid) {
                        set.report.push(format!(
                            "  WARNING: {shown} has the same PVID as an earlier disk; ignored"
                        ));
                        continue;
                    }
                    disks.push((shown, dev, rec));
                }
                Content::Fs => {
                    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                    set.report.push(format!("{shown}: bare filesystem, no LVM"));
                    let fs = open_fs(&dev);
                    set.add(stem.trim_start_matches('.').to_string(), dev, fs, vec![]);
                }
                Content::Found(at) => set.add_found(&dev, &at),
                Content::Other => set.report.push(format!("{shown}: nothing from AIX found")),
            }
        }

        let mut vgids: Vec<[u8; 16]> = disks.iter().map(|d| d.2.vgid).collect();
        vgids.sort();
        vgids.dedup();
        for id in vgids {
            let members: Vec<_> = disks.iter().filter(|d| d.2.vgid == id).collect();
            let recs: Vec<_> = members.iter().map(|d| (&d.2, &*d.1 as &dyn ReadAt)).collect();
            match lvm::read_vg(&recs) {
                Ok(vg) => set.add_vg(&vg, &members, opt)?,
                Err(e) => {
                    set.report.push(format!("VG {}: cannot read the descriptor area: {e:#}", lvm::hex(&id)));
                    set.report.push("  falling back to scanning for filesystems".into());
                    for d in &members {
                        let hits = search(&d.1, &d.0, false);
                        set.report.extend(hits.notes);
                        set.add_found(&d.1, &hits.fs);
                    }
                }
            }
        }
        Ok(set)
    }

    fn add_vg(
        &mut self,
        vg: &lvm::Vg,
        members: &[&(String, Dev, lvm::PvRecord)],
        opt: &Options,
    ) -> Result<()> {
        self.report.push(format!(
            "VG {}: {}PP size {} MiB, {} PVs, {} LVs",
            lvm::hex(&vg.vgid),
            if vg.big { "big, " } else { "" },
            vg.pp_size >> 20,
            vg.pvs.len(),
            vg.lvs.len()
        ));
        let mut disks = vec![];
        for pv in &vg.pvs {
            let d = members.iter().find(|m| m.2.pvid == pv.pvid);
            self.report.push(format!(
                "  PV #{} {} ({} PPs): {}",
                pv.num,
                lvm::pvid(&pv.pvid),
                pv.pp_count,
                d.map_or("MISSING, not among the supplied disks", |d| &d.0)
            ));
            disks.push(d.map(|d| d.1.clone()));
        }
        self.report.extend(vg.notes.iter().map(|n| format!("  WARNING: {n}")));
        for lv in &vg.lvs {
            let mut notes = vec![];
            match lvm::LvDev::new(vg, lv, disks.clone(), opt.mirror) {
                Ok(d) => {
                    let miss = d.missing();
                    if miss > 0 {
                        notes.push(format!(
                            "{miss} of {} logical partitions are on missing disks",
                            lv.lps.len()
                        ));
                    }
                    let dev: Dev = Arc::new(d);
                    let fs = open_fs(&dev);
                    if fs.is_none() && matches!(lvm::read_pv(&*dev), Ok(Some(_))) {
                        notes.push(format!(
                            "holds a whole AIX disk, as a VIOS does for its clients: mount this, then \
                             run aromnt on _raw/{}.img",
                            lv.name
                        ));
                    }
                    self.add(lv.name.clone(), dev, fs, notes);
                }
                Err(e) => self.report.push(format!("  WARNING: LV {} skipped: {e:#}", lv.name)),
            }
        }
        Ok(())
    }

    fn add(&mut self, name: String, dev: Dev, fs: Option<Result<Arc<dyn Fs>>>, notes: Vec<String>) {
        let mut unique = name.clone();
        let mut n = 2;
        while self.volumes.iter().any(|v| v.name == unique) {
            unique = format!("{name}~{n}");
            n += 1;
        }
        self.volumes.push(Volume { name: unique, dev, fs, notes, deleted: vec![] });
    }

    fn add_found(&mut self, dev: &Dev, offsets: &[u64]) {
        for &start in offsets {
            let part = |len| -> Dev { Arc::new(Slice { inner: dev.clone(), start, len }) };
            let rest = dev.size() - start;
            let Some(Ok(fs)) = open_fs(&part(rest)) else { continue };
            let part = part(fs.size().min(rest));
            let fs = open_fs(&part);
            self.report.push(format!("  filesystem at byte offset {start:#x}"));
            self.add(
                format!("scan_{start:x}"),
                part,
                fs,
                vec!["found by scanning: assumes the LV is contiguous on this disk; files in \
                      a relocated part would read as WRONG DATA, not as errors"
                    .into()],
            );
        }
    }

    /// Search every readable filesystem for deleted files.
    pub fn find_deleted(&mut self) {
        for v in &mut self.volumes {
            let Some(Ok(fs)) = &v.fs else { continue };
            match deleted::find(&**fs) {
                Ok(f) => {
                    v.notes.push(format!("{} deleted inodes found", f.files.len()));
                    v.notes.extend(f.notes);
                    v.deleted = f.files;
                }
                Err(e) => v.notes.push(format!("search for deleted files failed: {e:#}")),
            }
        }
    }

    pub fn get(&self, name: &str) -> Result<&Volume> {
        let v = self.volumes.iter().find(|v| v.name == name);
        ensure!(v.is_some(), "no volume named {name:?}; run `aromnt info`");
        Ok(v.unwrap())
    }
}
