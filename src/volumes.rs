//! Turn a set of disks or images into named volumes with filesystems.

use crate::deleted::{self, Deleted};
use crate::dev::{Dev, FileDev, ReadAt, Slice};
use crate::fs::Fs;
use crate::{jfs1, jfs2, lvm};
use anyhow::{ensure, Result};
use std::path::PathBuf;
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
    Other,
}

pub fn identify(dev: &Dev) -> Result<Content> {
    Ok(match lvm::read_pv(&**dev)? {
        Some(r) => Content::Pv(r),
        None if jfs2::probe(&**dev) || jfs1::probe(&**dev) => Content::Fs,
        None => Content::Other,
    })
}

impl Set {
    pub fn open(paths: &[PathBuf], opt: &Options) -> Result<Self> {
        let mut set = Self::default();
        let mut disks: Vec<(String, Dev, lvm::PvRecord)> = vec![];
        for p in paths {
            let dev: Dev = Arc::new(FileDev::open(p)?);
            let shown = p.display().to_string();
            if opt.scan {
                set.scan(&shown, &dev)?;
            } else if let Some(rec) = lvm::read_pv(&*dev)? {
                set.report.push(format!(
                    "{shown}: AIX physical volume, PVID {}, VGID {}, PV #{}, LVM version {}",
                    lvm::pvid(&rec.pvid),
                    lvm::hex(&rec.vgid),
                    rec.pv_num,
                    rec.version
                ));
                if disks.iter().any(|d| d.2.pvid == rec.pvid) {
                    set.report
                        .push(format!("  WARNING: {shown} has the same PVID as an earlier disk; ignored"));
                    continue;
                }
                disks.push((shown, dev, rec));
            } else if let Some(fs) = open_fs(&dev) {
                let stem = p.file_stem().unwrap_or_default().to_string_lossy();
                set.report.push(format!("{shown}: bare filesystem, no LVM"));
                set.add(stem.trim_start_matches('.').to_string(), dev, Some(fs), vec![]);
            } else {
                set.report.push(format!("{shown}: no AIX LVM record or JFS/JFS2 superblock (try --scan)"));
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
                        set.scan(&d.0, &d.1)?;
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

    /// Look for primary/secondary superblock pairs anywhere on the disk.
    fn scan(&mut self, shown: &str, dev: &Dev) -> Result<()> {
        const CHUNK: u64 = 4 << 20;
        self.report.push(format!("{shown}: scanning {} MiB for filesystems", dev.size() >> 20));
        // (magic offset, backup offset)
        const JFS2: (u64, u64) = (0x8000, 0xF000);
        const JFS1: (u64, u64) = (0x1000, 0x1F000);
        let (mut pos, mut bad) = (0, 0u64);
        while pos < dev.size() {
            let len = CHUNK.min(dev.size() - pos);
            let buf = match dev.read_vec(pos, len as usize) {
                Ok(b) => b,
                Err(_) => {
                    bad += len;
                    pos += len;
                    continue;
                }
            };
            for (i, s) in buf.as_chunks::<512>().0.iter().enumerate() {
                let (primary, backup) = match &s[..4] {
                    b"J2FS" => JFS2,
                    [0x43, 0x21, 0x87, 0x65] | [0x65, 0x87, 0x21, 0x43] => JFS1,
                    _ => continue,
                };
                let at = pos + i as u64 * 512;
                let Some(start) = at.checked_sub(primary) else { continue };
                if !dev.read_vec(start + backup, 4).is_ok_and(|b| b == s[..4]) {
                    continue;
                }
                let part: Dev = Arc::new(Slice { inner: dev.clone(), start, len: dev.size() - start });
                let Some(Ok(fs)) = open_fs(&part) else {
                    self.report.push(format!("  superblock at {at:#x}, but no usable filesystem there"));
                    continue;
                };
                let len = fs.size().min(dev.size() - start);
                let part: Dev = Arc::new(Slice { inner: dev.clone(), start, len });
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
            pos += len;
        }
        if bad > 0 {
            self.report.push(format!("  WARNING: {bad} bytes were in unreadable chunks and not scanned"));
        }
        Ok(())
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
