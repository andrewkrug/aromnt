//! `aromnt --mount-images`: images of disks that `--easy --image` made, and the filesystems in them.

use crate::easy::{examine, load_fuse, one, twin, Report};
use crate::resume;
use anyhow::{bail, ensure, Context, Result};
use aromnt::diskid::DiskId;
use aromnt::lvm::hex;
use aromnt::pii_report::Ids;
use aromnt::progress::{Progress, Work};
use aromnt::volumes::Source;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

/// Logs of the mounts and lists of deleted files; gone after a restart, as the mounts are.
const LOGS: &str = "/run/aromnt";

/// The images in each directory among `paths`, and the other paths as they are.
pub fn find(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = vec![];
    for p in paths {
        if !p.is_dir() {
            out.push(p.clone());
            continue;
        }
        let entries = fs::read_dir(p).with_context(|| format!("reading {}", p.display()))?;
        let mut names: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_file())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        // One that was unpacked beside the original is the same disk.
        let packed = names.clone();
        names.retain(|n| {
            n.ends_with(".img.xz") || n.ends_with(".img") && !packed.contains(&format!("{n}.xz"))
        });
        ensure!(!names.is_empty(), "no .img.xz or .img files in {}", p.display());
        out.extend(names.iter().map(|n| p.join(n)));
        let list = fs::read_to_string(p.join("MANIFEST.sha256")).unwrap_or_default();
        for e in resume::entries(&list).iter().filter(|e| !packed.contains(&e.name)) {
            eprintln!("WARNING: {} is in the manifest of {} but not there", e.name, p.display());
        }
    }
    Ok(out)
}

/// Compare each image with the manifest beside it. Several at a time, as hashing is slower
/// than most disks.
fn verify(images: &[PathBuf]) -> Result<()> {
    let mut known = vec![];
    let mut total = 0;
    for p in images {
        let dir = p.parent().context("image has no directory")?;
        let list = dir.join("MANIFEST.sha256");
        let text = fs::read_to_string(&list).with_context(|| format!("reading {}", list.display()))?;
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        // Lines of sha256sum; what the image is of is in the comments.
        let sum = text
            .lines()
            .rev()
            .find_map(|l| l.split_once("  ").filter(|x| !l.starts_with('#') && x.1 == name));
        let (sum, _) = sum.with_context(|| format!("{name} is not listed in {}", list.display()))?;
        total += fs::metadata(p)?.len();
        known.push((p, sum.to_string()));
    }
    let progress = Progress::new("checking the images".into(), Work::Hash, total, 0);
    let (next, bad) = (AtomicUsize::new(0), Mutex::new(vec![]));
    let check = |p: &Path, want: &str| -> Result<()> {
        let mut f = File::open(p)?;
        let (mut h, mut b) = (Sha256::new(), vec![0; 4 << 20]);
        loop {
            let n = f.read(&mut b)?;
            if n == 0 {
                break;
            }
            h.update(&b[..n]);
            progress.add(n as u64);
        }
        ensure!(hex(&h.finalize()) == want, "NOT the SHA-256 in the manifest");
        Ok(())
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(4);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some((p, want)) = known.get(next.fetch_add(1, Relaxed)) {
                    if let Err(e) = check(p, want) {
                        bad.lock().unwrap().push(format!("{}: {e:#}", p.display()));
                    }
                }
            });
        }
    });
    let bad = bad.into_inner().unwrap();
    ensure!(bad.is_empty(), "nothing was mounted: {}", bad.join("; "));
    Ok(())
}

pub fn run(paths: &[PathBuf], check: bool) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    ensure!(unsafe { libc::geteuid() } == 0, "--mount-images must be run as root");
    let images = find(paths)?;
    for p in &images {
        let m = fs::metadata(p).with_context(|| p.display().to_string())?;
        ensure!(m.is_file(), "{} is not an image; use --easy for disks", p.display());
    }
    load_fuse()?;
    let mut out = Report::default();
    if check {
        verify(&images)?;
        writeln!(out, "All {} images match their SHA-256 in the manifest", images.len())?;
    } else {
        writeln!(out, "The images were not checked against their manifest; --verify does that")?;
    }
    let mut groups: BTreeMap<String, Vec<Source>> = BTreeMap::new();
    let (ids, mut failed) = (Ids::new(), 0);
    for p in &images {
        match examine(p) {
            Ok((what, found)) => {
                writeln!(out, "{}: {what}", p.display())?;
                let Some((group, source)) = found else { continue };
                if let Some((first, _)) = twin(groups.get(&group), &ids, &source, &DiskId::default()) {
                    writeln!(
                        out,
                        "    WARNING: same PVID as {}, so it is of the same disk or a copy. Only the first is \
                         mounted; to see this one, give it without the other",
                        first.display()
                    )?;
                }
                groups.entry(group).or_default().push(source);
            }
            Err(e) => {
                writeln!(out, "{}: SKIPPED: {e:#}", p.display())?;
                failed += 1;
            }
        }
    }
    ensure!(!groups.is_empty(), "nothing from AIX found in the images");
    DirBuilder::new().recursive(true).mode(0o700).create(LOGS).with_context(|| format!("creating {LOGS}"))?;
    let (mut unreadable, mut browse) = (0, String::new());
    for (id, disks) in groups {
        match one(&id, disks, Path::new(LOGS), &mut out) {
            Ok(k) => {
                unreadable += k.set.volumes.iter().filter(|v| matches!(v.fs, Some(Err(_)))).count();
                let Some(at) = &k.at else { continue };
                for v in k.set.volumes.iter().filter(|v| matches!(v.fs, Some(Ok(_)))) {
                    browse += &format!("{}\n", at.join(&v.name).display());
                }
                browse += &format!("{}    whole disks, uncompressed\n", at.join("_disks").display());
                browse += &format!("{}    logical volumes\n", at.join("_raw").display());
            }
            Err(e) => {
                writeln!(out, "FAILED: {e:#}")?;
                failed += 1;
            }
        }
    }
    writeln!(out, "\nMOUNTED READ-ONLY\n{browse}Unmount with: aromnt unmount")?;
    if failed + unreadable > 0 {
        bail!(
            "{failed} images or groups could not be mounted, and {unreadable} filesystems could not be read"
        );
    }
    Ok(())
}
