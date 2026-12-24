//! `aromnt --easy`: find AIX disks, protect them, report, and leave them mounted.

use crate::images;
use crate::resume::{self, Plan, Run, STATE};
use crate::{print_deleted, print_info, upload};
use anyhow::{bail, ensure, Context, Result};
#[cfg(test)]
use aromnt::dev::FileDev;
use aromnt::diskid::DiskId;
use aromnt::fusefs;
use aromnt::hunt;
use aromnt::image;
use aromnt::jfs2;
use aromnt::journal::Journal;
use aromnt::lvm::hex;
use aromnt::package::{self, Item};
use aromnt::pii::{self, Target};
use aromnt::pii_report::{self, About, Ids};
use aromnt::pii_values::{self, Show};
use aromnt::progress::{announce, gib, log_to, plan as plan_work, plan_untimed, say, Work};
use aromnt::raw;
use aromnt::volumes::{Content, Options, Set, Source};
use aromnt::xz;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ROOT: &str = "/mnt";

/// Prints to the terminal and to report.txt, or keeps what is for the latter until that is known.
#[derive(Default)]
pub struct Report {
    file: Option<File>,
    held: Vec<u8>,
}

impl Report {
    fn save_to(&mut self, p: &Path) -> Result<()> {
        let mut f = File::create(p).with_context(|| format!("creating {}", p.display()))?;
        f.write_all(&std::mem::take(&mut self.held))?;
        self.file = Some(f);
        Ok(())
    }
}

impl Write for Report {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match &mut self.file {
            Some(f) => f.write_all(b)?,
            None => self.held.extend(b),
        }
        // A closed terminal must not stop the run.
        let _ = std::io::stdout().write_all(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stdout().flush();
        self.file.as_mut().map_or(Ok(()), |f| f.flush())
    }
}

pub struct Choices {
    /// Each run makes its own directory in here.
    pub output: PathBuf,
    pub images: Option<PathBuf>,
    pub pii: bool,
    /// Also write down what was matched.
    pub values: Option<Show>,
    pub hunt: bool,
    pub raw: bool,
    pub package: bool,
    /// Do not go on with an earlier run.
    pub fresh: bool,
}

/// A volume group or bare filesystem that has been reported on.
pub struct Kept {
    pub name: String,
    id: String,
    pub set: Set,
    pub at: Option<PathBuf>,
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
    let mut out = Report::default();
    writeln!(out, "DISKS")?;

    let disks = if sources.is_empty() { attached_disks()? } else { images::find(sources)? };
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
                    match twin(groups.get(&group), &ids, &source, &id) {
                        Some((first, true)) => {
                            writeln!(
                                out,
                                "    another path to {}, by WWN: used once, imaged once",
                                first.display()
                            )?;
                            // Keep a record of every path.
                            let known = ids.get_mut(&first).context("disk without an identity")?;
                            for l in id.lun {
                                if !known.lun.contains(&l) {
                                    known.lun.push(l);
                                }
                            }
                            continue;
                        }
                        Some((first, false)) => writeln!(
                            out,
                            "    WARNING: same PVID as {}, but not known to be the same disk. It may be a copy or \
                             snapshot, or another path. Only the first is mounted; --image copies both",
                            first.display()
                        )?,
                        None => {}
                    }
                    ids.insert(d, id);
                    groups.entry(group).or_default().push(source);
                }
            }
            Err(e) => writeln!(out, "{}: SKIPPED: {e:#}", d.display())?,
        }
    }
    ensure!(!groups.is_empty(), "no usable AIX disks found");
    let cfg = pii::Config::from_env(PathBuf::new());
    let (programs, settings) = pii::programs(&cfg);
    let run = Run::find(&want.output, &run_key(&groups, &ids, &want, &settings), &now, want.fresh)?;
    let dir = run.dir.clone();
    if let Some(done) = &run.done {
        return show_finished(&run, done, groups, &want, &ids, cfg, &mut out);
    }
    let started = run.starts[0].clone();
    out.save_to(&dir.join("report.txt"))?;
    let log = OpenOptions::new().append(true).create(true).mode(0o600).open(dir.join("run.log"))?;
    log_to(Some(log));
    writeln!(out, "\naromnt {} report, started {started} UTC", env!("CARGO_PKG_VERSION"))?;
    if run.resumed() {
        writeln!(out, "Stopped and continued: {} UTC", run.starts[1..].join(", "))?;
        say(&format!("going on with the run in {}", dir.display()));
    }
    let plan = match &want.images {
        Some(d) => plan_images(groups.values().flatten(), d, &ids, &mut out)?,
        None => vec![],
    };
    let archive = suffixed(&dir, ".tar.xz");
    if want.package && !run.resumed() {
        ensure!(fs::symlink_metadata(&archive).is_err(), "{} already exists", archive.display());
    }

    let (mut kept, mut problems) = (vec![], vec![]);
    for (id, disks) in groups {
        match one(&id, disks, &dir, &mut out) {
            Ok(k) => kept.push(k),
            Err(e) => {
                writeln!(out, "FAILED: {e:#}")?;
                problems.push("a volume group or filesystem could not be processed".to_string());
            }
        }
    }
    let volumes = || kept.iter().flat_map(|k| &k.set.volumes);
    let (bad, good) = (
        volumes().filter(|v| matches!(v.fs, Some(Err(_)))).count(),
        volumes().filter(|v| matches!(v.fs, Some(Ok(_)))).count(),
    );
    if bad > 0 {
        writeln!(
            out,
            "\nWARNING: {bad} OF {} FILESYSTEMS COULD NOT BE READ. Their files, deleted files and logs were NOT \
             searched, so nothing below shows that they are clean",
            bad + good
        )?;
        problems.push(format!("{bad} of {} filesystems could not be read", bad + good));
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
        say("the mounts can be used while the rest runs");
    }

    let targets: Vec<Target> = kept
        .iter()
        .map(|k| Target { name: k.name.clone(), vgid: k.id.clone(), set: &k.set, mount: k.at.clone() })
        .collect();
    let cfg = pii::Config { tmp: dir.join("pii/tmp"), ..cfg };
    let search_raw = want.raw && (want.pii || want.hunt);
    if search_raw {
        plan_work(Work::Raw, raw::amount(&targets));
    }
    if want.pii {
        plan_work(Work::Files, pii::amount(&targets));
        programs.iter().for_each(|p| plan_untimed(p));
    }
    announce();
    let raw = if search_raw {
        raw::scan(&targets, cfg.jobs, want.pii, want.hunt, &run.journal("raw")?)
    } else {
        raw::Outcome {
            notes: vec!["volumes without a filesystem, and free space: NOT SEARCHED (--no-raw)".into()],
            ..Default::default()
        }
    };
    writeln!(out, "\nSIGNS OF INTRUSION, TAMPERING OR COVER-UP")?;
    if want.hunt {
        let p = dir.join("signs");
        empty_dir(&p)?;
        let mut found = hunt::hunt(&targets);
        found.add_raw(&raw);
        hunt::write(&p, &found, &targets, &ids, &started)?;
        hunt::summary(&found, &mut out)?;
        writeln!(out, "Details and timeline: {}", p.display())?;
    } else {
        writeln!(out, "not looked for (--no-hunt)")?;
    }
    let mut restricted = 0;
    if want.pii {
        let p = dir.join("pii");
        empty_dir(&p)?;
        let mut found = pii::scan(&targets, &cfg, &run.journal("pii")?);
        found.add_raw(&raw);
        let _ = fs::remove_dir_all(p.join("tmp"));
        let about = About { ids: &ids, targets: &targets, time: &started };
        pii_report::write(&p, &found, &about)?;
        let mut f = std::io::BufWriter::new(File::create(p.join("raw_matches.tsv"))?);
        raw::write_places(&raw, &ids, &mut f)?;
        f.flush()?;
        writeln!(out, "\nPERSONAL DATA, SECRETS AND MALWARE")?;
        pii_report::summary(&found, &about, &mut out)?;
        writeln!(out, "Details: {}", p.display())?;
        restricted = pii_report::unique(&found.restricted);
        if let Some(show) = want.values {
            values(&dir, show, &found, &raw, &targets, &ids, &cfg, &mut out)?;
        }
    } else {
        writeln!(out, "\nPERSONAL DATA, SECRETS AND MALWARE\nnot searched (--no-pii)")?;
    }

    let mut images = vec![];
    if let (true, Some(d)) = (restricted > 0, &want.images) {
        let why = "Files on the CSAM hash list were found on these disks. Do not copy or send the images.\n\
                   Go through your legal reporting process.\n";
        fs::write(d.join(upload::DO_NOT_SEND), why)?;
    }
    if !plan.is_empty() {
        writeln!(out, "\nIMAGES")?;
    }
    for (disk, to, how) in &plan {
        let made = match how {
            Plan::Keep(e) => {
                writeln!(
                    out,
                    "{}: {} has it already, taken {}. Not copied or hashed again; samples are the same",
                    disk.display(),
                    to.display(),
                    e.taken
                )?;
                Ok(Image {
                    disk: disk.clone(),
                    path: to.clone(),
                    sha256: e.sha256.clone(),
                    packed_sha256: e.packed_sha256.clone(),
                    clean: e.clean,
                })
            }
            Plan::Copy(_) => image_one(disk, to, &ids[disk], &mut out),
        };
        match made {
            Ok(i) => {
                if !i.clean {
                    problems.push("an image has unreadable areas or hashes that differ".into());
                }
                images.push(i);
            }
            Err(e) => {
                writeln!(out, "FAILED: {}: {e:#}", disk.display())?;
                problems.push("an image could not be made".into());
            }
        }
    }

    if restricted > 0 {
        writeln!(
            out,
            "\nNO ARCHIVE WAS MADE: {restricted} files are on the CSAM hash list. Do not copy or send this \
             evidence. Go through your legal reporting process."
        )?;
        problems.push("files matched the CSAM hash list".into());
    } else if want.package {
        // The report and the log must be complete before they are packed.
        say("the searches and images are done; compressing the results");
        log_to(None);
        writeln!(
            out,
            "\nProblems: {}",
            if problems.is_empty() { "none".into() } else { problems.join("; ") }
        )?;
        match pack(&dir, &archive, &ids, &targets, &images, &started, run.resumed()) {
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
                if !images.is_empty() {
                    writeln!(o, "Hand over with it:")?;
                    for i in &images {
                        writeln!(o, "    {}", i.path.display())?;
                    }
                    writeln!(o, "    {}", manifest(&images[0].path).display())?;
                }
            }
            Err(e) => {
                writeln!(out, "FAILED: archive: {e:#}")?;
                problems.push("the archive could not be made".into());
            }
        }
    }
    log_to(None);
    run.ended()?;
    ensure!(
        problems.is_empty(),
        "{}\nThe same command tries again what failed, and keeps the rest",
        problems.join("; ")
    );
    run.finish(&utc_now())
}

/// Write what the PII scan matched to a file beside the report.
#[allow(clippy::too_many_arguments)]
fn values(
    dir: &Path,
    show: Show,
    found: &pii::Outcome,
    raw: &raw::Outcome,
    targets: &[Target],
    ids: &Ids,
    cfg: &pii::Config,
    out: &mut Report,
) -> Result<()> {
    let to = pii_values::path(dir, show);
    say("reading the matched values again, to write them down");
    let n = pii_values::write(&to, found, raw, targets, ids, cfg.jobs, &cfg.tmp, show)?;
    let _ = fs::remove_dir_all(&cfg.tmp);
    writeln!(
        out,
        "Values, {}: {} in {}",
        if show == Show::Full { "IN FULL" } else { "masked" },
        n.values,
        to.display()
    )?;
    if n.left_out + n.failed > 0 {
        writeln!(
            out,
            "    {} more matches are not listed, and {} places could not be read again",
            n.left_out, n.failed
        )?;
    }
    writeln!(out, "    That file is not in the archive. Those of ClamAV, YARA and TruffleHog are not in it")?;
    Ok(())
}

/// What makes two runs the same: a change in any of this starts a new report.
/// Not the values: they can be added to a finished one.
fn run_key(groups: &BTreeMap<String, Vec<Source>>, ids: &Ids, want: &Choices, settings: &str) -> Value {
    let disk = |s: &Source| {
        let id = &ids[&s.path];
        let name = if id.wwn.is_empty() { s.path.display().to_string() } else { id.wwns() };
        let pvid = match &s.content {
            Content::Pv(r) => hex(&r.pvid),
            _ => String::new(),
        };
        json!([name, pvid, s.offset, s.dev.size()])
    };
    let groups: Vec<Value> =
        groups.iter().map(|(g, d)| json!([g, d.iter().map(disk).collect::<Vec<_>>()])).collect();
    json!([
        env!("CARGO_PKG_VERSION"),
        groups,
        [want.pii, want.hunt, want.raw, want.package],
        want.images.as_ref().map(|p| std::path::absolute(p).unwrap_or(p.clone()).display().to_string()),
        settings
    ])
}

/// Everything was done before: only make sure that the disks are mounted.
fn show_finished(
    run: &Run,
    done: &str,
    groups: BTreeMap<String, Vec<Source>>,
    want: &Choices,
    ids: &Ids,
    cfg: pii::Config,
    out: &mut Report,
) -> Result<()> {
    let add = want.values.filter(|s| !pii_values::path(&run.dir, *s).exists());
    let scratch = run.dir.join(STATE).join("mounts");
    empty_dir(&scratch)?;
    let (mut failed, mut kept) = (0, vec![]);
    for (id, disks) in groups {
        match mounted_at(&source_name(&id, &disks))? {
            Some(at) if add.is_none() => writeln!(out, "still mounted on {}", at.display())?,
            _ => match one(&id, disks, &scratch, out) {
                Ok(k) => kept.push(k),
                Err(e) => {
                    writeln!(out, "FAILED: {e:#}")?;
                    failed += 1;
                }
            },
        }
    }
    if let (Some(show), 0) = (add, failed) {
        let targets: Vec<Target> = kept
            .iter()
            .map(|k| Target { name: k.name.clone(), vgid: k.id.clone(), set: &k.set, mount: k.at.clone() })
            .collect();
        let cfg = pii::Config { tmp: scratch.join("tmp"), ..cfg };
        // Both only read what they found before.
        let raw = if want.raw {
            raw::scan(&targets, cfg.jobs, true, want.hunt, &run.journal("raw")?)
        } else {
            raw::Outcome::default()
        };
        let found = pii::scan_files(&targets, &cfg, &run.journal("pii")?);
        writeln!(out)?;
        values(&run.dir, show, &found, &raw, &targets, ids, &cfg, out)?;
    }
    writeln!(
        out,
        "\nNOTHING LEFT TO DO: this was finished at {done} UTC. The report is in {}",
        run.dir.display()
    )?;
    writeln!(out, "To search again and make a new report, add --fresh")?;
    ensure!(failed == 0, "{failed} volume groups or filesystems could not be mounted");
    Ok(())
}

/// Empty it if an earlier part of the same run left something there.
fn empty_dir(p: &Path) -> Result<()> {
    if p.exists() {
        fs::remove_dir_all(p).with_context(|| format!("emptying {}", p.display()))?;
    }
    fs::create_dir(p).with_context(|| format!("creating {}", p.display()))
}

/// Everything in the report directory, the manifest of the images, and a guide to it all.
fn pack(
    dir: &Path,
    to: &Path,
    ids: &Ids,
    targets: &[Target],
    images: &[Image],
    now: &str,
    again: bool,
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
            if p == dir.join(STATE) {
                continue;
            }
            if e.file_type()?.is_dir() {
                dirs.push(p);
            } else if p != guide {
                let rel = p.strip_prefix(dir)?.to_string_lossy().into_owned();
                items.push(Item { from: p, to: format!("report/{rel}"), sha256: None });
            }
        }
    }
    // Not the images: they are compressed already, and a second copy would need as much space again.
    if let Some(i) = images.first() {
        items.push(Item { from: manifest(&i.path), to: "images/MANIFEST.sha256".into(), sha256: None });
    }
    let top = dir.file_name().context("report directory has no name")?.to_string_lossy().into_owned();
    package::create(to, &top, &items, again)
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
        s += "None were taken. Work from the report, and ask for images if you need file contents.\n";
    } else {
        s += "| Image | Disk | WWN | LUN | SHA-256 of the disk | SHA-256 of the .xz file | Complete |\n|---|---|---|---|---|---|---|\n";
        for i in images {
            let d = &ids[&i.disk];
            s += &format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                c(&i.path.file_name().unwrap_or_default().to_string_lossy()),
                c(&i.disk.display().to_string()),
                c(&d.wwns()),
                c(&d.luns()),
                i.sha256,
                i.packed_sha256,
                if i.clean { "yes" } else { "NO, see images/MANIFEST.sha256" }
            );
        }
    }
    s
}

/// Choose a file for each disk, and find what earlier runs have done.
fn plan_images<'a>(
    disks: impl Iterator<Item = &'a Source>,
    dir: &Path,
    ids: &Ids,
    out: &mut Report,
) -> Result<Vec<(PathBuf, PathBuf, Plan)>> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let dir = dir.canonicalize()?;
    let (mut plan, mut need, mut lines) = (vec![], 0, String::new());
    let mut taken = BTreeSet::new();
    for s in disks {
        let size = s.offset + s.dev.size();
        let (to, how) = resume::place(&dir, &manifest(&dir.join("x")), &s.path, &ids[&s.path], size, &taken)?;
        lines += &format!("\n    {}: {} to {}", s.path.display(), gib(size), to.display());
        match &how {
            Plan::Keep(_) => lines += ", which is there already",
            Plan::Copy(done) => {
                if *done > 0 {
                    lines += &format!(", of which {} is there already", gib(*done));
                }
                need += size - done;
                let hashed = aromnt::journal::look(&suffixed(&to, ".resume")).contains_key("before");
                plan_work(Work::Hash, if hashed { size } else { size * 2 });
                plan_work(Work::Copy, size - done);
                plan_work(Work::Verify, done + if *done < size { size } else { 0 });
            }
        }
        taken.insert(to.clone());
        plan.push((s.path.clone(), to, how));
    }
    let free = fusefs::free_space(&dir)?;
    writeln!(
        out,
        "\nTO IMAGE: {} before compression; {} has {} free{lines}",
        gib(need),
        dir.display(),
        gib(free)
    )?;
    if free < need {
        writeln!(
            out,
            "    WARNING: how far the data compresses is not known until it is done, so space may run out.\n    \
             To image fewer disks, name them after --easy"
        )?;
    }
    Ok(plan)
}

pub fn suffixed(p: &Path, s: &str) -> PathBuf {
    let mut n = p.as_os_str().to_owned();
    n.push(s);
    n.into()
}

struct Image {
    disk: PathBuf,
    path: PathBuf,
    sha256: String,
    packed_sha256: String,
    /// Everything was read, and the disk had the same hash before, during and after.
    clean: bool,
}

fn image_one(disk: &Path, to: &Path, id: &DiskId, out: &mut Report) -> Result<Image> {
    let (partial, notes) = (suffixed(to, ".partial"), suffixed(to, ".resume"));
    // The whole device, even if the AIX disk starts part of the way in.
    let dev = xz::open(disk)?;
    let old = Journal::open(&notes)?;
    let mut begun: Vec<String> =
        old.get("begun").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    // Made by a version that kept no notes.
    let unknown = old.is_empty() && partial.exists();
    begun.push(utc_now());
    old.put("disk", resume::describe(disk, id, dev.size()));
    old.put("begun", json!(begun));
    let before = match old.get("before").and_then(|v| Some((v[0].as_str()?.to_string(), v[1].as_bool()?))) {
        Some(b) => b,
        None => {
            let h = image::hash(disk, "hashing before imaging:")?;
            let b = (h.sha256, h.bad.is_empty());
            old.put("before", json!(b));
            b
        }
    };
    old.sync()?;
    let c = image::copy(&*dev, &partial, &disk.display().to_string())?;
    let after = image::hash(disk, "hashing after imaging:")?;
    let same = before.0 == c.sha256 && after.sha256 == c.sha256;
    let name = to.file_name().context("image has no name")?.to_string_lossy();

    let mut info = format!("{name}: all of {}\n", disk.display());
    for l in id.lines() {
        info += &format!("    {l}\n");
    }
    info += &format!("    size: {} bytes, compressed to {}\n", dev.size(), c.packed);
    info += &format!("    imaged: {} to {} UTC\n", begun[0], utc_now());
    if begun.len() > 1 {
        info += &format!("    stopped, and continued at: {} UTC\n", begun[1..].join(", "));
    }
    if unknown {
        info +=
            "    An earlier version of aromnt began this image. Its hash from before that is not known;\n";
        info += "    the one below is from before this version went on with it\n";
    }
    info += &format!("    SHA-256 of disk before: {}\n", before.0);
    info += &format!("    SHA-256 of image:       {} (uncompressed; unpacked again and checked)\n", c.sha256);
    info += &format!("    SHA-256 of disk after:  {}\n", after.sha256);
    info += if same {
        "    MATCH: all three are the same\n"
    } else {
        "    WARNING: HASHES DIFFER. The disk changed or did not read the same way each time.\n"
    };
    if !c.bad.is_empty() {
        info += &format!(
            "    WARNING: {} bytes could not be read and are zeros in the image. Byte offset and length:\n",
            c.bad.iter().map(|b| b.1).sum::<u64>()
        );
        info.extend(c.bad.iter().map(|(o, l)| format!("        {o} {l}\n")));
    }
    out.write_all(info.as_bytes())?;
    // sha256sum -c checks the files and passes over the comments.
    let comments: String = info.lines().map(|l| format!("# {l}\n")).collect();
    let list = manifest(to);
    // It is there if this was stopped at the very end.
    if !resume::listed(&list, &name) {
        let mut f = OpenOptions::new().append(true).create(true).mode(0o600).open(&list)?;
        f.write_all(format!("{comments}{}  {name}\n", c.packed_sha256).as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&partial, to)?;
    let _ = fs::remove_file(&notes);
    Ok(Image {
        disk: disk.into(),
        path: to.into(),
        sha256: c.sha256,
        packed_sha256: c.packed_sha256,
        clean: same && c.bad.is_empty() && before.1 && after.bad.is_empty(),
    })
}

/// One for all images in the directory; later runs add to it.
fn manifest(image: &Path) -> PathBuf {
    image.with_file_name("MANIFEST.sha256")
}

/// What a mount is called in /proc/mounts, to find it again. Images have another name than the
/// disks they are of, so that both can be mounted and neither is taken for the other.
fn source_name(id: &str, disks: &[Source]) -> String {
    let mut files: Vec<PathBuf> =
        disks.iter().filter(|d| d.path.is_file()).filter_map(|d| d.path.canonicalize().ok()).collect();
    if files.is_empty() {
        return format!("aromnt:{id}");
    }
    files.sort();
    let mut h = Sha256::new();
    files.iter().for_each(|f| h.update([f.as_os_str().as_bytes(), b"\0"].concat()));
    format!("aromnt:{id}:images-{}", hex(&h.finalize()[..6]))
}

/// Report on and mount one volume group or bare filesystem.
pub fn one(id: &str, disks: Vec<Source>, dir: &Path, out: &mut Report) -> Result<Kept> {
    let shown: Vec<String> = disks.iter().map(|d| d.path.display().to_string()).collect();
    writeln!(out, "\n{}", shown.join(" "))?;
    let source = source_name(id, &disks);
    let mut set = Set::from_sources(disks, &Options::default())?;
    say("searching for deleted files; this reads every inode and can take a while");
    set.find_deleted();

    let existing = mounted_at(&source)?;
    let at = match &existing {
        Some(p) => p.clone(),
        None => new_mountpoint(&set, id)?,
    };
    print_info(&set, out)?;
    let name = at.file_name().context("mount point has no name")?.to_string_lossy().into_owned();
    let sub = dir.join(&name);
    let keep = |set, at| Kept { name, id: id.into(), set, at };
    empty_dir(&sub)?;
    for v in set.volumes.iter().filter(|v| matches!(v.fs, Some(Err(_))) && jfs2::probe(&*v.dev)) {
        let p = sub.join(format!("unreadable-{}.txt", v.name));
        let why = v.fs.as_ref().and_then(|f| f.as_ref().err()).map_or(String::new(), |e| format!("{e:#}"));
        let text = format!("aromnt {}: {why}\n{}", env!("CARGO_PKG_VERSION"), jfs2::diagnose(&*v.dev));
        fs::write(&p, text)?;
        writeln!(out, "{} is unreadable; its structures, to find out why: {}", v.name, p.display())?;
    }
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

/// A disk already in the group with the same PVID, and whether it is certainly the same
/// disk by another path. A SAN copy has the same PVID too, and must not be passed over.
pub fn twin(group: Option<&Vec<Source>>, ids: &Ids, s: &Source, id: &DiskId) -> Option<(PathBuf, bool)> {
    let Content::Pv(new) = &s.content else { return None };
    let same = |o: &&Source| matches!(&o.content, Content::Pv(r) if r.pvid == new.pvid);
    let one_disk = |o: &&Source| {
        o.dev.size() == s.dev.size()
            && ids.get(&o.path).is_some_and(|k| k.wwn.iter().any(|w| id.wwn.contains(w)))
    };
    let all: Vec<&Source> = group?.iter().filter(same).collect();
    let first = all.first()?;
    Some(all.iter().find(|o| one_disk(o)).map_or((first.path.clone(), false), |o| (o.path.clone(), true)))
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
pub fn examine(p: &Path) -> Result<(String, Option<(String, Source)>)> {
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

pub fn load_fuse() -> Result<()> {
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

#[test]
fn paths_and_copies() {
    // The least that is taken for an AIX disk is made by the image tests; here only identity matters.
    let pv = |path: &str, pvid: u8, size: u64| -> Source {
        let inner: aromnt::dev::Dev =
            std::sync::Arc::new(FileDev::open(Path::new("/proc/self/exe")).unwrap());
        let dev = std::sync::Arc::new(aromnt::dev::Slice { inner, start: 0, len: size });
        let mut rec = aromnt::lvm::PvRecord::default();
        rec.pvid = [pvid; 16];
        Source::new(path.into(), dev, Content::Pv(rec))
    };
    let id = |w: &[&str]| DiskId { wwn: w.iter().map(|w| w.to_string()).collect(), ..Default::default() };
    let group = vec![pv("/dev/sda", 1, 100), pv("/dev/sdb", 2, 100)];
    let ids: Ids = [("/dev/sda".into(), id(&["naa.1"])), ("/dev/sdb".into(), id(&[]))].into_iter().collect();
    let t = |s: Source, i: DiskId| twin(Some(&group), &ids, &s, &i);
    assert_eq!(t(pv("/dev/sdc", 1, 100), id(&["naa.1"])), Some(("/dev/sda".into(), true)));
    // Copies: another WWN, or none to go by, or another size.
    assert_eq!(t(pv("/dev/sdc", 1, 100), id(&["naa.9"])), Some(("/dev/sda".into(), false)));
    assert_eq!(t(pv("/dev/sdc", 2, 100), id(&[])), Some(("/dev/sdb".into(), false)));
    assert_eq!(t(pv("/dev/sdc", 1, 99), id(&["naa.1"])), Some(("/dev/sda".into(), false)));
    assert_eq!(t(pv("/dev/sdc", 3, 100), id(&["naa.1"])), None);
}
