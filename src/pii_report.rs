//! Reports of the PII scan: text, HTML and a table for other tools.

use crate::diskid::DiskId;
use crate::pii::{by_label, Finding, Outcome, Target, CATEGORIES};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub type Ids = BTreeMap<PathBuf, DiskId>;

pub struct About<'a> {
    pub ids: &'a Ids,
    pub targets: &'a [Target<'a>],
    pub time: &'a str,
}

/// Number of different files flagged.
pub fn unique(f: &[Finding]) -> usize {
    f.iter().map(|f| (&f.group, &f.volume, f.deleted, f.ino)).collect::<HashSet<_>>().len()
}

fn risk(files: usize) -> &'static str {
    match files {
        0 => "low",
        1..=20 => "medium",
        21..=100 => "high",
        _ => "critical",
    }
}

pub fn state(f: &Finding) -> &'static str {
    if f.path.starts_with(b"(") {
        return "raw"; // not a file: its paths start with / and deleted ones with a number
    }
    match (f.deleted, f.reused) {
        (false, _) => "live",
        (true, false) => "deleted",
        (true, true) => "deleted, blocks REUSED",
    }
}

fn shown_path(f: &Finding) -> String {
    f.path.escape_ascii().to_string()
}

/// One line per disk: path, block device, WWN and LUN.
pub fn disk_line(p: &Path, ids: &Ids) -> String {
    let unknown = DiskId { path: p.into(), ..DiskId::default() };
    let d = ids.get(p).unwrap_or(&unknown);
    format!("{} | block device {} | WWN {} | LUN {}", p.display(), d.block_id(), d.wwns(), d.luns())
}

/// Findings of one group, volume and set of disks.
type Place<'a> = (&'a str, &'a str, &'a BTreeSet<PathBuf>);

fn by_place<'a>(o: &'a Outcome) -> BTreeMap<Place<'a>, Vec<&'a Finding>> {
    let mut m: BTreeMap<Place, Vec<&Finding>> = BTreeMap::new();
    for f in &o.findings {
        m.entry((&f.group, &f.volume, &f.disks)).or_default().push(f);
    }
    m
}

fn vgid<'a>(a: &'a About, group: &str) -> &'a str {
    a.targets.iter().find(|t| t.name == group).map_or("?", |t| &t.vgid)
}

fn count(f: &[&Finding]) -> usize {
    f.iter().map(|f| (f.deleted, f.ino)).collect::<HashSet<_>>().len()
}

/// Totals by kind and by place, for the main report as well.
pub fn summary(o: &Outcome, a: &About, out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "{} files: {} searched as text, {} binary, {} over 50 MiB, {} unreadable (not searched)",
        o.files, o.searched, o.binary, o.too_big, o.unreadable
    )?;
    for n in &o.notes {
        writeln!(out, "- {n}")?;
    }
    let total = unique(&o.findings);
    writeln!(out, "{total} files flagged, risk level {}\n\nFlagged files by location", risk(total))?;
    for ((g, v, disks), f) in by_place(o) {
        writeln!(out, "  {g}, volume {v}: {} files, on", count(&f))?;
        for d in disks {
            writeln!(out, "    {}", disk_line(d, a.ids))?;
        }
    }
    if !o.restricted.is_empty() {
        writeln!(
            out,
            "\n!!! {} FILES MATCHED THE CONFIGURED CSAM HASH LIST. Do NOT open, copy or forward them.\n\
             !!! See csam_matches.log (restricted) and go through your legal reporting process now.",
            unique(&o.restricted)
        )?;
    }
    Ok(())
}

fn create(p: &Path) -> Result<std::io::BufWriter<std::fs::File>> {
    Ok(std::io::BufWriter::new(OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)?))
}

pub fn write(dir: &Path, o: &Outcome, a: &About) -> Result<()> {
    let mut f = create(&dir.join("pii_report.txt"))?;
    text(o, a, &mut f)?;
    f.flush()?;
    let mut f = create(&dir.join("pii_report.html"))?;
    html(o, a, &mut f)?;
    f.flush()?;
    let mut f = create(&dir.join("findings.tsv"))?;
    table(&o.findings, a, &mut f)?;
    f.flush()?;
    if !o.restricted.is_empty() {
        let mut f = create(&dir.join("csam_matches.log"))?;
        table(&o.restricted, a, &mut f)?;
        f.flush()?;
    }
    Ok(())
}

fn table(findings: &[Finding], a: &About, out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "category\ttype\tmethod\tdetail\tmatches\tgroup\tvgid\tvolume\tstate\tinode\tpath\tdisk\tblock_device\twwn\tlun"
    )?;
    let clean = |s: &str| s.replace(['\t', '\n', '\r'], " ");
    for f in findings {
        let ids: Vec<DiskId> = f
            .disks
            .iter()
            .map(|p| a.ids.get(p).cloned().unwrap_or(DiskId { path: p.clone(), ..DiskId::default() }))
            .collect();
        let join = |g: &dyn Fn(&DiskId) -> String| clean(&ids.iter().map(g).collect::<Vec<_>>().join("; "));
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            f.category,
            f.label,
            f.method,
            clean(&f.detail),
            f.matches,
            f.group,
            vgid(a, &f.group),
            clean(&f.volume),
            state(f),
            f.ino,
            shown_path(f),
            join(&|d| d.path.display().to_string()),
            join(&DiskId::block_id),
            join(&DiskId::wwns),
            join(&DiskId::luns)
        )?;
    }
    Ok(())
}

fn text(o: &Outcome, a: &About, out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "PII SCAN REPORT, {} UTC\nConfidential. Names files and kinds of data, not the values.\n",
        a.time
    )?;
    summary(o, a, out)?;
    let labels = by_label(o);
    for (cat, title) in CATEGORIES {
        writeln!(out, "\n{title}")?;
        for (l, _, n) in labels.iter().filter(|l| l.1 == cat) {
            writeln!(out, "  {l:<44} {n:>7} files")?;
        }
    }
    writeln!(out, "\nFLAGGED FILES BY LOCATION")?;
    for ((g, v, disks), found) in by_place(o) {
        writeln!(out, "\n{g} (VG {}), volume {v}, on", vgid(a, g))?;
        for d in disks {
            writeln!(out, "  {}", disk_line(d, a.ids))?;
        }
        let mut files: BTreeMap<(bool, &[u8], u64), Vec<&Finding>> = BTreeMap::new();
        for f in found {
            files.entry((f.deleted, &f.path, f.ino)).or_default().push(f);
        }
        for f in files.values() {
            writeln!(out, "    {} (inode {}, {})", shown_path(f[0]), f[0].ino, state(f[0]))?;
            for f in f {
                let detail = if f.detail.is_empty() { String::new() } else { format!(": {}", f.detail) };
                writeln!(out, "        {}{detail} ({} by {})", f.label, f.matches, f.method)?;
            }
        }
    }
    Ok(())
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

const STYLE: &str = "body{font:14px system-ui,sans-serif;max-width:1400px;margin:2rem auto;padding:0 1rem;\
color:#1a1d27;background:#fff}h1{margin:0}h2{margin-top:2rem;border-bottom:1px solid #ccc}\
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.3rem .6rem;\
border-bottom:1px solid #ddd;vertical-align:top}td.n{text-align:right}code{word-break:break-all}\
details{margin:.4rem 0;border:1px solid #ccc;border-radius:6px;padding:.4rem .8rem}summary{cursor:pointer}\
.critical,.high,.alert{color:#b91c1c;font-weight:700}.medium{color:#a16207;font-weight:700}\
.low{color:#15803d;font-weight:700}\
@media(prefers-color-scheme:dark){body{background:#0f1117;color:#e2e8f0}h2,details,th,td{border-color:#2e3352}\
.critical,.high,.alert{color:#f87171}.medium{color:#facc15}.low{color:#4ade80}}";

fn html(o: &Outcome, a: &About, out: &mut dyn Write) -> Result<()> {
    let total = unique(&o.findings);
    writeln!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>PII Scan Report</title>\
         <style>{STYLE}</style></head><body><h1>PII Scan Report</h1><p>{} UTC. Confidential. Names files and \
         kinds of data, not the values.</p><p>{total} of {} files flagged. Risk level: \
         <span class=\"{r}\">{r}</span></p>",
        esc(a.time),
        o.files,
        r = risk(total)
    )?;
    if !o.restricted.is_empty() {
        writeln!(
            out,
            "<p class=\"alert\">{} files matched the configured CSAM hash list. Paths are withheld here; see \
             the restricted csam_matches.log. Do NOT open, copy or forward these files. Go through your legal \
             reporting process now.</p>",
            unique(&o.restricted)
        )?;
    }
    writeln!(out, "<h2>What was checked</h2><ul>")?;
    writeln!(
        out,
        "<li>{} files searched as text; {} binary, {} over 50 MiB and {} unreadable files were not</li>",
        o.searched, o.binary, o.too_big, o.unreadable
    )?;
    for n in &o.notes {
        writeln!(out, "<li>{}</li>", esc(n))?;
    }
    writeln!(out, "</ul><h2>Summary by type</h2><table><tr><th>Category<th>Type<th>Files</tr>")?;
    let labels = by_label(o);
    for (cat, title) in CATEGORIES {
        for (l, _, n) in labels.iter().filter(|l| l.1 == cat) {
            writeln!(out, "<tr><td>{title}<td>{}<td class=\"n\">{n}</tr>", esc(l))?;
        }
    }
    writeln!(
        out,
        "</table><h2>Disks</h2><table><tr><th>Disk<th>Block device<th>WWN<th>LUN<th>Serial<th>Model</tr>"
    )?;
    for d in a.ids.values() {
        writeln!(
            out,
            "<tr><td>{}<td>{}<td>{}<td>{}<td>{}<td>{}</tr>",
            esc(&d.path.display().to_string()),
            esc(&d.block_id()),
            esc(&d.wwns()),
            esc(&d.luns()),
            esc(&d.serial.join(", ")),
            esc(d.model.as_deref().unwrap_or(""))
        )?;
    }
    writeln!(out, "</table><h2>Flagged files by location</h2>")?;
    for ((g, v, disks), found) in by_place(o) {
        writeln!(
            out,
            "<details><summary><b>{}</b>, volume <b>{}</b>: {} files</summary><p>VG {}</p><ul>",
            esc(g),
            esc(v),
            count(&found),
            esc(vgid(a, g))
        )?;
        for d in disks {
            writeln!(out, "<li>{}</li>", esc(&disk_line(d, a.ids)))?;
        }
        writeln!(out, "</ul><table><tr><th>File<th>Inode<th>State<th>Type<th>Matches<th>Found by</tr>")?;
        for f in found {
            let detail = if f.detail.is_empty() { String::new() } else { format!(": {}", f.detail) };
            writeln!(
                out,
                "<tr><td><code>{}</code><td class=\"n\">{}<td>{}<td>{}<td class=\"n\">{}<td>{}</tr>",
                esc(&shown_path(f)),
                f.ino,
                state(f),
                esc(&format!("{}{detail}", f.label)),
                f.matches,
                f.method
            )?;
        }
        writeln!(out, "</table></details>")?;
    }
    writeln!(out, "</body></html>")?;
    Ok(())
}
