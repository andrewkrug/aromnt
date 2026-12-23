//! The text that the PII scan matched, for whoever has to check or prove a finding.
//!
//! Made after the scan by reading the places it found once more. So values are only ever in this
//! one file, which is beside the report directory and never in the archive.

use crate::pii::{self, Finding, Outcome, Rule, Target};
use crate::pii_report::{disk_line, state, Ids};
use crate::progress::{Progress, Work};
use crate::raw;
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Values listed for each kind of data in one file.
const KEEP: usize = 1000;
/// Longer matches are cut: some patterns can take in a whole line.
const LONGEST: usize = 500;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Show {
    Masked,
    Full,
}

#[derive(Default, Debug)]
pub struct Written {
    pub values: u64,
    /// More than were listed.
    pub left_out: u64,
    /// Places that could not be read again.
    pub failed: u64,
}

/// Where the values of the report in `dir` go.
pub fn path(dir: &Path, show: Show) -> PathBuf {
    let mut p = dir.as_os_str().to_owned();
    p.push(if show == Show::Full { "-PII-VALUES-FULL.tsv" } else { "-PII-VALUES-masked.tsv" });
    p.into()
}

/// Replace all but separators, the words that the rule looks for, and the last four digits of
/// long numbers. Of credentials no digits are left.
fn mask(r: &Rule, t: &[u8]) -> Vec<u8> {
    let secret = matches!(r.category, "Credentials" | "Secrets") || r.label.contains("Credential");
    let separator =
        |c: u8| c.is_ascii_whitespace() || b":='\"_-".contains(&c) || (!secret && c.is_ascii_punctuation());
    let pattern = r.pattern().replace(r"\b", " ").replace(r"\s", " ").replace(r"\S", " ").to_lowercase();
    let mut words: HashSet<&str> =
        pattern.split(|c: char| !c.is_ascii_alphabetic()).filter(|w| w.len() > 2).collect();
    let digits = t.iter().filter(|c| c.is_ascii_digit()).count();
    let mut hide = if !secret && digits >= 9 { digits - 4 } else { digits };
    let mut out = Vec::with_capacity(t.len());
    for part in t.split_inclusive(|&c| separator(c)) {
        let (word, end) = match part.split_last() {
            Some((&c, w)) if separator(c) => (w, Some(c)),
            _ => (part, None),
        };
        // Each only once: "password: password" is a word and then a value.
        if words.remove(&*String::from_utf8_lossy(word).to_lowercase()) {
            out.extend(word);
        } else {
            for &c in word {
                let shown = c.is_ascii_digit() && hide == 0;
                hide -= (c.is_ascii_digit() && hide > 0) as usize;
                out.push(if shown { c } else { b'*' });
            }
        }
        out.extend(end);
    }
    out
}

fn shown(r: &Rule, t: &[u8], show: Show) -> String {
    let t = if show == Show::Full { t.to_vec() } else { mask(r, t) };
    let cut = if t.len() > LONGEST { "..." } else { "" };
    format!("{}{cut}", t[..t.len().min(LONGEST)].escape_ascii())
}

fn on(disks: &BTreeSet<PathBuf>, ids: &Ids) -> String {
    let d: Vec<String> = disks.iter().map(|d| disk_line(d, ids)).collect();
    d.join("; ").replace(['\t', '\n', '\r'], " ")
}

/// The lines of one file, all of whose findings are given.
fn of_file(
    found: &[&Finding],
    targets: &[Target],
    rules: &[Rule],
    ids: &Ids,
    tmp: &Path,
    show: Show,
) -> (String, Written) {
    let (mut out, mut n) = (String::new(), Written::default());
    for method in ["text", "ocr"] {
        let found: Vec<_> = found.iter().filter(|f| f.method == method).collect();
        let Some(f) = found.first() else { continue };
        let Ok(text) = pii::text_of(f, targets, tmp) else {
            n.failed += found.len() as u64;
            continue;
        };
        for f in found {
            let Some(r) = rules.iter().find(|r| r.label == f.label) else { continue };
            let mut here = 0;
            for (i, (s, e)) in r.find(&text).enumerate() {
                here += 1;
                if i >= KEEP {
                    n.left_out += 1;
                    continue;
                }
                // Text read from a picture has no place in the file.
                let at = if method == "ocr" { String::new() } else { s.to_string() };
                out += &format!(
                    "{}\t{method}\t{}\t{}\t{}\t{}\t{}\t{}\t{at}\t{}\t{}\t{}\n",
                    f.category,
                    f.label,
                    f.group,
                    f.volume.replace(['\t', '\n', '\r'], " "),
                    state(f),
                    f.ino,
                    f.path.escape_ascii(),
                    e - s,
                    shown(r, &text[s..e], show),
                    on(&f.disks, ids)
                );
                n.values += 1;
            }
            n.failed += (here == 0) as u64;
        }
    }
    (out, n)
}

/// Write the values of `found` (which includes those of `raw`) to `to`. `tmp` is for pages of PDFs.
#[allow(clippy::too_many_arguments)]
pub fn write(
    to: &Path,
    found: &Outcome,
    raw: &raw::Outcome,
    targets: &[Target],
    ids: &Ids,
    jobs: usize,
    tmp: &Path,
    show: Show,
) -> Result<Written> {
    let mut partial = to.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    // Left by a run that was stopped.
    let _ = std::fs::remove_file(&partial);
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&partial)
        .with_context(|| format!("creating {}", partial.display()))?;
    let mut out = std::io::BufWriter::new(f);
    writeln!(
        out,
        "category\tmethod\ttype\tgroup\tvolume\tstate\tinode\tpath\tbyte_offset\tlength\tvalue\tdisks"
    )?;
    let rules = pii::rules();
    let mut total = Written::default();

    // Never open what is on the hash list again.
    let key = |f: &Finding| (f.group.clone(), f.volume.clone(), f.deleted, f.ino);
    let restricted: HashSet<_> = found.restricted.iter().map(key).collect();
    let mut files: BTreeMap<_, Vec<&Finding>> = BTreeMap::new();
    for f in found.findings.iter().filter(|f| matches!(f.method, "text" | "ocr")) {
        if !restricted.contains(&key(f)) {
            files.entry(key(f)).or_default().push(f);
        }
    }
    let files: Vec<_> = files.into_values().collect();
    let progress = Progress::new("PII values".into(), Work::Files, files.len() as u64, 0);
    for some in files.chunks(jobs.max(1)) {
        let done: Vec<_> = std::thread::scope(|s| {
            let started: Vec<_> = some
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let (rules, tmp) = (&rules, tmp.join(format!("values-{i}")));
                    s.spawn(move || of_file(f, targets, rules, ids, &tmp, show))
                })
                .collect();
            started.into_iter().map(|t| t.join().expect("reading values")).collect()
        });
        for (text, n) in done {
            out.write_all(text.as_bytes())?;
            total.values += n.values;
            total.left_out += n.left_out;
            total.failed += n.failed;
            progress.add(1);
        }
    }
    drop(progress);

    for p in &raw.places {
        let v = targets.iter().find(|t| t.name == p.group);
        let v = v.and_then(|t| t.set.volumes.iter().find(|v| v.name == p.volume));
        let r = rules.iter().find(|r| r.label == p.label);
        let (Some(v), Some(r)) = (v, r) else { continue };
        let mut b = vec![0; p.len as usize];
        if v.dev.read_at(p.offset, &mut b).is_err() {
            total.failed += 1;
            continue;
        }
        writeln!(
            out,
            "{}\traw\t{}\t{}\t{}\traw\t\t{}\t{}\t{}\t{}\t{}",
            r.category,
            p.label,
            p.group,
            p.volume.replace(['\t', '\n', '\r'], " "),
            p.area,
            p.offset,
            p.len,
            shown(r, &b, show),
            on(&p.disks, ids)
        )?;
        total.values += 1;
    }
    let raw_matches: u64 = raw.findings.iter().map(|f| f.matches).sum();
    total.left_out += raw_matches.saturating_sub(raw.places.len() as u64);
    out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    std::fs::rename(&partial, to)?;
    Ok(total)
}

#[test]
fn masks() {
    let rules = pii::rules();
    let m = |label: &str, t: &str| {
        let r = rules.iter().find(|r| r.label.starts_with(label)).unwrap();
        let (s, e) = r.find(t.as_bytes()).next().expect(label);
        shown(r, &t.as_bytes()[s..e], Show::Masked)
    };
    assert_eq!(m("A1 -", "ssn 219-09-9999"), "***-**-9999");
    assert_eq!(m("C1i -", "4111 1111 1111 1111"), "**** **** **** 1111");
    assert_eq!(m("C1ii", "account of John Smith 1234567890"), "account ** **** ***** ******7890");
    assert_eq!(m("B1", "born 1970-01-31"), "****-**-**");
    assert_eq!(m("C3", "CVV: 123"), "CVV: ***");
    assert_eq!(m("D1", "login: bob password: password"), "login: *** password: ********");
    assert_eq!(m("D1", "user=12345 pwd=h!12345678901"), "user=***** pwd=*************");
    assert_eq!(m("D3", "PIN: 4321"), "PIN: ****");
    assert_eq!(m("AWS", "AKIAIOSFODNN7EXAMPLE"), "*".repeat(20));
    assert_eq!(m("API", "api_key = \"abcdefghij0123456789\""), format!("api_key = \\\"{}", "*".repeat(20)));
    assert_eq!(m("Private", "-----BEGIN RSA PRIVATE KEY-----"), "-----BEGIN RSA PRIVATE KEY-----");
    let r = &rules[0];
    assert_eq!(shown(r, b"219-09-9999", Show::Full), "219-09-9999");
    assert_eq!(shown(r, &[b'1'; 600], Show::Full).len(), LONGEST + 3);
    assert_eq!(shown(r, b"a\tb\n", Show::Full), "a\\tb\\n");
}
