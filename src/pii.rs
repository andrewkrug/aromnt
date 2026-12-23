//! Search files, live and deleted, for personal data, secrets and malware.
//!
//! Patterns run natively on file contents read straight from the disks. OCR, ClamAV,
//! YARA, TruffleHog and hash matching use programs or a service from outside, through the mount,
//! and only if they are there. Reports name files and kinds of data, never the values.

use crate::deleted::Data;
use crate::fs::{FileMap, Fs, Src, ROOT_INO, S_IFMT, S_IFREG};
use crate::journal::Journal;
use crate::progress::{say, waiting, Progress, Work};
use crate::raw;
use crate::volumes::{Set, Volume};
use anyhow::{bail, Context, Result};
use regex::bytes::{Regex, RegexBuilder};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Larger files are counted but not searched.
pub const MAX_SIZE: u64 = 50 << 20;

/// Categories in report order, with their titles.
pub const CATEGORIES: [(&str, &str); 9] = [
    ("Gov ID", "A - Government-Issued Identification"),
    ("Birth", "B - Birth Information"),
    ("Financial", "C - Financial Account Information"),
    ("Credentials", "D - Access Credentials (Non-Financial)"),
    ("Health", "E - Health-Related Information"),
    ("Work", "F - Work-Related Information"),
    ("Other", "G - Other"),
    ("Malware", "H - Malware / Virus Detection"),
    ("Secrets", "+ - Secrets / Credentials"),
];
pub const MALWARE: &str = "Malware / Virus Signatures";
pub const YARA: &str = "YARA Rule Matches";
/// Start of the labels of what TruffleHog finds; its name for the kind follows.
const TRUFFLEHOG: &str = "TruffleHog: ";

#[derive(Clone, Copy, PartialEq)]
enum On {
    /// Contents, case-sensitive.
    Text,
    /// Contents, any case.
    Words,
    /// Names of documents and pictures, any case.
    Name,
}

/// Second look at a match: the text searched, and where the match is.
type Check = fn(&[u8], usize, usize) -> bool;

pub struct Rule {
    pub label: &'static str,
    pub category: &'static str,
    on: On,
    re: Regex,
    check: Option<Check>,
}

fn digits(b: &[u8]) -> Vec<u32> {
    b.iter().filter(|c| c.is_ascii_digit()).map(|c| (c - b'0') as u32).collect()
}

/// The match is not part of a longer number.
fn alone(t: &[u8], a: usize, b: usize) -> bool {
    !(a > 0 && t[a - 1].is_ascii_digit()) && !t.get(b).is_some_and(u8::is_ascii_digit)
}

/// Luhn check digit.
fn card(t: &[u8], a: usize, b: usize) -> bool {
    let d = digits(&t[a..b]);
    let sum: u32 =
        d.iter().rev().enumerate().map(|(i, &n)| if i % 2 == 1 { n * 2 / 10 + n * 2 % 10 } else { n }).sum();
    alone(t, a, b) && sum.is_multiple_of(10)
}

/// ABA check digit.
fn routing(t: &[u8], a: usize, b: usize) -> bool {
    let d = digits(&t[a..b]);
    let w = [3, 7, 1, 3, 7, 1, 3, 7, 1];
    d.iter().any(|&n| n != 0) && d.iter().zip(w).map(|(n, w)| n * w).sum::<u32>().is_multiple_of(10)
}

/// Not in a range that is never issued.
fn ssn(t: &[u8], a: usize, b: usize) -> bool {
    let d = digits(&t[a..b]);
    let n = |r: &[u32]| r.iter().fold(0, |x, y| x * 10 + y);
    alone(t, a, b) && !matches!(n(&d[..3]), 0 | 666 | 900..) && n(&d[3..5]) != 0 && n(&d[5..]) != 0
}

/// The taxonomy and patterns of the pii-finder script. In the patterns below `~` stands
/// for what may separate a label from its value.
pub fn rules() -> Vec<Rule> {
    use On::*;
    let mut out = vec![];
    let mut add = |label, category, on: On, pattern: &str, check| {
        let re = RegexBuilder::new(&pattern.replace('~', r#"[\s:='"]"#))
            .unicode(false)
            .case_insensitive(on != Text)
            .build()
            .expect(label);
        out.push(Rule { label, category, on, re, check });
    };
    let c = "Gov ID";
    add("A1 - Social Security Number", c, Text, r"[0-9]{3}[-. ][0-9]{2}[-. ][0-9]{4}", Some(ssn as Check));
    add("A2 - Passport Number", c, Text, r"\b[A-Z]{1,2}[0-9]{6,9}\b", None);
    add("A3 - Driver License Number", c, Text, r"\b[A-Z][0-9]{7,8}\b|\b[A-Z]{2}[0-9]{6,7}\b", None);
    add("A4 - TIN / EIN / ITIN", c, Text, r"\b[0-9]{2}-[0-9]{7}\b|\b9[0-9]{2}-[0-9]{2}-[0-9]{4}\b", None);
    add("A5 - National Insurance Number (UK)", c, Text, r"\b[A-CEGHJ-PR-TW-Z]{2}[0-9]{6}[A-D]?\b", None);
    add("A6 - Alien Registration Number", c, Text, r"\bA-?[0-9]{8,9}\b", None);
    add(
        "A7 - Military ID Number",
        c,
        Words,
        r"(DOD.?ID|EDIPI|military.?id|service.?number)~{0,15}[0-9]{10}",
        None,
    );
    add(
        "A8-A9 - Tribal / Other Gov ID",
        c,
        Words,
        r"tribal.*id|tribe.*identification|CDIB|certificate.*degree.*Indian.*blood|BIA.*card|enrollment.*number.*tribe|tribal.*enrollment",
        None,
    );
    add(
        "A10 - Copy of Gov-Issued ID",
        c,
        Name,
        r"passport|drivers.?lic|dl.?scan|id.?card|sscard|soc.?sec|national.?id|gov.*id|military.?id|alien.?reg|tribal.?id|scan.*id|id.*scan|license.*scan",
        None,
    );
    let c = "Birth";
    add(
        "B1 - Full Date of Birth",
        c,
        Text,
        r"(0[1-9]|1[0-2])[/.\-](0[1-9]|[12][0-9]|3[01])[/.\-](19|20)[0-9]{2}|(19|20)[0-9]{2}[/.\-](0[1-9]|1[0-2])[/.\-](0[1-9]|[12][0-9]|3[01])|(0[1-9]|[12][0-9]|3[01])[ \-](Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[ \-](19|20)[0-9]{2}",
        Some(alone),
    );
    add(
        "B2 - Copy of Birth Certificate",
        c,
        Name,
        r"birth.?cert|birth.?record|nativity|certificate.*birth|bc.?scan|vital.*record",
        None,
    );
    let c = "Financial";
    add(
        "C1i - Credit / Debit Card Number",
        c,
        Text,
        r"4[0-9]{3}[-. ]?[0-9]{4}[-. ]?[0-9]{4}[-. ]?[0-9]{4}|5[1-5][0-9]{2}[-. ]?[0-9]{4}[-. ]?[0-9]{4}[-. ]?[0-9]{4}|3[47][0-9]{2}[-. ]?[0-9]{6}[-. ]?[0-9]{5}|6(011|5[0-9]{2})[-. ]?[0-9]{4}[-. ]?[0-9]{4}[-. ]?[0-9]{4}|3(0[0-5]|[68][0-9])[0-9]{11}",
        Some(card),
    );
    add(
        "C1ii - Bank Account Number",
        c,
        Words,
        r"(account|acct|bank|checking|savings|aba)[\s\S]{0,30}[0-9]{8,17}",
        None,
    );
    add(
        "C1iii - Routing Number",
        c,
        Text,
        r"\b(0[0-9]{8}|1[0-2][0-9]{7}|2[0-1][0-9]{7}|3[0-2][0-9]{7})\b",
        Some(routing),
    );
    add(
        "C1iv - Loan Number",
        c,
        Words,
        r"loan.?number|loan.?no\.|loan.?#|mortgage.?number|account.*loan|origination.*number|promissory.*note.*number",
        None,
    );
    add("C2 - Card Expiration Date", c, Text, r"(0[1-9]|1[0-2])/(2[0-9]|20[2-9][0-9])", Some(alone));
    add(
        "C3 - Card CVV / Security Code",
        c,
        Words,
        r"(cvv2?|cvc2?|security.?code|card.?verification)~{0,10}[0-9]{3,4}",
        None,
    );
    add(
        "C4 - Financial Credentials",
        c,
        Words,
        r"banking.*password|online.*banking.*pin|brokerage.*password|investment.*account.*login|wire.*password|treasury.*pin|financial.*credential",
        None,
    );
    let c = "Credentials";
    add(
        "D1 - Username + Password Pair",
        c,
        Words,
        r"(username|user|login|uid|email)~{0,15}[^\s]{3,50}[\s\S]{0,80}(password|passwd|pwd|pass)~{0,10}[^\s]{6,}",
        None,
    );
    add(
        "D2 - Security Answer",
        c,
        Words,
        r"security.?answer|secret.?answer|challenge.*response|knowledge.?based|mother.?maiden.*answer|first.?pet.*answer|security.?question",
        None,
    );
    add("D3 - PIN", c, Words, r"\b(pin|passcode|access.?code)~{0,10}[0-9]{4,6}", None);
    add(
        "D4 - Account Number w/ Credential",
        c,
        Words,
        r"account.?number[\s\S]{0,80}(password|pin|credential)|(password|credential)[\s\S]{0,80}account.?number",
        None,
    );
    add(
        "D5 - Employee ID Number",
        c,
        Text,
        r"(?i:employee.?id|emp.?id|emp.?no|staff.?id|worker.?id|badge.?number)~{0,15}[A-Z0-9]{4,12}",
        None,
    );
    let c = "Health";
    add(
        "E1 - Medical History",
        c,
        Words,
        r"medical.?history|patient.?history|clinical.?history|health.?history|chief.?complaint|presenting.?symptoms|past.?medical|PMH:|HPI:|history.?of.?present.?illness|past.?surgical.?history",
        None,
    );
    add(
        "E2 - Mental / Physical Condition",
        c,
        Words,
        r"diagnosis|diagnoses|disorder|syndrome|presenting.?with|mental.?health|psychiatric|psycholog|ICD-10|ICD-9|DSM-5|DSM-IV|disability|chronic.?illness|condition:",
        None,
    );
    add(
        "E3 - Treatment / Diagnosis",
        c,
        Words,
        r"treatment.?plan|prescription|medication:|dosage|procedure:|surgery|therapy:|referral:|discharge.?summary|operative.?report|CPT.?code|NDC.?code|Rx:|dispense|administered",
        None,
    );
    add(
        "E4 - COVID Test / Vaccination",
        c,
        Words,
        r"covid.*test.*result|covid.*positive|covid.*negative|sars.?cov|vaccination.*status|vaccine.*record|immunization.*covid|booster.*covid|PCR.*test.*result|rapid.*antigen",
        None,
    );
    add(
        "E5 - Health Insurance ID Numbers",
        c,
        Text,
        r"(?i:policy.?number|subscriber.?id|member.?id|insurance.?id|group.?number|plan.?id|insured.?id)~{0,20}[A-Z0-9\-]{5,20}",
        None,
    );
    add(
        "E5 - Health Insurance / Claims",
        c,
        Words,
        r"explanation.?of.?benefits|\bEOB\b|insurance.?claim|claim.?number|prior.?authorization|preauthorization|health.?plan|\bHIPAA\b|\bPHI\b|beneficiary.?id|appeals.*insurance|subrogation|\bHSA\b|\bFSA\b",
        None,
    );
    let c = "Work";
    add(
        "F1 - Performance Evaluations",
        c,
        Words,
        r"performance.?review|performance.?evaluation|employee.?review|annual.?review|corrective.?action|disciplinary.?action|\bPIP\b|performance.?improvement.?plan|conduct.?warning|termination.?letter|formal.?warning",
        None,
    );
    add(
        "F2 - W-2 / Tax Forms",
        c,
        Words,
        r"\bW-2\b|\bW2\b|form.?1099|1099-MISC|1099-NEC|\b1040\b|tax.?return|adjusted.?gross.?income|\bAGI\b|federal.?withholding|\bFICA\b|payroll.?stub|pay.?stub|withholding.?allowance|W-4\b",
        None,
    );
    add(
        "F3 - Workers Comp Claims",
        c,
        Words,
        r"worker.?comp|workers.?compensation|workplace.?injury|occupational.?injury|OSHA.?incident|\bWC.?claim\b|comp.?claim|injury.?report|on.?the.?job.?injury|return.?to.?work",
        None,
    );
    let c = "Other";
    add(
        "G1 - Student ID Number",
        c,
        Text,
        r"(?i:student.?id|student.?number|student.?no\.?|enrollment.?id|matriculation.?number)~{0,15}[A-Z0-9]{4,12}",
        None,
    );
    add(
        "G2 - Mother's Maiden Name",
        c,
        Words,
        r"maiden.?name|mother.*maiden|birth.?surname|born.?surname|\bnee\b|former.?surname|birth.?name",
        None,
    );
    add(
        "G3 - Copy of Marriage Certificate",
        c,
        Name,
        r"marriage.?cert|marriage.?license|marriage.?record|wed.?cert|matrimonial|marriage.?reg",
        None,
    );
    add(
        "G4-G7 - Biometric Data",
        c,
        Words,
        r"fingerprint|thumbprint|voice.?print|voiceprint|retina.?scan|iris.?scan|facial.?recog|\bbiometric\b|gait.?analysis|hand.?geometry|vein.?pattern|palm.?print",
        None,
    );
    add(
        "G8 - DNA Profile",
        c,
        Words,
        r"DNA.?profile|DNA.?sequence|\bgenomic\b|\bgenotype\b|SNP.?data|genetic.?marker|\bCODIS\b|genetic.?profile|genetic.?test|genetic.?information",
        None,
    );
    add(
        "G9 - Digital Signature",
        c,
        Words,
        r"digital.?signature|e.?signature|\besignature\b|cryptographic.?signature|signed.?hash|signing.?certificate|pkcs.?7|CAdES|XAdES|PAdES|qualified.?signature",
        None,
    );
    let c = "Secrets";
    add("AWS Access Key", c, Text, r"AKIA[0-9A-Z]{16}", None);
    add("Private Key Material", c, Text, r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", None);
    add(
        "API Key / Token",
        c,
        Words,
        r"(api[_\-]?key|api[_\-]?secret|access[_\-]?token|bearer[_\-]?token|auth[_\-]?token)~{0,10}[A-Za-z0-9/+._\-]{20,}",
        None,
    );
    out
}

impl Rule {
    pub fn count(&self, t: &[u8]) -> u64 {
        self.find(t).count() as u64
    }

    /// Start and end of each match.
    pub fn find<'a>(&'a self, t: &'a [u8]) -> impl Iterator<Item = (usize, usize)> + 'a {
        let all = self.re.find_iter(t).map(|m| (m.start(), m.end()));
        all.filter(move |m| self.check.is_none_or(|c| c(t, m.0, m.1)))
    }

    pub fn pattern(&self) -> &str {
        self.re.as_str()
    }

    pub fn reads_contents(&self) -> bool {
        self.on != On::Name
    }
}

/// One mounted group of volumes.
pub struct Target<'a> {
    /// For example aix-rootvg.
    pub name: String,
    pub vgid: String,
    pub set: &'a Set,
    /// Needed only by the outside programs.
    pub mount: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub label: String,
    pub category: &'static str,
    /// text, name, ocr, clamav, yara, trufflehog or raw
    pub method: &'static str,
    /// Signature or rule that matched, for malware; where in the file or volume, for others.
    pub detail: String,
    pub matches: u64,
    pub group: String,
    pub volume: String,
    pub path: Vec<u8>,
    pub ino: u64,
    pub deleted: bool,
    /// Some of a deleted file's blocks belong to something else now.
    pub reused: bool,
    /// The disks holding this file's data.
    pub disks: BTreeSet<PathBuf>,
}

#[derive(Default)]
pub struct Outcome {
    pub findings: Vec<Finding>,
    /// Files whose hash is on the configured list. Never in the ordinary report.
    pub restricted: Vec<Finding>,
    pub files: u64,
    pub searched: u64,
    pub binary: u64,
    pub too_big: u64,
    pub unreadable: u64,
    /// What ran, and what did not and why.
    pub notes: Vec<String>,
}

impl Outcome {
    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| {
            (&a.group, &a.volume, a.deleted, &a.path, &a.label)
                .cmp(&(&b.group, &b.volume, b.deleted, &b.path, &b.label))
        });
    }

    /// Add what was found outside files.
    pub fn add_raw(&mut self, r: &raw::Outcome) {
        self.findings.extend(r.findings.iter().cloned());
        self.notes.extend(r.notes.iter().cloned());
        self.sort();
    }
}

pub struct Config {
    pub jobs: usize,
    /// For pages of PDFs; emptied again.
    pub tmp: PathBuf,
    pub scanner: String,
    pub yara_rules: Option<PathBuf>,
    pub trufflehog: PathBuf,
    pub hash_url: Option<String>,
    pub hash_header: Option<String>,
}

impl Config {
    /// The same environment variables as the script.
    pub fn from_env(tmp: PathBuf) -> Self {
        let var = |n| std::env::var(n).ok().filter(|v| !v.is_empty());
        let cpus = std::thread::available_parallelism().map_or(4, |n| n.get()).min(8);
        Self {
            jobs: var("PARALLEL_JOBS").and_then(|v| v.parse().ok()).unwrap_or(cpus).clamp(1, 64),
            tmp,
            scanner: var("MALWARE_SCANNER").unwrap_or("clamscan".into()),
            yara_rules: var("YARA_RULES_PATH").map(Into::into),
            trufflehog: match var("TRUFFLEHOG_PATH") {
                Some(p) => p.into(),
                None if have("trufflehog") => "trufflehog".into(),
                // On RHEL, sudo leaves these out of PATH.
                None => ["/usr/local/bin", "/var/lib/snapd/snap/bin", "/snap/bin"]
                    .map(|d| Path::new(d).join("trufflehog"))
                    .into_iter()
                    .find(|p| p.is_file())
                    .unwrap_or("trufflehog".into()),
            },
            hash_url: var("CSAM_WEBHOOK_URL"),
            hash_header: var("CSAM_WEBHOOK_AUTH_HEADER"),
        }
    }
}

struct Job {
    target: usize,
    volume: usize,
    ino: u64,
    path: Vec<u8>,
    /// Name in the mount's _deleted directory, and whether blocks were reused.
    deleted: Option<(Vec<u8>, bool)>,
}

fn fs_of(v: &Volume) -> Option<&dyn Fs> {
    v.fs.as_ref()?.as_ref().ok().map(|f| &**f)
}

/// Every regular file once, by its first path, and then the deleted ones.
fn jobs(targets: &[Target], out: &mut Outcome) -> Vec<Job> {
    let mut jobs = vec![];
    for (target, t) in targets.iter().enumerate() {
        for (volume, v) in t.set.volumes.iter().enumerate() {
            let Some(fs) = fs_of(v) else { continue };
            let mut seen = HashSet::from([ROOT_INO]);
            let mut dirs = vec![(ROOT_INO, vec![])];
            while let Some((d, at)) = dirs.pop() {
                let Ok(entries) = fs.readdir(d) else {
                    out.unreadable += 1;
                    continue;
                };
                for e in entries {
                    if !seen.insert(e.ino) {
                        continue;
                    }
                    let path = [&at[..], b"/", &e.name].concat();
                    match fs.stat(e.ino) {
                        Ok(a) if a.is_dir() => dirs.push((e.ino, path)),
                        Ok(a) if a.mode & S_IFMT == S_IFREG => {
                            jobs.push(Job { target, volume, ino: e.ino, path, deleted: None });
                        }
                        Ok(_) => {}
                        Err(_) => out.unreadable += 1,
                    }
                }
            }
            for d in v.deleted.iter().filter(|d| d.is_file()) {
                let Data::Mapped { reused, .. } = d.data else { continue };
                let name = d.file_name();
                jobs.push(Job {
                    target,
                    volume,
                    ino: d.attr.ino,
                    path: name.clone(),
                    deleted: Some((name, reused > 0)),
                });
            }
        }
    }
    jobs
}

/// The disks that hold a file's data, or its inode if the data is kept there.
pub fn disks_of(v: &Volume, ino: u64, map: Option<&FileMap>) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    for e in map.iter().flat_map(|m| &m.extents) {
        if let Src::At(o) = e.src {
            v.dev.origin(o, e.len, &mut out);
        }
    }
    if out.is_empty() {
        if let Some(Ok((o, raw))) = fs_of(v).map(|f| f.raw_inode(ino)) {
            v.dev.origin(o, raw.len() as u64, &mut out);
        }
    }
    out
}

fn extension(path: &[u8]) -> String {
    let name = path.rsplit(|&c| c == b'/').next().unwrap_or_default();
    match name.iter().rposition(|&c| c == b'.') {
        Some(i) => String::from_utf8_lossy(&name[i + 1..]).to_lowercase(),
        None => String::new(),
    }
}

const PICTURES: [&str; 11] =
    ["pdf", "jpg", "jpeg", "png", "tif", "tiff", "bmp", "gif", "webp", "heic", "heif"];
const DOCUMENTS: [&str; 7] = ["docx", "doc", "odt", "pages", "xls", "xlsx", "ods"];

struct Tools {
    ocr: bool,
    pdf: bool,
    hash: bool,
}

/// What one file led to.
#[derive(Default)]
struct Hits {
    /// (rule, method, matches)
    found: Vec<(usize, &'static str, u64)>,
    restricted: bool,
    binary: bool,
    too_big: bool,
    unreadable: bool,
    ocr_failed: bool,
    hash_failed: bool,
}

impl Hits {
    fn save(&self) -> Value {
        json!([self.found, self.restricted, self.binary, self.too_big])
    }
    fn load(v: &Value) -> Option<Self> {
        let found = v[0].as_array()?.iter().map(|f| {
            let method = ["name", "text", "ocr"].into_iter().find(|m| f[1] == *m)?;
            Some((f[0].as_u64()? as usize, method, f[2].as_u64()?))
        });
        Some(Self {
            found: found.collect::<Option<_>>()?,
            restricted: v[1].as_bool()?,
            binary: v[2].as_bool()?,
            too_big: v[3].as_bool()?,
            ..Self::default()
        })
    }
}

impl Job {
    fn key(&self) -> String {
        format!("{}:{}:{}:{}", self.target, self.volume, self.ino, self.deleted.is_some())
    }

    fn finding(&self, targets: &[Target], r: Option<&Rule>, method: &'static str, matches: u64) -> Finding {
        let t = &targets[self.target];
        let v = &t.set.volumes[self.volume];
        let map = fs_of(v).and_then(|f| f.map(self.ino).ok());
        Finding {
            label: r.map_or(String::new(), |r| r.label.into()),
            category: r.map_or("", |r| r.category),
            method,
            detail: String::new(),
            matches,
            group: t.name.clone(),
            volume: v.name.clone(),
            path: self.path.clone(),
            ino: self.ino,
            deleted: self.deleted.is_some(),
            reused: self.deleted.as_ref().is_some_and(|d| d.1),
            disks: disks_of(v, self.ino, map.as_ref()),
        }
    }
}

/// Where a file is in the mount. The path of a deleted one is its name in _deleted.
fn mounted_file(mount: &Path, volume: &str, path: &[u8], deleted: bool) -> PathBuf {
    if deleted {
        mount.join("_deleted").join(volume).join(OsStr::from_bytes(path))
    } else {
        mount.join(volume).join(OsStr::from_bytes(path.strip_prefix(b"/").unwrap_or(path)))
    }
}

/// The text in which a finding was made, by the method "text" or "ocr".
pub fn text_of(f: &Finding, targets: &[Target], tmp: &Path) -> Result<Vec<u8>> {
    let t = targets.iter().find(|t| t.name == f.group).context("no such group")?;
    let v = t.set.volumes.iter().find(|v| v.name == f.volume).context("no such volume")?;
    if f.method == "ocr" {
        let mount = t.mount.as_ref().context("not mounted")?;
        return ocr(&mounted_file(mount, &v.name, &f.path, f.deleted), extension(&f.path) == "pdf", tmp);
    }
    let fs = fs_of(v).context("no filesystem")?;
    let m = fs.map(f.ino)?;
    m.read(fs.dev(), 0, m.size.min(MAX_SIZE) as usize)
}

fn examine(j: &Job, targets: &[Target], rules: &[Rule], cfg: &Config, tools: &Tools) -> Hits {
    let (mut h, t) = (Hits::default(), &targets[j.target]);
    let v = &t.set.volumes[j.volume];
    let Some(fs) = fs_of(v) else { return h };
    let map = fs.map(j.ino);
    let ext = extension(&j.path);
    let picture = PICTURES.contains(&&*ext);
    if picture || DOCUMENTS.contains(&&*ext) {
        let name = j.path.rsplit(|&c| c == b'/').next().unwrap_or_default();
        for (i, _) in rules.iter().enumerate().filter(|(_, r)| r.on == On::Name && r.re.is_match(name)) {
            h.found.push((i, "name", 1));
        }
    }
    let Ok(m) = &map else {
        h.unreadable = true;
        return h;
    };
    if m.size > MAX_SIZE {
        h.too_big = true;
        return h;
    }
    // Like grep -I: a NUL near the start means it is not text.
    match m.read(fs.dev(), 0, 32 << 10) {
        Err(_) => h.unreadable = true,
        Ok(b) if b.contains(&0) => h.binary = true,
        Ok(_) => match m.read(fs.dev(), 0, m.size as usize) {
            Err(_) => h.unreadable = true,
            Ok(b) => {
                for (i, r) in rules.iter().enumerate().filter(|(_, r)| r.on != On::Name) {
                    let n = r.count(&b);
                    if n > 0 {
                        h.found.push((i, "text", n));
                    }
                }
            }
        },
    }
    let (true, Some(mount)) = (picture, &t.mount) else { return h };
    let file = mounted_file(mount, &v.name, &j.path, j.deleted.is_some());
    if tools.ocr && (ext != "pdf" || tools.pdf) {
        match ocr(&file, ext == "pdf", &cfg.tmp.join(format!("{}-{}-{}", j.target, j.volume, j.ino))) {
            Err(_) => h.ocr_failed = true,
            Ok(text) => {
                for (i, r) in rules.iter().enumerate().filter(|(_, r)| r.on != On::Name) {
                    let n = r.count(&text);
                    if n > 0 {
                        h.found.push((i, "ocr", n));
                    }
                }
            }
        }
    }
    if tools.hash {
        match hash_listed(&file, cfg) {
            Err(_) => h.hash_failed = true,
            Ok(true) => h.restricted = true,
            Ok(false) => {}
        }
    }
    h
}

/// How many files there are to search, without looking at their names.
pub fn amount(targets: &[Target]) -> u64 {
    let mut n = 0;
    for fs in targets.iter().flat_map(|t| &t.set.volumes).filter_map(fs_of) {
        let _ = fs.for_each_inode(&mut |_, links, mode| n += (links > 0 && mode & S_IFMT == S_IFREG) as u64);
    }
    n
}

/// Outside programs that will run, for which no time can be given, and the settings of all.
pub fn programs(cfg: &Config) -> (Vec<String>, String) {
    let mut run = vec![];
    if have(&cfg.scanner) {
        run.push(cfg.scanner.clone());
    }
    if cfg.yara_rules.is_some() && have("yara") {
        run.push("YARA".into());
    }
    if have_at(&cfg.trufflehog) {
        run.push("TruffleHog".into());
    }
    let all = format!(
        "{run:?} {:?} {} {} {}",
        cfg.yara_rules,
        have("tesseract"),
        have("pdftoppm"),
        cfg.hash_url.is_some() && have("curl")
    );
    (run, all)
}

pub fn scan(targets: &[Target], cfg: &Config, journal: &Journal) -> Outcome {
    let mut out = scan_files(targets, cfg, journal);
    malware(targets, cfg, journal, &mut out);
    yara(targets, cfg, journal, &mut out);
    trufflehog(targets, cfg, journal, &mut out);
    out.sort();
    out
}

/// Without the scanners that search everything by themselves.
pub fn scan_files(targets: &[Target], cfg: &Config, journal: &Journal) -> Outcome {
    let mut out = Outcome::default();
    let rules = rules();
    say("listing files for the PII scan");
    let mut jobs = jobs(targets, &mut out);
    out.files = jobs.len() as u64;
    let mounted = targets.iter().any(|t| t.mount.is_some());
    let tools = Tools {
        ocr: mounted && have("tesseract"),
        pdf: have("pdftoppm"),
        hash: mounted && cfg.hash_url.is_some() && have("curl"),
    };
    let mut all = vec![];
    // Those with a result move to the front.
    jobs.sort_by_key(|j| journal.get(&j.key()).is_none());
    for (n, j) in jobs.iter().enumerate() {
        match journal.get(&j.key()).and_then(Hits::load) {
            Some(h) => all.push((n, h)),
            None => break,
        }
    }
    let before = all.len();
    if before > 0 {
        say(&format!("PII scan: {before} files were searched by an earlier run"));
    }
    let progress = Progress::new("PII scan".into(), Work::Files, out.files, before as u64);
    let (next, all) = (AtomicUsize::new(before), Mutex::new(all));
    std::thread::scope(|s| {
        for _ in 0..cfg.jobs {
            s.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Relaxed);
                    let Some(j) = jobs.get(n) else { break };
                    let h = examine(j, targets, &rules, cfg, &tools);
                    // What failed is tried again.
                    if !(h.unreadable || h.ocr_failed || h.hash_failed) {
                        journal.put(&j.key(), h.save());
                    }
                    all.lock().unwrap().push((n, h));
                    progress.add(1);
                }
            });
        }
    });
    let (mut ocr_failed, mut hash_failed) = (0, 0);
    drop(progress);
    for (n, h) in all.into_inner().unwrap() {
        let j = &jobs[n];
        out.binary += h.binary as u64;
        out.too_big += h.too_big as u64;
        out.unreadable += h.unreadable as u64;
        out.searched += !(h.binary || h.too_big || h.unreadable) as u64;
        ocr_failed += h.ocr_failed as u64;
        hash_failed += h.hash_failed as u64;
        out.findings.extend(h.found.into_iter().map(|(r, m, n)| j.finding(targets, Some(&rules[r]), m, n)));
        out.restricted.extend(h.restricted.then(|| j.finding(targets, None, "hash", 1)));
    }
    out.notes.push("text and file name patterns: run".into());
    out.notes.push(match (tools.ocr, tools.pdf) {
        (false, _) => "OCR of pictures and PDFs: NOT RUN (tesseract not found, or nothing mounted)".into(),
        (true, false) => {
            format!("OCR: run on pictures, NOT on PDFs (pdftoppm not found); {ocr_failed} files failed")
        }
        (true, true) => format!("OCR of pictures and PDFs: run; {ocr_failed} files failed"),
    });
    out.notes.push(match (&cfg.hash_url, tools.hash) {
        (None, _) => "CSAM hash matching: NOT RUN (CSAM_WEBHOOK_URL not set)".into(),
        (_, false) => "CSAM hash matching: NOT RUN (curl not found, or nothing mounted)".into(),
        _ => format!("CSAM hash matching: run; {hash_failed} files could not be checked"),
    });
    out
}

// ------------------------------------------------------------ outside programs

fn have(program: &str) -> bool {
    have_at(Path::new(program))
}

fn have_at(p: &Path) -> bool {
    if p.is_absolute() {
        return p.is_file();
    }
    std::env::var_os("PATH").is_some_and(|v| std::env::split_paths(&v).any(|d| d.join(p).is_file()))
}

/// Run a program and return its exit code and output. Evidence can make one hang.
fn run(cmd: &mut Command, input: &[u8], limit: Option<Duration>) -> Result<(Option<i32>, Vec<u8>)> {
    run_with(cmd, input, limit, Stdio::null())
}

fn run_with(
    cmd: &mut Command,
    input: &[u8],
    limit: Option<Duration>,
    errors: Stdio,
) -> Result<(Option<i32>, Vec<u8>)> {
    let mut c = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(errors).spawn()?;
    // All input here is small enough for the pipe's buffer.
    let _ = c.stdin.take().context("no stdin")?.write_all(input);
    let mut pipe = c.stdout.take().context("no stdout")?;
    let reader = std::thread::spawn(move || {
        let mut b = vec![];
        let _ = pipe.read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = c.try_wait()? {
            break s;
        }
        if limit.is_some_and(|l| start.elapsed() > l) {
            let _ = c.kill();
            let _ = c.wait();
            bail!("timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Ok((status.code(), reader.join().unwrap_or_default()))
}

fn ocr(file: &Path, pdf: bool, tmp: &Path) -> Result<Vec<u8>> {
    let limit = Some(Duration::from_secs(300));
    let one = |f: &Path| -> Result<Vec<u8>> {
        let (code, text) =
            run(Command::new("tesseract").arg(f).args(["stdout", "--psm", "3", "-l", "eng"]), b"", limit)?;
        anyhow::ensure!(code == Some(0), "tesseract failed");
        Ok(text)
    };
    if !pdf {
        return one(file);
    }
    std::fs::create_dir_all(tmp)?;
    let pages = || -> Result<Vec<u8>> {
        let mut c = Command::new("pdftoppm");
        let (code, _) = run(c.args(["-png", "-r", "200"]).arg(file).arg(tmp.join("p")), b"", limit)?;
        anyhow::ensure!(code == Some(0), "pdftoppm failed");
        let mut p: Vec<PathBuf> = std::fs::read_dir(tmp)?.flatten().map(|e| e.path()).collect();
        p.sort();
        let mut text = vec![];
        for p in p {
            text.extend(one(&p)?);
        }
        Ok(text)
    };
    let r = pages();
    let _ = std::fs::remove_dir_all(tmp);
    r
}

/// Ask the configured service. It detects; this only passes the file on.
fn hash_listed(file: &Path, cfg: &Config) -> Result<bool> {
    let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace(['\n', '\r'], " ");
    // Given on stdin, so that the credential does not show in the process list.
    let mut conf = format!("url = \"{}\"\n", quote(cfg.hash_url.as_deref().context("no URL")?));
    for h in cfg.hash_header.iter().map(String::as_str).chain(["Content-Type: application/octet-stream"]) {
        conf += &format!("header = \"{}\"\n", quote(h));
    }
    let mut data = std::ffi::OsString::from("@");
    data.push(file);
    let (code, body) = run(
        Command::new("curl").args(["-q", "-sSf", "-m", "30", "-K", "-", "--data-binary"]).arg(data),
        conf.as_bytes(),
        Some(Duration::from_secs(40)),
    )?;
    anyhow::ensure!(code == Some(0), "no answer");
    let m = |v| Regex::new(&format!(r#""match"\s*:\s*{v}\b"#)).unwrap().is_match(&body);
    anyhow::ensure!(m("true") || m("false"), "unexpected answer");
    Ok(m("true"))
}

/// Directories to give to a scanner: everything but the raw volume images.
fn mounted_dirs(t: &Target) -> Vec<PathBuf> {
    let Some(m) = &t.mount else { return vec![] };
    let names = t.set.volumes.iter().filter(|v| fs_of(v).is_some()).map(|v| m.join(&v.name));
    names.chain([m.join("_deleted")].into_iter().filter(|d| d.is_dir())).collect()
}

/// Trace a path below a mount back to its file and disks.
fn trace(t: &Target, path: &[u8], label: &str, method: &'static str, detail: String) -> Option<Finding> {
    let rel = Path::new(OsStr::from_bytes(path)).strip_prefix(t.mount.as_ref()?).ok()?;
    let mut parts = rel.as_os_str().as_bytes().splitn(2, |&c| c == b'/');
    let (first, rest) = (parts.next()?, parts.next()?);
    if first == b"_raw" {
        let name = rest.strip_suffix(b".img")?;
        let v = t.set.volumes.iter().find(|v| v.name.as_bytes() == name)?;
        let mut disks = BTreeSet::new();
        v.dev.origin(0, v.dev.size(), &mut disks);
        return Some(Finding {
            label: label.into(),
            category: "Malware",
            method,
            detail,
            matches: 1,
            group: t.name.clone(),
            volume: v.name.clone(),
            path: raw::WHOLE.into(),
            ino: 0,
            deleted: false,
            reused: false,
            disks,
        });
    }
    // Programs that write JSON cannot give names that are not UTF-8 exactly.
    let same = |real: &[u8], given: &[u8]| real == given || String::from_utf8_lossy(real).as_bytes() == given;
    let deleted = first == b"_deleted";
    let (volume, inside) = if deleted {
        let mut p = rest.splitn(2, |&c| c == b'/');
        (p.next()?, p.next()?.to_vec())
    } else {
        (first, [b"/", rest].concat())
    };
    let v = t.set.volumes.iter().find(|v| v.name.as_bytes() == volume)?;
    let fs = fs_of(v)?;
    let gone = v.deleted.iter().find(|d| deleted && same(&d.file_name(), &inside));
    let ino = match gone {
        Some(d) => d.attr.ino,
        None => inside.split(|&c| c == b'/').filter(|c| !c.is_empty()).try_fold(ROOT_INO, |i, c| {
            fs.readdir(i).ok()?.into_iter().find(|e| same(&e.name, c)).map(|e| e.ino)
        })?,
    };
    Some(Finding {
        label: label.into(),
        category: "Malware",
        method,
        detail,
        matches: 1,
        group: t.name.clone(),
        volume: v.name.clone(),
        path: inside,
        ino,
        deleted,
        reused: gone.is_some_and(|d| matches!(d.data, Data::Mapped { reused, .. } if reused > 0)),
        disks: disks_of(v, ino, fs.map(ino).ok().as_ref()),
    })
}

/// Run a scanner, unless an earlier run has its complete output.
fn run_once(journal: &Journal, key: &str, c: &mut Command, good: &[i32]) -> Result<(Option<i32>, Vec<u8>)> {
    let old = journal.get(key).and_then(|v| {
        let text = v[1].as_array()?.iter().map(|b| Some(b.as_u64()? as u8)).collect::<Option<_>>()?;
        Some((Some(v[0].as_i64()? as i32), text))
    });
    if let Some(r) = old {
        return Ok(r);
    }
    let r = run(c, b"", None)?;
    if r.0.is_some_and(|c| good.contains(&c)) {
        journal.put(key, json!([r.0, r.1]));
    }
    Ok(r)
}

fn malware(targets: &[Target], cfg: &Config, journal: &Journal, out: &mut Outcome) {
    let what = format!("malware scan ({})", cfg.scanner);
    if !have(&cfg.scanner) || targets.iter().all(|t| t.mount.is_none()) {
        out.notes.push(format!("{what}: NOT RUN (program not found, or nothing mounted)"));
        return;
    }
    let (mut lost, mut trouble) = (0, false);
    for t in targets.iter().filter(|t| t.mount.is_some()) {
        let _w = waiting(&format!("running {what} on {}", t.name));
        let mut c = Command::new(&cfg.scanner);
        c.args(["--infected", "--no-summary"]);
        if !cfg.scanner.ends_with("clamdscan") {
            // Links in the evidence can point at this machine's own files.
            c.args(["-r", "--follow-dir-symlinks=0", "--follow-file-symlinks=0"]);
            c.args(["--max-filesize=50M", "--max-scansize=50M"]);
        }
        match run_once(
            journal,
            &format!("malware {} {:?}", t.vgid, t.mount),
            c.args(mounted_dirs(t)),
            &[0, 1],
        ) {
            // 1 means that something was found.
            Ok((code, text)) => {
                trouble |= !matches!(code, Some(0 | 1));
                for l in text.split(|&c| c == b'\n').filter_map(|l| l.strip_suffix(b" FOUND")) {
                    let Some(i) = l.windows(2).rposition(|w| w == b": ") else { continue };
                    let sig = String::from_utf8_lossy(&l[i + 2..]).into_owned();
                    match trace(t, &l[..i], MALWARE, "clamav", sig) {
                        Some(f) => out.findings.push(f),
                        None => lost += 1,
                    }
                }
            }
            Err(_) => trouble = true,
        }
    }
    let mut n = format!("{what}: run");
    if trouble {
        n += ", but it reported errors, so it may be INCOMPLETE";
    }
    if lost > 0 {
        n += &format!("; {lost} matches could not be traced to a file");
    }
    out.notes.push(n);
}

fn yara(targets: &[Target], cfg: &Config, journal: &Journal, out: &mut Outcome) {
    let Some(rules) = &cfg.yara_rules else {
        return out.notes.push("YARA scan: NOT RUN (YARA_RULES_PATH not set)".into());
    };
    if !have("yara") || targets.iter().all(|t| t.mount.is_none()) {
        return out.notes.push("YARA scan: NOT RUN (yara not found, or nothing mounted)".into());
    }
    let mut files = vec![];
    let mut dirs = vec![rules.clone()];
    while let Some(p) = dirs.pop() {
        if p.is_dir() {
            dirs.extend(std::fs::read_dir(&p).into_iter().flatten().flatten().map(|e| e.path()));
        } else if p == *rules || matches!(extension(p.as_os_str().as_bytes()).as_str(), "yar" | "yara") {
            files.push(p);
        }
    }
    files.sort();
    if files.is_empty() || !rules.exists() {
        return out.notes.push(format!("YARA scan: NOT RUN (no rules in {})", rules.display()));
    }
    let (mut lost, mut trouble) = (0, false);
    for t in targets.iter().filter(|t| t.mount.is_some()) {
        let _w = waiting(&format!("running YARA on {}", t.name));
        for d in mounted_dirs(t) {
            let mut c = Command::new("yara");
            let key = format!("yara {} {}", t.vgid, d.display());
            c.args(["-r", "-N", "-w", "-a", "60"]).args(&files).arg(d);
            match run_once(journal, &key, &mut c, &[0]) {
                Ok((code, text)) => {
                    trouble |= code != Some(0);
                    for l in text.split(|&c| c == b'\n') {
                        let Some(i) = l.iter().position(|&c| c == b' ') else { continue };
                        let rule = String::from_utf8_lossy(&l[..i]).into_owned();
                        match trace(t, &l[i + 1..], YARA, "yara", rule) {
                            Some(f) => out.findings.push(f),
                            None => lost += 1,
                        }
                    }
                }
                Err(_) => trouble = true,
            }
        }
    }
    let mut n = format!("YARA scan: run with {} rule files", files.len());
    if trouble {
        n += ", but it reported errors, so it may be INCOMPLETE";
    }
    if lost > 0 {
        n += &format!("; {lost} matches could not be traced to a file");
    }
    out.notes.push(n);
}

/// Look for credentials with TruffleHog, if it is installed.
///
/// It is told not to verify: that would log in to other people's systems with keys from
/// the evidence, and warn whoever watches them. Its output holds the secrets themselves,
/// so only the kind and place are taken from it.
fn trufflehog(targets: &[Target], cfg: &Config, journal: &Journal, out: &mut Outcome) {
    let what = "TruffleHog credential scan";
    if !have_at(&cfg.trufflehog) || targets.iter().all(|t| t.mount.is_none()) {
        return out.notes.push(format!("{what}: NOT RUN (program not found, or nothing mounted)"));
    }
    // Lines can be marked to be ignored; evidence should not get to decide that.
    let help =
        run(Command::new(&cfg.trufflehog).args(["filesystem", "--help"]), b"", Some(Duration::from_secs(60)));
    let no_ignore = help.is_ok_and(|(_, h)| h.windows(13).any(|w| w == b"no-ignore-tag"));
    // A snap sees only parts of this system.
    let snap = cfg.trufflehog.components().any(|c| c.as_os_str() == "snap");
    let nothing = Regex::new(r#""msg":"finished scanning".*"bytes":0\b"#).expect("log");
    let (mut lost, mut trouble, mut blind, mut raw) = (0, false, false, 0);
    for t in targets {
        let Some(mount) = &t.mount else { continue };
        raw += t.set.volumes.iter().filter(|v| fs_of(v).is_none()).count();
        let key = format!("trufflehog {} {}", t.vgid, mount.display());
        if let Some(old) = journal.get(&key).and_then(Value::as_array) {
            for o in old {
                let (f, kind) = (o[0].as_str().unwrap_or(""), o[1].as_str().unwrap_or(""));
                lost += secret(t, f, kind, o[2].as_u64().unwrap_or(1), o[3].as_u64().unwrap_or(0), out);
            }
            continue;
        }
        let _w = waiting(&format!("running TruffleHog on {}", t.name));
        let mut c = Command::new(&cfg.trufflehog);
        c.args(["filesystem", "--json", "--no-verification", "--no-update"]);
        c.arg(format!("--concurrency={}", cfg.jobs)).args(no_ignore.then_some("--no-ignore-tag"));
        c.args(mounted_dirs(t));
        // Paging space and dumps hold pieces of memory.
        for v in t.set.volumes.iter().filter(|v| fs_of(v).is_none()) {
            c.arg(mount.join("_raw").join(format!("{}.img", v.name)));
        }
        // It unpacks archives into temporary files, which must not stay behind.
        if !snap {
            c.env("TMPDIR", &cfg.tmp);
        }
        let log = cfg.tmp.join("trufflehog.log");
        let started = std::fs::create_dir_all(&cfg.tmp)
            .and_then(|_| std::fs::File::create(&log))
            .map_err(Into::into)
            .and_then(|l| run_with(&mut c, b"", None, l.into()));
        let Ok((code, text)) = started else {
            trouble = true;
            continue;
        };
        // Failures inside a scan show only in its log.
        let log = std::fs::read(&log).unwrap_or_default();
        let nothing = nothing.is_match(&log);
        let failed = code != Some(0) || log.windows(15).any(|w| w == br#""level":"error""#);
        blind |= nothing;
        trouble |= failed;
        let lost_before = lost;
        // (file, kind) -> (matches, first line)
        let mut found: BTreeMap<(String, String), (u64, u64)> = BTreeMap::new();
        for l in text.split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
            let j: serde_json::Value = serde_json::from_slice(l).unwrap_or_default();
            let at = &j["SourceMetadata"]["Data"]["Filesystem"];
            match (at["file"].as_str(), j["DetectorName"].as_str()) {
                (Some(f), Some(kind)) => {
                    let line = at["line"].as_u64().unwrap_or(0);
                    let e = found.entry((f.into(), kind.into())).or_insert((0, line));
                    *e = (e.0 + 1, e.1.min(line));
                }
                _ => lost += 1,
            }
        }
        if !nothing && !failed && lost == lost_before {
            // Kinds and places only, not the secrets.
            journal.put(&key, found.iter().map(|((f, k), (n, l))| json!([f, k, n, l])).collect());
        }
        for ((file, kind), (n, line)) in found {
            lost += secret(t, &file, &kind, n, line, out);
        }
    }
    let mut n = format!(
        "{what}: run ({}) on files and {raw} volumes without a filesystem; credentials NOT tested",
        cfg.trufflehog.display()
    );
    if blind {
        n = format!("{what}: FAILED: {} could not read the files", cfg.trufflehog.display());
    }
    if trouble {
        n += "; it reported errors, so it may be INCOMPLETE";
    }
    if snap && (blind || trouble) {
        n += "; snaps can read /mnt only after `snap connect trufflehog:removable-media`";
    }
    if lost > 0 {
        n += &format!("; {lost} matches could not be traced to a file");
    }
    out.notes.push(n);
}

/// Add what TruffleHog found in a file. Returns how many matches could not be traced.
fn secret(t: &Target, file: &str, kind: &str, n: u64, line: u64, out: &mut Outcome) -> u64 {
    let label = format!("{TRUFFLEHOG}{kind}");
    match trace(t, file.as_bytes(), &label, "trufflehog", format!("first at line {line}")) {
        Some(f) => {
            out.findings.push(Finding { category: "Secrets", matches: n, ..f });
            0
        }
        None => n,
    }
}

/// A file: group, volume, deleted or not, inode.
type FileKey<'a> = (&'a str, &'a str, bool, u64);

/// Findings per label, in the order of the taxonomy: (label, category, files).
pub fn by_label(out: &Outcome) -> Vec<(String, &'static str, usize)> {
    let mut n: BTreeMap<(&str, &str), HashSet<FileKey>> = BTreeMap::new();
    for f in &out.findings {
        n.entry((f.category, &f.label)).or_default().insert((&f.group, &f.volume, f.deleted, f.ino));
    }
    let mut labels: Vec<(String, &'static str)> =
        rules().iter().map(|r| (r.label.to_string(), r.category)).collect();
    labels.extend([(MALWARE.into(), "Malware"), (YARA.into(), "Malware")]);
    let more: BTreeSet<&str> =
        out.findings.iter().map(|f| &*f.label).filter(|l| l.starts_with(TRUFFLEHOG)).collect();
    labels.extend(more.into_iter().map(|l| (l.to_string(), "Secrets")));
    labels
        .into_iter()
        .map(|(l, c)| {
            let files = n.get(&(c, &*l)).map_or(0, HashSet::len);
            (l, c, files)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let rules = rules();
        let n = |label: &str, t: &str| {
            let r = rules.iter().find(|r| r.label.starts_with(label)).unwrap();
            r.count(t.as_bytes())
        };
        assert_eq!(n("A1 -", "a 219-09-9999, 219 09 9998 b"), 2);
        assert_eq!(n("A1 -", "000-12-3456 666-12-3456 901-12-3456 123-00-4567 1219-09-99991"), 0);
        assert_eq!(n("A4", "EIN 12-3456789"), 1);
        assert_eq!(n("A7", "EDIPI: 1234567890"), 1);
        assert_eq!(n("B1", "born 1970-01-31 or 02/28/1981 or 03 Mar 1990"), 3);
        assert_eq!(n("C1i -", "4111 1111 1111 1111, 378282246310005, 6011111111111117"), 3);
        assert_eq!(n("C1i -", "4111 1111 1111 1112, 94111111111111111"), 0);
        assert_eq!(n("C1iii", "021000021"), 1);
        assert_eq!(n("C1iii", "021000022 000000000"), 0);
        assert_eq!(n("C3", "CVV: 123"), 1);
        // The value may be on the next line and in quotes, which the script missed.
        assert_eq!(n("D1", "username: bob\nPassword = 'hunter22'"), 1);
        assert_eq!(n("D3", "PIN: 4321"), 1);
        assert_eq!(n("D3", "shipping 4321"), 0);
        assert_eq!(n("D5", "Employee ID: E12345"), 1);
        assert_eq!(n("D5", "employee identification"), 0);
        assert_eq!(n("AWS", "AKIAIOSFODNN7EXAMPLE"), 1);
        assert_eq!(n("Private", "-----BEGIN RSA PRIVATE KEY-----"), 1);
        assert_eq!(n("API", "api_key = \"abcdefghij0123456789\""), 1);
        let every: HashSet<_> = rules.iter().map(|r| r.category).collect();
        assert_eq!(every.len(), CATEGORIES.len() - 1); // Malware has no pattern
        assert_eq!(rules.len(), 41);
    }
}
