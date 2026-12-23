//! Search what is not in any file: volumes without a filesystem, such as paging space and
//! dumps, and the parts of filesystems that no live file uses.
//!
//! Only runs of readable text are searched. Results have a byte offset instead of a name.

use crate::dev::ReadAt;
use crate::hunt::{self, Level, Sign};
use crate::journal::Journal;
use crate::pii::{self, Finding, Target};
use crate::pii_report::{disk_line, Ids};
use crate::progress::{say, Progress, Work};
use crate::volumes::Volume;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

/// Shown as the path of something found in a volume without a filesystem.
pub const WHOLE: &str = "(the volume itself)";
/// The same for a filesystem.
pub const FREE: &str = "(free space)";

const PIECE: u64 = 4 << 20;
/// Read before and after a piece, for matches that cross its ends.
const BEFORE: u64 = 64;
const AFTER: u64 = 4096;
/// Shorter runs of text are mostly chance.
const MIN_TEXT: usize = 8;
/// So are shorter matches, such as "W2", when they are not in a document.
const MIN_MATCH: usize = 6;
/// Offsets kept for each kind of data, in each piece and in all of a volume.
const KEEP_PIECE: usize = 20;
const KEEP: usize = 1000;
const MAX_COMMANDS: usize = 200;

#[derive(Default)]
pub struct Outcome {
    pub findings: Vec<Finding>,
    pub signs: Vec<Sign>,
    /// Where the matches are.
    pub places: Vec<Match>,
    pub notes: Vec<String>,
}

pub struct Match {
    pub label: &'static str,
    pub group: String,
    pub volume: String,
    pub area: &'static str,
    pub offset: u64,
    pub len: u64,
    pub disks: BTreeSet<PathBuf>,
}

struct Area<'a> {
    group: &'a str,
    v: &'a Volume,
    name: &'static str,
    parts: Vec<(u64, u64)>,
}

/// Number of matches, and offset and length of the first ones.
type Seen = (u64, Vec<(u64, u64)>);

#[derive(Default)]
struct Hits {
    /// By rule.
    data: BTreeMap<usize, Seen>,
    /// (offset, command, line)
    commands: Vec<(u64, usize, Vec<u8>)>,
    unreadable: u64,
}

impl Hits {
    fn save(&self) -> Value {
        json!([self.data.iter().collect::<Vec<_>>(), self.commands, self.unreadable])
    }
    fn load(v: &Value) -> Option<Self> {
        let pairs = |v: &Value| -> Option<Vec<(u64, u64)>> {
            v.as_array()?.iter().map(|p| Some((p[0].as_u64()?, p[1].as_u64()?))).collect()
        };
        let data = v[0].as_array()?.iter();
        let data = data.map(|d| Some((d[0].as_u64()? as usize, (d[1][0].as_u64()?, pairs(&d[1][1])?))));
        let commands = v[1].as_array()?.iter().map(|c| {
            let text = c[2].as_array()?.iter().map(|b| Some(b.as_u64()? as u8)).collect::<Option<_>>()?;
            Some((c[0].as_u64()?, c[1].as_u64()? as usize, text))
        });
        Some(Self {
            data: data.collect::<Option<_>>()?,
            commands: commands.collect::<Option<_>>()?,
            unreadable: v[2].as_u64()?,
        })
    }
}

/// What lies between `used`, which is sorted here, up to `size`.
fn gaps(mut used: Vec<(u64, u64)>, size: u64) -> Vec<(u64, u64)> {
    used.sort_unstable();
    let (mut at, mut out) = (0, vec![]);
    for (o, l) in used {
        if o > at && at < size {
            out.push((at, o.min(size) - at));
        }
        at = at.max(o.saturating_add(l));
    }
    if at < size {
        out.push((at, size - at));
    }
    out
}

/// Runs of printable text with their offsets.
fn runs(b: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut at = 0;
    b.split(|&c| !matches!(c, b' '..=b'~' | b'\t' | b'\n' | b'\r')).filter_map(move |r| {
        let start = at;
        at += r.len() + 1;
        (r.len() >= MIN_TEXT).then_some((start, r))
    })
}

/// Read all that can be read; the rest is left as zeros.
fn read(dev: &dyn ReadAt, at: u64, len: u64) -> (Vec<u8>, u64) {
    let (mut b, mut bad) = (vec![0; len as usize], 0);
    if dev.read_at(at, &mut b).is_err() {
        for (n, part) in b.chunks_mut(64 << 10).enumerate() {
            if dev.read_at(at + ((n as u64) << 16), part).is_err() {
                part.fill(0);
                bad += part.len() as u64;
            }
        }
    }
    (b, bad)
}

fn areas<'a>(targets: &'a [Target], notes: &mut Vec<String>) -> Vec<Area<'a>> {
    let mut out = vec![];
    for t in targets {
        for v in &t.set.volumes {
            let size = v.dev.size();
            let Some(Ok(fs)) = &v.fs else {
                out.push(Area { group: &t.name, v, name: WHOLE, parts: vec![(0, size)] });
                continue;
            };
            let (mut used, mut unknown) = (vec![], 0);
            let bad = fs.for_each_inode(&mut |ino, links, _| {
                if links > 0 {
                    match fs.footprint(ino) {
                        Ok(f) => used.extend(f),
                        Err(_) => unknown += 1,
                    }
                }
            });
            if unknown > 0 || !matches!(bad, Ok(0)) {
                notes.push(format!(
                    "{}/{}: some inodes could not be read, so blocks of live files may count as free space",
                    t.name, v.name
                ));
            }
            out.push(Area { group: &t.name, v, name: FREE, parts: gaps(used, size) });
        }
    }
    out
}

/// How much there is to search, roughly: free space is not known yet.
pub fn amount(targets: &[Target]) -> u64 {
    targets.iter().flat_map(|t| &t.set.volumes).map(|v| v.dev.size()).sum()
}

pub fn scan(targets: &[Target], jobs: usize, data: bool, commands: bool, journal: &Journal) -> Outcome {
    let mut out = Outcome::default();
    say("finding space that no live file uses");
    let areas = areas(targets, &mut out.notes);
    let rules: Vec<_> = pii::rules().into_iter().filter(|r| data && r.reads_contents()).collect();
    // The rest are ordinary words in programs and manuals.
    let commands: Vec<_> =
        hunt::commands().into_iter().filter(|c| commands && c.level == Level::High).collect();
    let mut pieces = vec![];
    for (n, a) in areas.iter().enumerate() {
        for &(from, len) in &a.parts {
            let end = from + len;
            pieces.extend((from..end).step_by(PIECE as usize).map(|at| (n, from, at, end)));
        }
    }
    let total: u64 = areas.iter().flat_map(|a| &a.parts).map(|p| p.1).sum();

    let examine = |&(n, from, at, end): &(usize, u64, u64, u64)| -> Hits {
        let mut h = Hits::default();
        let start = at.saturating_sub(BEFORE).max(from);
        let stop = (at + PIECE).min(end);
        let (b, bad) = read(&*areas[n].v.dev, start, (stop + AFTER).min(end) - start);
        h.unreadable = bad;
        if b.iter().all(|&c| c == 0) {
            return h;
        }
        let mine = |o: u64| (at..stop).contains(&o);
        let mut found: BTreeMap<usize, Seen> = BTreeMap::new();
        for (r_at, r) in runs(&b) {
            let r_at = start + r_at as u64;
            for (i, rule) in rules.iter().enumerate() {
                for (s, e) in rule.find(r).filter(|m| m.1 - m.0 >= MIN_MATCH && mine(r_at + m.0 as u64)) {
                    let f = found.entry(i).or_default();
                    f.0 += 1;
                    if f.1.len() < KEEP_PIECE {
                        f.1.push((r_at + s as u64, (e - s) as u64));
                    }
                }
            }
            for (i, c) in commands.iter().enumerate().filter(|(_, c)| c.re.is_match(r)) {
                let mut l_at = r_at;
                for l in r.split(|&c| c == b'\n') {
                    if mine(l_at) && c.re.is_match(l) {
                        h.commands.push((l_at, i, l[..l.len().min(1000)].to_vec()));
                    }
                    l_at += l.len() as u64 + 1;
                }
            }
        }
        h.data = found;
        h
    };

    let mut all = vec![];
    let mut before = 0;
    pieces.retain(|&(n, from, at, end)| {
        let Some(h) = journal.get(&format!("{n}:{from}:{at}")).and_then(Hits::load) else { return true };
        all.push((n, at, h));
        before += (end - at).min(PIECE);
        false
    });
    if before > 0 {
        say(&format!("raw scan: {} MiB were searched by an earlier run", before >> 20));
    }
    let progress = Progress::new("raw scan".into(), Work::Raw, total, before);
    let (next, all) = (AtomicUsize::new(0), Mutex::new(all));
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                while let Some(p) = pieces.get(next.fetch_add(1, Relaxed)) {
                    let h = examine(p);
                    if h.unreadable == 0 {
                        journal.put(&format!("{}:{}:{}", p.0, p.1, p.2), h.save());
                    }
                    all.lock().unwrap().push((p.0, p.2, h));
                    progress.add((p.3 - p.2).min(PIECE));
                }
            });
        }
    });
    drop(progress);
    let mut all = all.into_inner().unwrap();
    all.sort_by_key(|h| (h.0, h.1));

    let disks = |a: &Area, o, l| {
        let mut d = BTreeSet::new();
        a.v.dev.origin(o, l, &mut d);
        d
    };
    let mut unreadable = 0;
    // (area, rule) -> (matches, offsets)
    let mut data: BTreeMap<(usize, usize), Seen> = BTreeMap::new();
    // (area, command, text) -> (times, first offset)
    let mut lines: BTreeMap<(usize, usize, String), (u64, u64)> = BTreeMap::new();
    for (n, _, h) in all {
        unreadable += h.unreadable;
        for (i, (count, places)) in h.data {
            let d = data.entry((n, i)).or_default();
            d.0 += count;
            d.1.extend(places.into_iter().take(KEEP.saturating_sub(d.1.len())));
        }
        for (o, i, l) in h.commands {
            lines.entry((n, i, hunt::shown(&l))).or_insert((0, o)).0 += 1;
        }
    }
    for ((n, i), (count, places)) in data {
        let (a, r) = (&areas[n], &rules[i]);
        let mut on = BTreeSet::new();
        for &(offset, len) in &places {
            let disks = disks(a, offset, len);
            on.extend(disks.iter().cloned());
            out.places.push(Match {
                label: r.label,
                group: a.group.into(),
                volume: a.v.name.clone(),
                area: a.name,
                offset,
                len,
                disks,
            });
        }
        out.findings.push(Finding {
            label: r.label.into(),
            category: r.category,
            method: "raw",
            detail: format!("first at byte {}", places[0].0),
            matches: count,
            group: a.group.into(),
            volume: a.v.name.clone(),
            path: a.name.into(),
            ino: 0,
            deleted: false,
            reused: false,
            disks: on,
        });
    }
    let mut listed = vec![0; areas.len()];
    for ((n, i, text), (times, at)) in lines {
        listed[n] += 1;
        if listed[n] > MAX_COMMANDS {
            continue;
        }
        let a = &areas[n];
        out.signs.push(Sign {
            // Manuals and scripts hold such lines too, and here nothing shows which it was.
            level: Level::Medium,
            kind: "suspicious command in raw data",
            detail: format!("{} (byte {at}, {times} times): {text}", commands[i].what),
            group: a.group.into(),
            volume: a.v.name.clone(),
            path: a.name.into(),
            ino: 0,
            time: None,
            deleted: false,
            disks: disks(a, at, 1),
        });
    }
    for (a, n) in areas.iter().zip(listed).filter(|(_, n)| *n > MAX_COMMANDS) {
        out.notes.push(format!(
            "{}/{} {}: {n} suspicious commands, {MAX_COMMANDS} listed",
            a.group, a.v.name, a.name
        ));
    }
    let volumes: Vec<String> =
        areas.iter().filter(|a| a.name == WHOLE).map(|a| format!("{}/{}", a.group, a.v.name)).collect();
    out.notes.push(format!(
        "volumes without a filesystem ({}) and free space, which includes deleted files: {} MiB searched, \
         {unreadable} bytes unreadable",
        if volumes.is_empty() { "none".into() } else { volumes.join(", ") },
        total.div_ceil(1 << 20)
    ));
    out
}

/// The offsets, for looking at the matches in the `_raw` images.
pub fn write_places(o: &Outcome, ids: &Ids, out: &mut dyn Write) -> Result<()> {
    writeln!(out, "type\tgroup\tvolume\tarea\tbyte_offset\tlength\tdisks")?;
    for p in &o.places {
        let on: Vec<String> = p.disks.iter().map(|d| disk_line(d, ids)).collect();
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            p.label,
            p.group,
            p.volume.replace(['\t', '\n'], " "),
            p.area,
            p.offset,
            p.len,
            on.join("; ").replace(['\t', '\n'], " ")
        )?;
    }
    Ok(())
}

#[test]
fn pieces_of_a_volume() {
    assert_eq!(gaps(vec![(10, 5), (0, 4), (12, 10), (90, 50)], 100), [(4, 6), (22, 68)]);
    assert_eq!(gaps(vec![], 7), [(0, 7)]);
    assert!(gaps(vec![(0, u64::MAX)], 7).is_empty());
    let r: Vec<_> = runs(b"\0\0long enough\x01short\0another one").collect();
    assert_eq!(r, [(2, &b"long enough"[..]), (20, b"another one")]);
}
