//! Find deleted files whose inodes are still on disk.
//!
//! AIX zeroes an inode's link count on deletion but leaves its size and block
//! pointers, and leaves names behind in freed directory space.

use crate::fs::*;
use anyhow::Result;
use std::collections::HashMap;

pub struct Deleted {
    pub attr: Attr,
    /// Leftover directory entries naming this inode: (directory inode, name).
    /// The inode may have been reused, so a name can belong to an earlier file.
    pub names: Vec<(u64, Vec<u8>)>,
    pub data: Data,
}

#[derive(Debug, PartialEq)]
pub enum Data {
    /// Bytes on disk, and how many of them another file or directory also claims.
    Mapped { bytes: u64, reused: u64 },
    /// The inode no longer leads to any data.
    Lost(String),
}

impl Deleted {
    pub fn is_file(&self) -> bool {
        self.attr.mode & S_IFMT == S_IFREG
    }
    /// Name for the recovered copy; unique because it starts with the inode.
    pub fn file_name(&self) -> Vec<u8> {
        let mut n = self.attr.ino.to_string().into_bytes();
        if let Some((_, name)) = self.names.first() {
            n.push(b'_');
            // Leave room for the inode, separator and suffix within 255 bytes.
            n.extend(name.iter().take(200));
        }
        if matches!(self.data, Data::Mapped { reused, .. } if reused > 0) {
            n.extend(b".REUSED");
        }
        n
    }
}

#[derive(Default)]
pub struct Found {
    pub files: Vec<Deleted>,
    pub notes: Vec<String>,
}

/// Walks every inode in the filesystem, so this takes a while on large ones.
pub fn find(fs: &dyn Fs) -> Result<Found> {
    let mut out = Found::default();
    let (mut dead, mut dirs, mut used) = (vec![], vec![], vec![]);
    let mut unreadable = fs.for_each_inode(&mut |ino, nlink, mode| {
        if mode & S_IFMT == S_IFDIR {
            dirs.push(ino);
        }
        if nlink == 0 {
            dead.push(ino);
        }
        match fs.footprint(ino) {
            Ok(f) => used.extend(f.into_iter().map(|(o, l)| (o, o.saturating_add(l)))),
            Err(_) if nlink > 0 => out.notes.push(format!(
                "live inode {ino} has an unreadable block map; reuse of its blocks cannot be detected"
            )),
            Err(_) => {}
        }
    })?;
    let shared = shared_ranges(&used);
    drop(used);

    let mut names: HashMap<u64, Vec<(u64, Vec<u8>)>> = dead.iter().map(|&i| (i, vec![])).collect();
    for d in dirs {
        // A deleted directory's own entries count as leftovers too.
        let gone = names.contains_key(&d);
        let Ok(s) = fs.scan_dir(d) else { continue };
        for e in s.stale.into_iter().chain(s.entries.into_iter().filter(|_| gone)) {
            if let Some(n) = names.get_mut(&e.ino) {
                if e.name != b"." && e.name != b".." && !n.iter().any(|x| x.1 == e.name) {
                    n.push((d, e.name));
                }
            }
        }
    }

    for ino in dead {
        let Ok(attr) = fs.stat(ino) else {
            unreadable += 1;
            continue;
        };
        let data = match (attr.is_dir(), fs.map(ino)) {
            (true, _) => Data::Mapped { bytes: 0, reused: 0 },
            (_, Err(e)) => Data::Lost(format!("{e:#}")),
            (_, Ok(m)) if m.size > 0 && m.extents.is_empty() && m.inline.is_none() => {
                Data::Lost("block pointers were cleared".into())
            }
            (_, Ok(m)) => {
                let (mut bytes, mut reused) = (0, 0);
                for e in &m.extents {
                    let Src::At(a) = e.src else { continue };
                    let b = a.saturating_add(e.len);
                    bytes += e.len;
                    let from = shared.partition_point(|r| r.1 <= a);
                    for r in shared[from..].iter().take_while(|r| r.0 < b) {
                        reused += r.1.min(b) - r.0.max(a);
                    }
                }
                Data::Mapped { bytes, reused }
            }
        };
        out.files.push(Deleted { attr, names: names.remove(&ino).unwrap_or_default(), data });
    }
    if unreadable > 0 {
        out.notes.push(format!("{unreadable} inodes or inode extents could not be read"));
    }
    Ok(out)
}

/// Sorted, disjoint ranges claimed at least twice. A file's own ranges never overlap,
/// so a deleted file's data in one of these also belongs to something else.
fn shared_ranges(used: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut ev: Vec<(u64, i32)> =
        used.iter().filter(|u| u.0 < u.1).flat_map(|u| [(u.0, 1), (u.1, -1)]).collect();
    ev.sort_unstable();
    let (mut depth, mut out) = (0, vec![]);
    let mut start = 0;
    for (at, d) in ev {
        let was = depth;
        depth += d;
        if was < 2 && depth >= 2 {
            start = at;
        } else if was >= 2 && depth < 2 && start < at {
            out.push((start, at));
        }
    }
    out
}

#[test]
fn shared() {
    // Includes touching ranges (not shared), nesting and triple claims.
    let u = [(0, 10), (10, 20), (15, 40), (18, 19), (30, 35), (50, 60)];
    assert_eq!(shared_ranges(&u), [(15, 20), (30, 35)]);
}
