//! Results kept as they come, so that a run that was stopped can go on from there.

use crate::progress::say;
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;

/// Lines of `["key", value]`. A later line replaces an earlier one with its key.
pub struct Journal {
    file: Option<Mutex<File>>,
    old: HashMap<String, Value>,
}

impl Journal {
    pub fn open(p: &Path) -> Result<Self> {
        let old = look(p);
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(p)
            .with_context(|| format!("opening {}", p.display()))?;
        if !old.is_empty() {
            // The last line may have been cut short.
            f.write_all(b"\n")?;
        }
        Ok(Self { file: Some(Mutex::new(f)), old })
    }

    /// Remembers nothing.
    pub fn none() -> Self {
        Self { file: None, old: HashMap::new() }
    }

    /// What was known when this was opened.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.old.get(key)
    }

    pub fn is_empty(&self) -> bool {
        self.old.is_empty()
    }

    pub fn put(&self, key: &str, v: Value) {
        let Some(f) = &self.file else { return };
        // One write for each line, so that a line is whole even if this process is killed.
        let l = format!("{}\n", Value::from(vec![key.into(), v]));
        let r = f.lock().unwrap().write_all(l.as_bytes());
        if let Err(e) = r {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                say(&format!("WARNING: progress is not being saved, so a stopped run would repeat work: {e}"))
            });
        }
    }

    /// Wait until all of it is on the disk.
    pub fn sync(&self) -> Result<()> {
        if let Some(f) = &self.file {
            f.lock().unwrap().sync_all()?;
        }
        Ok(())
    }
}

/// The contents, for one that may be in use.
pub fn look(p: &Path) -> HashMap<String, Value> {
    read(&std::fs::read(p).unwrap_or_default())
}

fn read(b: &[u8]) -> HashMap<String, Value> {
    b.split(|&c| c == b'\n')
        .filter_map(|l| match serde_json::from_slice(l).ok()? {
            Value::Array(mut a) if a.len() == 2 => {
                let v = a.pop()?;
                Some((a.pop()?.as_str()?.to_string(), v))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn cut_short() {
    let p = std::env::temp_dir().join(format!("aromnt-journal-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    let j = Journal::open(&p).unwrap();
    assert!(j.is_empty());
    j.put("a", 1.into());
    j.put("a", 2.into());
    OpenOptions::new().append(true).open(&p).unwrap().write_all(b"[\"b\", 3").unwrap();
    let j = Journal::open(&p).unwrap();
    j.put("c", 4.into());
    let j = Journal::open(&p).unwrap();
    assert_eq!((j.get("a"), j.get("b"), j.get("c")), (Some(&2.into()), None, Some(&4.into())));
    std::fs::remove_file(&p).unwrap();
}
