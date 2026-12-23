//! What identifies a disk outside this machine: WWN, LUN, serial number.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskId {
    /// As given or discovered, for example /dev/mapper/mpatha.
    pub path: PathBuf,
    /// Kernel device name, for example dm-3, and its major:minor number.
    pub block: Option<String>,
    pub number: Option<String>,
    pub wwn: Vec<String>,
    /// SCSI host:channel:target:LUN of the disk, or of each multipath path.
    pub lun: Vec<String>,
    pub serial: Vec<String>,
    pub model: Option<String>,
    /// Names under /dev/disk/by-id.
    pub links: Vec<PathBuf>,
}

fn text(p: &Path) -> Option<String> {
    let s = String::from_utf8_lossy(&fs::read(p).ok()?)
        .split(|c: char| c.is_control() || c.is_whitespace())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    (!s.is_empty()).then_some(s)
}

fn add(to: &mut Vec<String>, s: Option<String>) {
    if let Some(s) = s.filter(|s| !to.contains(s)) {
        to.push(s);
    }
}

impl DiskId {
    pub fn of(path: &Path) -> Self {
        let mut d = Self { path: path.into(), ..Self::default() };
        let Ok(real) = path.canonicalize() else { return d };
        let Ok(name) = real.strip_prefix("/dev") else { return d };
        let name = name.to_string_lossy().replace('/', "!");
        d.read(Path::new("/sys/class/block"), &name);
        for e in fs::read_dir("/dev/disk/by-id").into_iter().flatten().flatten() {
            if e.path().canonicalize().is_ok_and(|r| r == real) {
                d.links.push(e.path());
            }
        }
        d.links.sort();
        d
    }

    /// `sys` is /sys/class/block.
    pub fn read(&mut self, sys: &Path, name: &str) {
        let dir = sys.join(name);
        if !dir.exists() {
            return;
        }
        self.block = Some(name.replace('!', "/"));
        self.number = text(&dir.join("dev"));
        // A partition is identified by the disk it is on.
        let disk = match (dir.join("partition").exists(), dir.canonicalize()) {
            (true, Ok(p)) => p.parent().map_or(dir.clone(), Path::to_path_buf),
            _ => dir.clone(),
        };
        self.hardware(&disk);
        // Device-mapper: the identity is that of the disks underneath.
        let mut slaves: Vec<_> =
            fs::read_dir(dir.join("slaves")).into_iter().flatten().flatten().map(|e| e.path()).collect();
        slaves.sort();
        for s in &slaves {
            self.hardware(s);
        }
        if self.wwn.is_empty() {
            // "mpath-3" and then the NAA identifier.
            let id = text(&dir.join("dm/uuid"))
                .and_then(|u| u.strip_prefix("mpath-3").map(|i| format!("naa.{i}")));
            add(&mut self.wwn, id);
        }
    }

    fn hardware(&mut self, dir: &Path) {
        let dev = dir.join("device");
        add(&mut self.wwn, text(&dev.join("wwid")).or_else(|| text(&dir.join("wwid"))));
        let scsi = dev.canonicalize().ok().and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned()));
        add(&mut self.lun, scsi.filter(|s| s.split(':').count() == 4));
        // Page 0x80 has a 4-byte header before the serial number.
        let vpd = fs::read(dev.join("vpd_pg80")).ok().and_then(|b| {
            let s = String::from_utf8_lossy(b.get(4..)?).trim_matches(['\0', ' ']).to_string();
            (!s.is_empty()).then_some(s)
        });
        add(
            &mut self.serial,
            vpd.or_else(|| text(&dev.join("serial"))).or_else(|| text(&dir.join("serial"))),
        );
        if self.model.is_none() {
            let m = [text(&dev.join("vendor")).filter(|v| !v.starts_with("0x")), text(&dev.join("model"))];
            let m: Vec<String> = m.into_iter().flatten().collect();
            self.model = (!m.is_empty()).then(|| m.join(" "));
        }
    }

    pub fn wwns(&self) -> String {
        or_none(&self.wwn)
    }
    /// LUN numbers with their SCSI addresses.
    pub fn luns(&self) -> String {
        let l: Vec<String> =
            self.lun.iter().map(|a| format!("{} ({a})", a.rsplit(':').next().unwrap_or("?"))).collect();
        or_none(&l)
    }
    pub fn block_id(&self) -> String {
        match (&self.block, &self.number) {
            (Some(b), Some(n)) => format!("{b} ({n})"),
            (Some(b), None) => b.clone(),
            _ => "image file".into(),
        }
    }

    /// One "name: value" line for each thing known.
    pub fn lines(&self) -> Vec<String> {
        let mut l = vec![format!("block device: {}", self.block_id())];
        if self.block.is_some() {
            l.push(format!("WWN: {}", self.wwns()));
            l.push(format!("LUN: {}", self.luns()));
            l.push(format!("serial: {}", or_none(&self.serial)));
        }
        l.extend(self.model.iter().map(|m| format!("model: {m}")));
        l.extend(self.links.iter().map(|p| format!("also: {}", p.display())));
        l
    }
}

fn or_none(v: &[String]) -> String {
    if v.is_empty() {
        "not reported by the device".into()
    } else {
        v.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn scsi_and_multipath() {
        let t = std::env::temp_dir().join(format!("aromnt-sys-{}", std::process::id()));
        let put = |p: &str, b: &[u8]| {
            let p = t.join(p);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b).unwrap();
        };
        for (disk, addr) in [("sdb", "2:0:0:5"), ("sdc", "3:0:1:5")] {
            put(&format!("hw/{addr}/wwid"), b"naa.60050768018085d3f000000000000abc\n");
            put(&format!("hw/{addr}/vendor"), b"IBM     \n");
            put(&format!("hw/{addr}/model"), b"2145            \n");
            put(&format!("hw/{addr}/vpd_pg80"), b"\0\x80\0\x0802006420");
            put(&format!("block/{disk}/dev"), b"8:16\n");
            symlink(t.join("hw").join(addr), t.join(format!("block/{disk}/device"))).unwrap();
        }
        put("block/dm-3/dev", b"253:3\n");
        put("block/dm-3/dm/uuid", b"mpath-360050768018085d3f000000000000abc\n");
        fs::create_dir_all(t.join("block/dm-3/slaves")).unwrap();
        for d in ["sdb", "sdc"] {
            symlink(t.join("block").join(d), t.join("block/dm-3/slaves").join(d)).unwrap();
        }
        let mut one = DiskId::default();
        one.read(&t.join("block"), "sdb");
        assert_eq!(one.wwn, ["naa.60050768018085d3f000000000000abc"]);
        assert_eq!(one.luns(), "5 (2:0:0:5)");
        assert_eq!(one.serial, ["02006420"]);
        assert_eq!(one.model.as_deref(), Some("IBM 2145"));
        let mut mp = DiskId::default();
        mp.read(&t.join("block"), "dm-3");
        assert_eq!(mp.wwn, one.wwn);
        assert_eq!(mp.luns(), "5 (2:0:0:5), 5 (3:0:1:5)");
        assert_eq!(mp.block_id(), "dm-3 (253:3)");
        fs::remove_dir_all(t.join("block/dm-3/slaves")).unwrap();
        let mut alone = DiskId::default();
        alone.read(&t.join("block"), "dm-3");
        assert_eq!(alone.wwn, one.wwn);
        fs::remove_dir_all(t).unwrap();
    }
}
