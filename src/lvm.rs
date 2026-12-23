//! AIX LVM: original and big volume groups.
//!
//! Layout sources: IBM's GPL EVMS 1.0.0 `aixregmgr` plugin and Linux
//! `block/partitions/aix.c`. Scalable VGs use an undocumented VGDA and are
//! rejected here; callers fall back to scanning for filesystems.

use crate::dev::{be16, be32, text, Dev, ReadAt, Slice};
use anyhow::{bail, ensure, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

const SECTOR: u64 = 512;
const PSN_LVM_REC: u64 = 7;
const PSN_LVM_BACKUP: u64 = 70;
const MAX_VGDA_SECTORS: u32 = 65536;

#[derive(Default)]
pub struct PvRecord {
    pub pvid: [u8; 16],
    pub vgid: [u8; 16],
    pub pv_num: u16,
    pub version: u16,
    pub pp_shift: u16,
    vgda_len: u32,
    vgda_psn: [u32; 2],
}

pub fn hex(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// PVIDs are 8 significant bytes followed by 8 zero bytes.
pub fn pvid(id: &[u8; 16]) -> String {
    hex(&id[..8])
}

/// The disk's LVM record, or None if this is not an AIX physical volume.
pub fn read_pv(dev: &dyn ReadAt) -> Result<Option<PvRecord>> {
    if dev.size() < 128 * SECTOR {
        return Ok(None);
    }
    let ipl = dev.read_vec(0, 512)?;
    for psn in [PSN_LVM_REC, PSN_LVM_BACKUP] {
        let r = dev.read_vec(psn * SECTOR, 512)?;
        if &r[..4] == b"_LVM" {
            return Ok(Some(PvRecord {
                pvid: ipl[128..144].try_into().unwrap(),
                vgid: r[4..20].try_into().unwrap(),
                vgda_len: be32(&r, 24),
                vgda_psn: [be32(&r, 28), be32(&r, 32)],
                pv_num: be16(&r, 44),
                pp_shift: be16(&r, 46),
                version: be16(&r, 60),
            }));
        }
    }
    Ok(None)
}

/// The physical volume that a label found at byte `at` belongs to, with its byte offset.
/// A lone label proves little, so the boot record or the other label must be in place too.
pub fn pv_around(dev: &Dev, at: u64) -> Option<(u64, PvRecord)> {
    // "IBMA" in EBCDIC starts the boot record.
    const IBMA: [u8; 4] = [0xc9, 0xc2, 0xd4, 0xc1];
    let has = |o: u64, m: &[u8]| dev.read_vec(o, 4).is_ok_and(|b| b == m);
    for psn in [PSN_LVM_REC, PSN_LVM_BACKUP] {
        let Some(start) = at.checked_sub(psn * SECTOR) else { continue };
        let other = PSN_LVM_REC + PSN_LVM_BACKUP - psn;
        if has(start, &IBMA) || has(start + other * SECTOR, b"_LVM") {
            let part = Slice { inner: dev.clone(), start, len: dev.size() - start };
            if let Ok(Some(rec)) = read_pv(&part) {
                return Some((start, rec));
            }
        }
    }
    None
}

#[derive(Clone, Copy, Debug)]
pub struct Pp {
    /// Index into `Vg::pvs`.
    pub pv: usize,
    /// Byte offset on that PV.
    pub off: u64,
    pub copy: u8,
    pub state: u8,
}

#[derive(Debug)]
pub struct Lv {
    pub name: String,
    /// Mirror copies of each logical partition, ordered by copy number.
    pub lps: Vec<Vec<Pp>>,
    pub declared_lps: u32,
    pub stripe_shift: u16,
    pub stripe_width: u16,
}

#[derive(Debug)]
pub struct PvInfo {
    pub pvid: [u8; 16],
    pub num: u16,
    pub pp_count: u16,
}

#[derive(Debug)]
pub struct Vg {
    pub vgid: [u8; 16],
    pub big: bool,
    pub pp_size: u64,
    pub timestamp: (u32, u32),
    pub pvs: Vec<PvInfo>,
    pub lvs: Vec<Lv>,
    pub notes: Vec<String>,
}

fn plausible_pv_header(s: &[u8]) -> bool {
    s[..8] != [0; 8]
        && s[8..16] == [0; 8]
        && (1..=32512).contains(&be16(s, 16))
        && be32(s, 20) != 0
        && (1..=1024).contains(&be16(s, 26))
}

fn parse_vgda(v: &[u8], vgid: &[u8; 16]) -> Result<Vg> {
    let sectors = v.len() / 512;
    ensure!(&v[8..24] == vgid, "VGDA belongs to a different volume group");
    let pp_shift = be16(v, 28);
    ensure!((20..=40).contains(&pp_shift), "implausible PP size 2^{pp_shift}");
    let numlvs = be16(v, 24) as usize;
    let numpvs = be16(v, 30) as usize;
    let mut notes = vec![];

    // 256 LV descriptors take 16 sectors and their names 32. Allow for a
    // doubled area, as a 512-LV big VG would need, and let the content decide.
    let is_pvh = |s: usize| plausible_pv_header(&v[s * 512..s * 512 + 32]);
    let Some(lv_sectors) = [16usize, 32].into_iter().find(|n| 1 + n * 3 + 1 < sectors && is_pvh(1 + n))
    else {
        bail!("no physical volume descriptor where one is expected (scalable VG?)")
    };
    let names_at = (sectors - 1 - 2 * lv_sectors) * 512;

    let mut slots: Vec<Option<Lv>> = (0..lv_sectors * 16)
        .map(|i| {
            let e = &v[512 + i * 32..512 + (i + 1) * 32];
            let lps = be32(e, 12);
            (lps != 0).then(|| Lv {
                name: text(&v[names_at + i * 64..names_at + (i + 1) * 64]),
                lps: vec![],
                declared_lps: lps,
                stripe_shift: be16(e, 20),
                stripe_width: be16(e, 22),
            })
        })
        .collect();

    // Descriptors are sector-aligned and followed by a map of 32-byte entries.
    // Removed PVs can leave gaps, so search forward for each one.
    let mut pvs: Vec<PvInfo> = vec![];
    let mut maps: BTreeMap<(usize, u32), Vec<Pp>> = BTreeMap::new();
    let mut s = 1 + lv_sectors;
    while pvs.len() < numpvs && s * 512 < names_at {
        if !is_pvh(s) || pvs.iter().any(|p| p.pvid[..] == v[s * 512..s * 512 + 16]) {
            s += 1;
            continue;
        }
        let h = &v[s * 512..];
        let pp_count = be16(h, 16);
        let first = be32(h, 20) as u64 * SECTOR;
        let bytes = 32 * (1 + pp_count as usize);
        ensure!(s * 512 + bytes <= names_at, "physical partition map runs past the VGDA");
        for i in 0..pp_count as usize {
            let e = &h[32 * (i + 1)..32 * (i + 2)];
            let (lv, lp) = (be16(e, 0) as usize, be32(e, 4));
            if lv == 0 || lp == 0 {
                continue;
            }
            maps.entry((lv - 1, lp - 1)).or_default().push(Pp {
                pv: pvs.len(),
                off: first + ((i as u64) << pp_shift),
                copy: e[8],
                state: e[9],
            });
        }
        pvs.push(PvInfo { pvid: h[..16].try_into().unwrap(), num: be16(h, 26), pp_count });
        s += bytes.div_ceil(512);
    }
    if pvs.len() != numpvs {
        notes.push(format!("VGDA declares {numpvs} PVs but describes {}", pvs.len()));
    }

    let mut orphans = 0;
    for ((lv, lp), mut pps) in maps {
        let Some(Some(l)) = slots.get_mut(lv) else {
            orphans += 1;
            continue;
        };
        ensure!(lp < 1 << 24, "implausible logical partition number {lp}");
        pps.sort_by_key(|p| p.copy);
        if l.lps.len() <= lp as usize {
            l.lps.resize(lp as usize + 1, vec![]);
        }
        l.lps[lp as usize] = pps;
    }
    if orphans > 0 {
        notes.push(format!("{orphans} partitions belong to LVs with no descriptor"));
    }
    let mut lvs = vec![];
    for (i, mut l) in slots.into_iter().enumerate().filter_map(|(i, l)| Some((i, l?))) {
        if l.name.is_empty() || l.name.contains('/') || l.name.starts_with('.') {
            notes.push(format!("LV #{} has an unusable name {:?}", i + 1, l.name));
            l.name = format!("lv{}", i + 1);
        }
        if l.lps.len() != l.declared_lps as usize {
            notes.push(format!(
                "{}: descriptor says {} LPs, partition map has {}",
                l.name,
                l.declared_lps,
                l.lps.len()
            ));
        }
        if l.stripe_width > 1 {
            notes.push(format!("{}: striped; layout support is unverified", l.name));
        }
        if l.lps.iter().any(|c| c.windows(2).any(|w| w[0].state != w[1].state)) {
            notes.push(format!(
                "{}: mirror copies differ in state, one may be stale; compare with --mirror",
                l.name
            ));
        }
        lvs.push(l);
    }
    if lvs.len() != numlvs {
        notes.push(format!("VGDA declares {numlvs} LVs but describes {}", lvs.len()));
    }
    Ok(Vg {
        vgid: *vgid,
        big: be16(v, 36) != 0,
        pp_size: 1 << pp_shift,
        timestamp: (be32(v, 0), be32(v, 4)),
        pvs,
        lvs,
        notes,
    })
}

/// Parse every VGDA copy on every disk of one VG and keep the newest good one.
pub fn read_vg(disks: &[(&PvRecord, &dyn ReadAt)]) -> Result<Vg> {
    let (mut best, mut errs): (Option<Vg>, Vec<String>) = (None, vec![]);
    for (rec, dev) in disks {
        for (copy, &psn) in rec.vgda_psn.iter().enumerate().filter(|(_, &p)| p != 0) {
            let one = || -> Result<Vg> {
                ensure!((51..=MAX_VGDA_SECTORS).contains(&rec.vgda_len), "implausible VGDA length");
                let v = dev.read_vec(psn as u64 * SECTOR, rec.vgda_len as usize * 512)?;
                ensure!(v[..8] == v[v.len() - 512..][..8], "header and trailer timestamps differ");
                parse_vgda(&v, &rec.vgid)
            };
            match one() {
                Ok(vg) if best.as_ref().is_none_or(|b| vg.timestamp > b.timestamp) => best = Some(vg),
                Ok(_) => {}
                Err(e) => errs.push(format!("PV {} VGDA copy {}: {e:#}", pvid(&rec.pvid), copy + 1)),
            }
        }
    }
    match best {
        Some(mut vg) => {
            vg.notes.extend(errs);
            Ok(vg)
        }
        None if errs.is_empty() => bail!("the LVM record points to no VGDA"),
        None => bail!("{}", errs.join("; ")),
    }
}

/// A logical volume assembled from whichever PVs were supplied.
pub struct LvDev {
    lps: Vec<Vec<Pp>>,
    disks: Vec<Option<Dev>>,
    pp_size: u64,
    /// (log2 strip size, width)
    stripe: Option<(u16, u64)>,
    mirror: Option<usize>,
}

impl LvDev {
    pub fn new(vg: &Vg, lv: &Lv, disks: Vec<Option<Dev>>, mirror: Option<usize>) -> Result<Self> {
        let stripe = (lv.stripe_width > 1).then_some((lv.stripe_shift, lv.stripe_width as u64));
        if let Some((sh, w)) = stripe {
            ensure!(sh >= 9 && 1u64 << sh <= vg.pp_size, "implausible stripe size 2^{sh}");
            ensure!((lv.lps.len() as u64).is_multiple_of(w), "striped LV has a partial stripe group");
        }
        Ok(Self { lps: lv.lps.clone(), disks, pp_size: vg.pp_size, stripe, mirror })
    }

    /// LPs with no readable copy among the supplied disks.
    pub fn missing(&self) -> usize {
        self.lps.iter().filter(|c| !c.iter().any(|p| self.disks[p.pv].is_some())).count()
    }

    /// (LP index, offset in LP, contiguous bytes)
    fn locate(&self, off: u64) -> (usize, u64, u64) {
        match self.stripe {
            None => {
                let o = off % self.pp_size;
                ((off / self.pp_size) as usize, o, self.pp_size - o)
            }
            Some((sh, w)) => {
                let (strip, rem) = (off >> sh, off & ((1 << sh) - 1));
                let per_lp = self.pp_size >> sh;
                let (row, col) = (strip / w, strip % w);
                let lp = row / per_lp * w + col;
                (lp as usize, ((row % per_lp) << sh) + rem, (1 << sh) - rem)
            }
        }
    }
}

impl ReadAt for LvDev {
    fn size(&self) -> u64 {
        self.lps.len() as u64 * self.pp_size
    }
    fn origin(&self, off: u64, len: u64, out: &mut BTreeSet<PathBuf>) {
        let end = off.saturating_add(len).min(self.size());
        let mut off = off;
        while off < end {
            let (lp, o, run) = self.locate(off);
            for (i, pp) in self.lps[lp].iter().enumerate() {
                if self.mirror.is_none_or(|m| m == i) {
                    if let Some(d) = &self.disks[pp.pv] {
                        d.origin(pp.off + o, run.min(end - off), out);
                    }
                }
            }
            off += run;
        }
    }
    fn read_at(&self, mut off: u64, mut buf: &mut [u8]) -> Result<()> {
        ensure!(
            off.checked_add(buf.len() as u64).is_some_and(|e| e <= self.size()),
            "read past the end of volume"
        );
        while !buf.is_empty() {
            let (lp, o, run) = self.locate(off);
            let n = run.min(buf.len() as u64) as usize;
            let (head, tail) = buf.split_at_mut(n);
            let mut err = None;
            let mut ok = false;
            for (i, pp) in self.lps[lp].iter().enumerate() {
                if self.mirror.is_some_and(|m| m != i) {
                    continue;
                }
                let Some(d) = &self.disks[pp.pv] else { continue };
                match d.read_at(pp.off + o, head) {
                    Ok(()) => {
                        ok = true;
                        break;
                    }
                    Err(e) => err = Some(e),
                }
            }
            if !ok {
                return Err(err.unwrap_or_else(|| {
                    anyhow::anyhow!("logical partition {} is not on any supplied disk", lp + 1)
                }));
            }
            off += n as u64;
            buf = tail;
        }
        Ok(())
    }
}
