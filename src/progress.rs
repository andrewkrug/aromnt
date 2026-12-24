//! What is being done, how long it will take, and a log of both.

use std::fs::File;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Kinds of work whose amount is known beforehand. All are counted in bytes but `Files`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Work {
    Raw,
    Files,
    Hash,
    Copy,
    Verify,
    Pack,
    Upload,
}
const KINDS: [Work; 7] =
    [Work::Raw, Work::Files, Work::Hash, Work::Copy, Work::Verify, Work::Pack, Work::Upload];

struct State {
    log: Option<File>,
    /// Work announced and not finished.
    todo: [u64; 7],
    /// Per second, as measured in this run.
    rate: [Option<f64>; 7],
    /// Announced work of unknown length.
    untimed: Vec<String>,
}

static STATE: Mutex<State> = Mutex::new(State { log: None, todo: [0; 7], rate: [None; 7], untimed: vec![] });

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Show a line on the terminal, and add it to the log with the time.
pub fn say(s: &str) {
    // A closed terminal must not stop the run.
    let _ = writeln!(std::io::stderr(), "{s}");
    if let Some(f) = &mut state().log {
        let _ = writeln!(f, "{} {s}", clock(0, true));
    }
}

/// Log to this file from now on, or to none.
pub fn log_to(f: Option<File>) {
    state().log = f;
}

pub fn plan(w: Work, amount: u64) {
    state().todo[w as usize] += amount;
}

pub fn plan_untimed(what: &str) {
    state().untimed.push(what.into());
}

/// Used until there is a measurement: ordinary disks, and what one processor does.
fn guess(w: Work) -> f64 {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get()) as f64;
    let mib = match w {
        Work::Files => return 300.0,
        Work::Hash => 300.0,
        Work::Copy => (cpus * 50.0).min(300.0),
        Work::Raw => (cpus.min(8.0) * 60.0).min(300.0),
        Work::Verify => (cpus * 100.0).min(300.0),
        Work::Pack => 5.0,
        Work::Upload => 50.0,
    };
    mib * 1048576.0
}

impl State {
    fn seconds(&self) -> f64 {
        KINDS
            .iter()
            .map(|&k| self.todo[k as usize] as f64 / self.rate[k as usize].unwrap_or_else(|| guess(k)))
            .sum()
    }
    fn except(&self) -> String {
        if self.untimed.is_empty() {
            String::new()
        } else {
            format!(", not counting {}", self.untimed.join(" and "))
        }
    }
}

/// Say how long all announced work will take, before any of it is measured.
pub fn announce() {
    let s = state();
    let (secs, except) = (s.seconds(), s.except());
    drop(s);
    say(&format!(
        "estimate for all searches and images: {}{except}. It gets better as work is done",
        when(secs)
    ));
}

/// "about 1 h 20 min (at 14:32 CET)"
fn when(secs: f64) -> String {
    let secs = secs.min(1e8) as i64;
    let m = (secs + 59) / 60;
    let long = match m {
        0 | 1 => "1 min".to_string(),
        2..=59 => format!("{m} min"),
        _ => format!("{} h {} min", m / 60, m % 60),
    };
    match clock(secs, false) {
        c if c.is_empty() => format!("about {long}"),
        c => format!("about {long} (at {c})"),
    }
}

/// Local date and time.
pub fn now() -> String {
    clock(0, true)
}

/// Local time some seconds from now, with the date if it is another day or `full`.
fn clock(_after: i64, _full: bool) -> String {
    #[cfg(target_os = "linux")]
    // SAFETY: each call gets buffers that are valid for the length given.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let then = now + _after as libc::time_t;
        let (mut a, mut b): (libc::tm, libc::tm) = (std::mem::zeroed(), std::mem::zeroed());
        libc::localtime_r(&now, &mut a);
        libc::localtime_r(&then, &mut b);
        let f = match (_full, (a.tm_year, a.tm_yday) == (b.tm_year, b.tm_yday)) {
            (true, _) => c"%Y-%m-%d %H:%M:%S %Z",
            (_, true) => c"%H:%M %Z",
            _ => c"%b %e, %H:%M %Z",
        };
        let mut out = [0u8; 64];
        let n = libc::strftime(out.as_mut_ptr().cast(), out.len(), f.as_ptr(), &b);
        String::from_utf8_lossy(&out[..n]).into_owned()
    }
    #[cfg(not(target_os = "linux"))]
    String::new()
}

/// One piece of work. Finished when dropped, whether it succeeded or not.
pub struct Progress {
    what: String,
    work: Work,
    size: u64,
    /// Done by an earlier run.
    before: u64,
    done: AtomicU64,
    start: Instant,
    next: Mutex<Instant>,
}

impl Progress {
    pub fn new(what: String, work: Work, size: u64, before: u64) -> Self {
        let next = Mutex::new(Instant::now() + Duration::from_secs(5));
        if matches!(work, Work::Raw | Work::Files) {
            // Done in one go, and announced before the amount was known exactly.
            state().todo[work as usize] = size.saturating_sub(before);
        }
        Self { what, work, size, before, done: AtomicU64::new(0), start: Instant::now(), next }
    }

    fn rate(&self) -> Option<f64> {
        let (n, t) = (self.done.load(Relaxed) as f64, self.start.elapsed().as_secs_f64());
        (n > 0.0 && t >= 1.0).then(|| n / t)
    }

    pub fn add(&self, n: u64) {
        self.done.fetch_add(n, Relaxed);
        let Ok(mut next) = self.next.try_lock() else { return };
        if Instant::now() < *next {
            return;
        }
        *next = Instant::now() + Duration::from_secs(30);
        if let Some(l) = self.line() {
            say(&l);
        }
    }

    fn line(&self) -> Option<String> {
        let rate = self.rate()?;
        let fresh = self.done.load(Relaxed);
        let done = (self.before + fresh).min(self.size);
        let left = (self.size - done) as f64 / rate;
        let k = self.work as usize;
        let mut s = state();
        s.rate[k] = Some(rate);
        // What is announced includes this, unless nothing was announced.
        let all = s.seconds() - s.todo[k].min(fresh) as f64 / rate;
        let except = s.except();
        drop(s);
        let (of, speed) = if self.work == Work::Files {
            (format!("{} files", self.size), format!("{rate:.0} files/s"))
        } else {
            (gib(self.size), format!("{:.0} MiB/s", rate / 1048576.0))
        };
        let mut l = format!(
            "{}: {}% of {of}, {speed}, done in {}",
            self.what,
            done as u128 * 100 / self.size.max(1) as u128,
            when(left)
        );
        if all > left + 60.0 {
            l += &format!("; everything in {}{except}", when(all));
        }
        Some(l)
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        let mut s = state();
        let k = self.work as usize;
        s.rate[k] = self.rate().or(s.rate[k]);
        s.todo[k] = s.todo[k].saturating_sub(self.size - self.before.min(self.size));
    }
}

pub fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
}

/// Shows every minute that something of unknown length still runs, until dropped.
pub struct Waiting(Arc<AtomicBool>);

pub fn waiting(what: &str) -> Waiting {
    say(what);
    let stop = Arc::new(AtomicBool::new(false));
    let (seen, what) = (stop.clone(), what.to_string());
    std::thread::spawn(move || {
        let (start, mut n) = (Instant::now(), 1);
        while !seen.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
            if start.elapsed().as_secs() >= n * 60 && !seen.load(Relaxed) {
                let after = state().seconds();
                let mut l = format!("{what}: {n} min so far, its length is not known");
                if after >= 60.0 {
                    l += &format!(
                        "; the rest takes {} after it",
                        when(after).split(" (").next().unwrap_or("")
                    );
                }
                say(&l);
                n += 1;
            }
        }
    });
    Waiting(stop)
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

#[test]
fn estimates() {
    // The only test that uses the shared state.
    plan(Work::Hash, 100 << 20);
    plan(Work::Copy, 6000 << 20);
    state().rate[Work::Copy as usize] = Some(1048576.0);
    {
        let mut p = Progress::new("hashing x".into(), Work::Hash, 100 << 20, 0);
        p.start = Instant::now() - Duration::from_secs(10);
        p.done = AtomicU64::new(10 << 20);
        let l = p.line().unwrap();
        // 90 MiB at 1 MiB/s, and 6000 MiB of the other.
        assert!(l.starts_with("hashing x: 10% of 0.1 GiB, 1 MiB/s, done in about 2 min"), "{l}");
        assert!(l.contains("; everything in about 1 h 42 min"), "{l}");
        let mut p = Progress::new("y".into(), Work::Copy, 6000 << 20, 3000 << 20);
        p.start = Instant::now() - Duration::from_secs(100);
        p.done = AtomicU64::new(1000 << 20);
        let l = p.line().unwrap();
        assert!(l.starts_with("y: 66% of 5.9 GiB, 10 MiB/s, done in about 4 min"), "{l}");
        std::mem::forget(p);
    }
    let s = state();
    assert_eq!((s.todo[Work::Hash as usize], s.todo[Work::Copy as usize]), (0, 6000 << 20));
}
