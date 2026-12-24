//! `aromnt upload`: send finished images and reports to S3, once or as they appear.
//!
//! What was sent is noted in a hidden file in each directory, with every part of an upload that was
//! not finished. So going on after a stop needs no permission but to put objects.

use crate::resume;
use anyhow::{anyhow, bail, ensure, Context, Result};
use aromnt::journal::{look, Journal};
use aromnt::lvm::hex;
use aromnt::progress::{gib, now, say, Progress, Work};
use aws_config::{BehaviorVersion, Region};
use aws_sdk_s3::config::ProvideCredentials;
use aws_sdk_s3::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{ChecksumAlgorithm, CompletedMultipartUpload, CompletedPart};
use aws_sdk_s3::Client;
use aws_smithy_http_client::tls::{rustls_provider::CryptoMode, Provider};
use aws_smithy_types::base64;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use tokio::task::JoinSet;

pub const BUCKET: &str = "AROMNT_S3_BUCKET";
const OWNER: &str = "AROMNT_S3_BUCKET_OWNER";
/// In the image directory, if files on the CSAM hash list were found.
pub const DO_NOT_SEND: &str = "aromnt-DO-NOT-SEND.txt";
const NOTES: &str = ".aromnt-upload-";
const MIB: u64 = 1 << 20;
/// Files that changed later than this may still be being written.
const SETTLE: Duration = Duration::from_secs(30);
const SCAN: Duration = Duration::from_secs(15);

pub struct Choices {
    pub watch: bool,
    pub preview: bool,
    pub values: bool,
}

struct Item {
    path: PathBuf,
    key: String,
    dir: usize,
    size: u64,
    /// In nanoseconds.
    mtime: i64,
}

#[derive(Default)]
struct Found {
    ready: Vec<Item>,
    /// Will be ready soon.
    settling: usize,
    /// (path, why it is not sent)
    left: BTreeMap<PathBuf, &'static str>,
}

/// S3 allows 10,000 parts. At least 32 MiB each.
fn part_size(size: u64) -> u64 {
    size.div_ceil(10_000 * MIB).max(32) * MIB
}

/// Whether a run is over, with or without problems. A stopped one is not.
fn run_is_over(dir: &Path) -> bool {
    let state = dir.join(resume::STATE);
    if let Ok(f) = File::open(state.join("lock")) {
        // SAFETY: a valid descriptor and a struct for which zero means the whole file.
        let busy = unsafe {
            let mut l: libc::flock = std::mem::zeroed();
            l.l_type = libc::F_WRLCK as _;
            libc::fcntl(f.as_raw_fd(), libc::F_GETLK, &mut l) == 0 && l.l_type != libc::F_UNLCK as i16
        };
        if busy {
            return false;
        }
    }
    let book = look(&state.join("run"));
    let starts = book.get("starts").and_then(|v| v.as_array()).map_or(0, |a| a.len() as u64);
    book.contains_key("done") || book.get("ended").and_then(Value::as_u64) == Some(starts)
        // Versions before 0.12.0 did not note the end of a run with problems.
        || crate::easy::suffixed(dir, ".tar.xz").is_file()
}

fn scan(dirs: &[(PathBuf, String)], values: bool) -> Result<Found> {
    let mut out = Found::default();
    for (n, (root, name)) in dirs.iter().enumerate() {
        let device = fs::metadata(root).with_context(|| root.display().to_string())?.dev();
        let mut todo = vec![root.clone()];
        while let Some(d) = todo.pop() {
            if d.join(resume::STATE).is_dir() && !run_is_over(&d) {
                out.left.insert(d, "this run is not finished");
                continue;
            }
            for e in fs::read_dir(&d).with_context(|| format!("reading {}", d.display()))? {
                let path = e?.path();
                // It can be gone again, as .partial files are.
                let Ok(m) = fs::symlink_metadata(&path) else { continue };
                let file = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                ensure!(
                    file != "csam_matches.log" && file != DO_NOT_SEND,
                    "NOTHING IS SENT: files on the CSAM hash list were found ({}). Do not copy or send this \
                     evidence. Go through your legal reporting process",
                    path.display()
                );
                if m.is_dir() {
                    // Not into mounted evidence.
                    if m.dev() == device && !file.starts_with('.') {
                        todo.push(path);
                    }
                    continue;
                }
                if !m.is_file() || file.starts_with('.') || file.ends_with(".resume") {
                    continue;
                }
                if file.ends_with(".partial") {
                    out.left.insert(path, "not complete");
                    continue;
                }
                if file.contains("-PII-VALUES-") && !values {
                    out.left.insert(path, "has values of personal data; --include-pii-values sends it");
                    continue;
                }
                let Some(rel) = path.strip_prefix(root)?.to_str() else {
                    out.left.insert(path, "its name is not UTF-8");
                    continue;
                };
                let key = format!("{name}/{rel}");
                if key.len() > 1024 {
                    out.left.insert(path, "its name is too long for S3");
                    continue;
                }
                // One from the future is as good as settled.
                let age = SystemTime::now().duration_since(m.modified()?).unwrap_or(SETTLE);
                if age < SETTLE {
                    out.settling += 1;
                    continue;
                }
                let mtime = m.mtime() * 1_000_000_000 + m.mtime_nsec();
                out.ready.push(Item { path, key, dir: n, size: m.len(), mtime });
            }
        }
    }
    // Small ones do not wait for hours behind an image.
    out.ready.sort_by(|a, b| (a.size, &a.key).cmp(&(b.size, &b.key)));
    Ok(out)
}

/// What is known about uploads from one directory to one bucket.
struct Notes {
    journal: Journal,
    known: HashMap<String, Value>,
    _lock: File,
}

impl Notes {
    fn open(dir: &Path, bucket: &str) -> Result<Self> {
        // Not the name: the directory may be handed over.
        let p = dir.join(format!("{NOTES}{}", hex(&Sha256::digest(bucket)[..6])));
        let lock = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&p)
            .with_context(|| format!("opening {}", p.display()))?;
        lock.try_lock().with_context(|| format!("another upload from {} is running", dir.display()))?;
        Ok(Self { known: look(&p), journal: Journal::open(&p)?, _lock: lock })
    }

    fn put(&mut self, key: String, v: Value) {
        self.journal.put(&key, v.clone());
        self.known.insert(key, v);
    }

    fn sent(&self, i: &Item) -> bool {
        let is = |v: &Value| v["size"] == i.size && v["mtime"] == i.mtime;
        self.known.get(&format!("sent {}", i.key)).is_some_and(is)
    }
}

/// Why a file was not sent.
enum Trouble {
    /// Somebody has to look at it, and trying again changes nothing until the file does.
    Review(String),
    /// May work later.
    Failed(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Trouble {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

fn status<E>(e: &SdkError<E>) -> u16 {
    e.raw_response().map_or(0, |r| r.status().as_u16())
}

fn describe<E>(what: &str, e: SdkError<E>) -> anyhow::Error
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
{
    match (e.code(), e.message()) {
        (Some(c), Some(m)) => anyhow!("{what}: {c}: {m}"),
        (Some(c), None) => anyhow!("{what}: {c}"),
        _ if status(&e) > 0 => anyhow!("{what}: HTTP status {}", status(&e)),
        _ => anyhow!("{what}: {}", DisplayErrorContext(&e)),
    }
}

fn refused<E>(e: SdkError<E>) -> Trouble
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
{
    match status(&e) {
        412 => Trouble::Review("another object has this name, and it is not replaced".into()),
        _ => Trouble::Failed(describe("sending", e)),
    }
}

/// SHA-256 of a file that has no known one.
fn hash(p: &Path) -> Result<String> {
    let (mut f, mut h, mut b) = (File::open(p)?, Sha256::new(), vec![0; MIB as usize]);
    loop {
        match f.read(&mut b)? {
            0 => return Ok(hex(&h.finalize())),
            n => h.update(&b[..n]),
        }
    }
}

/// From the manifest of the images, or the .sha256 file of an archive.
fn listed(p: &Path) -> Option<String> {
    let name = p.file_name()?.to_str()?;
    [p.with_file_name("MANIFEST.sha256"), crate::easy::suffixed(p, ".sha256")].iter().find_map(|l| {
        let text = fs::read_to_string(l).ok()?;
        let of = |l: &str| l.split_once("  ").filter(|x| x.1 == name).map(|x| x.0.to_string());
        text.lines().rev().find_map(of).filter(|s| s.len() == 64)
    })
}

struct Bucket {
    s3: Client,
    name: String,
    owner: Option<String>,
}

impl Bucket {
    async fn open(name: String) -> Result<Self> {
        let http = aws_smithy_http_client::Builder::new()
            .tls_provider(Provider::Rustls(CryptoMode::Ring))
            .build_https();
        let conf = aws_config::defaults(BehaviorVersion::latest())
            .http_client(http)
            .retry_config(aws_config::retry::RetryConfig::standard().with_max_attempts(8))
            .load()
            .await;
        let provider = conf.credentials_provider().context("no AWS credentials")?;
        if let Err(e) = provider.provide_credentials().await {
            let hint = if std::env::var_os("SUDO_USER").is_some() {
                "\nsudo leaves out your environment and home directory. Pass on what you use, for example:\n  \
                 sudo env AWS_PROFILE=\"$AWS_PROFILE\" AWS_CONFIG_FILE=\"$HOME/.aws/config\" \
                 AWS_SHARED_CREDENTIALS_FILE=\"$HOME/.aws/credentials\" AROMNT_S3_BUCKET=\"$AROMNT_S3_BUCKET\" \
                 aromnt upload ..."
            } else {
                ""
            };
            bail!(
                "no usable AWS credentials in the environment, the AWS config files, or from the container or \
                 instance: {}{hint}",
                DisplayErrorContext(&e)
            );
        }
        let owner = std::env::var(OWNER).ok().filter(|v| !v.is_empty());
        let client =
            |r: Region| Client::from_conf(aws_sdk_s3::config::Builder::from(&conf).region(r).build());
        let region = conf.region().cloned().unwrap_or(Region::from_static("us-east-1"));
        let s3 = client(region.clone());
        // The answer names the bucket's region even if it is a refusal.
        let there = match s3.head_bucket().bucket(&name).set_expected_bucket_owner(owner.clone()).send().await
        {
            Ok(o) => o.bucket_region().map(Into::into),
            Err(e) if status(&e) == 404 => bail!("the bucket named in {BUCKET} does not exist"),
            Err(e) => match e.raw_response() {
                Some(r) => r.headers().get("x-amz-bucket-region").map(String::from),
                None => return Err(describe("reaching S3", e)),
            },
        };
        let s3 = match there {
            Some(r) if r != region.as_ref() => client(Region::new(r)),
            _ => s3,
        };
        Ok(Self { s3, name, owner })
    }

    /// (ETag, size, SHA-256 noted by us), or None if there is none or it may not be asked for.
    async fn head(&self, key: &str) -> Result<Option<(String, u64, Option<String>)>> {
        let r = self.s3.head_object().bucket(&self.name).key(key);
        match r.set_expected_bucket_owner(self.owner.clone()).send().await {
            Ok(o) => Ok(Some((
                o.e_tag().unwrap_or_default().into(),
                o.content_length().unwrap_or(-1) as u64,
                o.metadata().and_then(|m| m.get("sha256")).cloned(),
            ))),
            Err(e) if [403, 404].contains(&status(&e)) => Ok(None),
            Err(e) => Err(describe("looking for the object", e)),
        }
    }

    /// Send one file. False if the same is there already.
    async fn send(&self, i: &Item, notes: &mut Notes) -> Result<bool, Trouble> {
        let f = File::open(&i.path)?;
        let sum = match listed(&i.path) {
            Some(s) => s,
            None => hash(&i.path)?,
        };
        let sent = format!("sent {}", i.key);
        let ours = notes.known.get(&sent).and_then(|v| v["etag"].as_str()).map(String::from);
        let there = self.head(&i.key).await?;
        let note = |etag: &str| json!({"size": i.size, "mtime": i.mtime, "sha256": sum, "etag": etag});
        let replace = match &there {
            Some((etag, size, known)) => {
                if *size == i.size && known.as_ref() == Some(&sum) {
                    notes.put(sent, note(etag));
                    return Ok(false);
                }
                // Only what this program has put there itself, such as a manifest that has grown.
                if ours.as_ref() != Some(etag) {
                    return Err(Trouble::Review(
                        "another object has this name, and it is not replaced".into(),
                    ));
                }
                ours
            }
            None => None,
        };
        let unchanged = || -> Result<()> {
            let m = fs::metadata(&i.path)?;
            let mtime = m.mtime() * 1_000_000_000 + m.mtime_nsec();
            ensure!((m.len(), mtime) == (i.size, i.mtime), "it changed while it was being sent");
            Ok(())
        };
        let differs = || {
            Trouble::Review(
                "NOT SENT: its contents do not have the SHA-256 that is listed for it".to_string(),
            )
        };
        let step = part_size(i.size);
        let etag = if i.size <= step {
            let mut b = vec![0; i.size as usize];
            f.read_exact_at(&mut b, 0)?;
            unchanged()?;
            let h = Sha256::digest(&b);
            if hex(&h) != sum {
                return Err(differs());
            }
            let r = self
                .s3
                .put_object()
                .bucket(&self.name)
                .key(&i.key)
                .set_expected_bucket_owner(self.owner.clone())
                .metadata("sha256", &sum)
                .checksum_sha256(base64::encode(h))
                .set_if_none_match(replace.is_none().then(|| "*".into()))
                .set_if_match(replace)
                .body(ByteStream::from(b))
                .send()
                .await
                .map_err(refused)?;
            r.e_tag().unwrap_or_default().to_string()
        } else {
            self.send_parts(i, &f, &sum, step, replace, notes, &unchanged, &differs).await?
        };
        if let Some((_, size, _)) = self.head(&i.key).await? {
            if size != i.size {
                return Err(Trouble::Review(format!("S3 has {size} bytes of it, not {}", i.size)));
            }
        }
        notes.put(sent, note(&etag));
        notes.journal.sync()?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_parts(
        &self,
        i: &Item,
        f: &File,
        sum: &str,
        step: u64,
        replace: Option<String>,
        notes: &mut Notes,
        unchanged: &dyn Fn() -> Result<()>,
        differs: &dyn Fn() -> Trouble,
    ) -> Result<String, Trouble> {
        let begun = format!("begun {}", i.key);
        let old = notes.known.get(&begun).cloned().unwrap_or_default();
        let id = match old["id"].as_str() {
            Some(id) if old["sha256"] == *sum && old["size"] == i.size && old["part"] == step => {
                id.to_string()
            }
            other => {
                if let Some(id) = other {
                    self.abort(&i.key, id).await;
                }
                let r = self
                    .s3
                    .create_multipart_upload()
                    .bucket(&self.name)
                    .key(&i.key)
                    .set_expected_bucket_owner(self.owner.clone())
                    .metadata("sha256", sum)
                    .checksum_algorithm(ChecksumAlgorithm::Sha256)
                    .send()
                    .await
                    .map_err(|e| describe("beginning the upload", e))?;
                let id = r.upload_id().context("S3 gave no upload ID")?.to_string();
                notes.put(begun.clone(), json!({"id": id, "sha256": sum, "size": i.size, "part": step}));
                id
            }
        };
        let place = |n: u64| format!("part {} {n}", hex(&Sha256::digest(&id)[..8]));
        let count = i.size.div_ceil(step);
        let before = (1..=count).filter(|&n| notes.known.contains_key(&place(n))).count() as u64 * step;
        if before > 0 {
            say(&format!("{}: going on, {} are there already", i.key, gib(before.min(i.size))));
        }
        let progress = Progress::new(format!("sending {}", i.key), Work::Upload, i.size, before.min(i.size));
        // As many at a time as fit in 1 GiB, within reason.
        let at_once = (1024 * MIB / step).clamp(2, 8) as usize;
        let mut whole = Sha256::new();
        let mut done: BTreeMap<u64, (String, String)> = BTreeMap::new();
        let mut going = JoinSet::new();
        let mut n = 0;
        let result: Result<(), Trouble> = loop {
            if n < count && going.len() < at_once {
                n += 1;
                let at = (n - 1) * step;
                let mut b = vec![0; step.min(i.size - at) as usize];
                if let Err(e) = f.read_exact_at(&mut b, at) {
                    break Err(e.into());
                }
                let mut check = None;
                std::thread::scope(|s| {
                    s.spawn(|| whole.update(&b));
                    check = Some(base64::encode(Sha256::digest(&b)));
                });
                let check = check.unwrap_or_default();
                if let Some(v) = notes.known.get(&place(n)) {
                    // Sent earlier. If the file differs, the whole SHA-256 shows it.
                    if v[1] == *check {
                        done.insert(n, (v[0].as_str().unwrap_or_default().into(), check));
                        continue;
                    }
                }
                let r = self
                    .s3
                    .upload_part()
                    .bucket(&self.name)
                    .key(&i.key)
                    .set_expected_bucket_owner(self.owner.clone())
                    .upload_id(&id)
                    .part_number(n as i32)
                    .checksum_sha256(&check);
                going.spawn(async move {
                    let len = b.len() as u64;
                    (n, len, check, r.body(ByteStream::from(b)).send().await)
                });
                continue;
            }
            let Some(r) = going.join_next().await else { break Ok(()) };
            let (n, len, check, r) = r?;
            match r {
                Ok(o) => {
                    let etag = o.e_tag().unwrap_or_default().to_string();
                    notes.put(place(n), json!([etag, check]));
                    done.insert(n, (etag, check));
                    progress.add(len);
                }
                Err(e) => {
                    if e.code() == Some("NoSuchUpload") {
                        // Cleaned up in the meantime.
                        notes.put(begun.clone(), Value::Null);
                    }
                    break Err(describe("sending a part", e).into());
                }
            }
        };
        // Let those on their way arrive, so that they need not be sent again.
        while let Some(r) = going.join_next().await {
            if let Ok((n, _, check, Ok(o))) = r {
                notes.put(place(n), json!([o.e_tag().unwrap_or_default(), check]));
            }
        }
        drop(progress);
        result?;
        let bad =
            if hex(&whole.finalize()) != sum { Some(differs()) } else { unchanged().err().map(Into::into) };
        if let Some(t) = bad {
            self.abort(&i.key, &id).await;
            notes.put(begun, Value::Null);
            return Err(t);
        }
        let parts = done.into_iter().map(|(n, (etag, check))| {
            CompletedPart::builder().part_number(n as i32).e_tag(etag).checksum_sha256(check).build()
        });
        let r = self
            .s3
            .complete_multipart_upload()
            .bucket(&self.name)
            .key(&i.key)
            .set_expected_bucket_owner(self.owner.clone())
            .upload_id(&id)
            .multipart_upload(CompletedMultipartUpload::builder().set_parts(Some(parts.collect())).build())
            .set_if_none_match(replace.is_none().then(|| "*".into()))
            .set_if_match(replace)
            .send()
            .await;
        if r.is_ok() || r.as_ref().is_err_and(|e| [404, 409, 412].contains(&status(e))) {
            // Over, one way or the other.
            notes.put(begun, Value::Null);
        }
        if r.as_ref().is_err_and(|e| status(e) == 412) {
            self.abort(&i.key, &id).await;
        }
        Ok(r.map_err(refused)?.e_tag().unwrap_or_default().to_string())
    }

    /// Parts that are left cost money, but a key that may only write cannot remove them.
    async fn abort(&self, key: &str, id: &str) {
        let r = self.s3.abort_multipart_upload().bucket(&self.name).key(key).upload_id(id);
        if r.set_expected_bucket_owner(self.owner.clone()).send().await.is_err() {
            say(&format!("note: the parts of a given up upload of {key} could not be removed from S3"));
        }
    }
}

/// Real paths, with the name that each has in S3: that of the directory.
fn named(dirs: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut out: Vec<(PathBuf, String)> = vec![];
    for d in dirs {
        let p = d.canonicalize().with_context(|| d.display().to_string())?;
        ensure!(p.is_dir(), "{} is not a directory", d.display());
        let name = p.file_name().and_then(|n| n.to_str()).context("the directory needs a name in UTF-8")?;
        let name = name.to_string();
        for (o, n) in &out {
            ensure!(*n != name, "{} and {} would have the same name in S3", o.display(), p.display());
            ensure!(!p.starts_with(o) && !o.starts_with(&p), "{} and {} overlap", o.display(), p.display());
        }
        out.push((p, name));
    }
    Ok(out)
}

pub fn run(dirs: &[PathBuf], want: Choices) -> Result<()> {
    let bucket = std::env::var(BUCKET).ok().filter(|b| !b.is_empty());
    let bucket = bucket.with_context(|| format!("set {BUCKET} to the name of the S3 bucket"))?;
    ensure!(!bucket.contains('/'), "{BUCKET} is the name of a bucket only, without s3:// or a path");
    let dirs = named(dirs)?;
    if want.preview {
        let found = scan(&dirs, want.values)?;
        for i in &found.ready {
            println!("PLAN {:?} {} bytes", i.key, i.size);
        }
        for (p, why) in &found.left {
            println!("LEFT OUT {}: {why}", p.display());
        }
        let total = found.ready.iter().map(|i| i.size).sum();
        println!(
            "{} files, {}, to s3://{bucket}/; {} still changing. Nothing was sent, and what S3 has was not looked at",
            found.ready.len(),
            gib(total),
            found.settling
        );
        return Ok(());
    }
    // Before anything is sent.
    scan(&dirs, want.values)?;
    let mut notes = dirs.iter().map(|d| Notes::open(&d.0, &bucket)).collect::<Result<Vec<_>>>()?;
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build()?;
    rt.block_on(send_all(&dirs, &want, bucket, &mut notes))
}

async fn send_all(
    dirs: &[(PathBuf, String)],
    want: &Choices,
    bucket: String,
    notes: &mut [Notes],
) -> Result<()> {
    let s3 = Bucket::open(bucket).await?;
    let (mut sent, mut bytes) = (0u64, 0u64);
    // Those to review, as they were, and when to try others again: (failures, time).
    let mut review: HashSet<(String, u64, i64)> = HashSet::new();
    let mut again: HashMap<String, (u32, Instant)> = HashMap::new();
    let (mut told, mut idle) = (HashSet::new(), false);
    loop {
        let found = scan(dirs, want.values)?;
        for (p, why) in &found.left {
            if told.insert((p.clone(), *why)) {
                println!("LEFT OUT {}: {why}", p.display());
            }
        }
        let next = found.ready.iter().find(|i| {
            !notes[i.dir].sent(i)
                && !review.contains(&(i.key.clone(), i.size, i.mtime))
                && again.get(&i.key).is_none_or(|a| want.watch && Instant::now() >= a.1)
        });
        let Some(i) = next else {
            if !want.watch && found.settling == 0 {
                break;
            }
            if !std::mem::replace(&mut idle, true) {
                let why = if found.settling > 0 {
                    "waiting for files that changed in the last 30 seconds"
                } else {
                    "all is sent; waiting for more. Stop with Ctrl-C"
                };
                say(&format!("{} {why}", now()));
            }
            tokio::time::sleep(if want.watch { SCAN } else { Duration::from_secs(3) }).await;
            continue;
        };
        idle = false;
        match s3.send(i, &mut notes[i.dir]).await {
            Ok(new) => {
                again.remove(&i.key);
                println!("{} {:?} {} bytes", if new { "SENT" } else { "SAME" }, i.key, i.size);
                sent += new as u64;
                bytes += if new { i.size } else { 0 };
            }
            Err(Trouble::Review(why)) => {
                println!("REVIEW {:?} ({why})", i.key);
                review.insert((i.key.clone(), i.size, i.mtime));
            }
            Err(Trouble::Failed(e)) => {
                println!("FAILED {:?} ({e:#})", i.key);
                let n = again.get(&i.key).map_or(0, |a| a.0) + 1;
                let wait = Duration::from_secs(60 * n.min(15) as u64);
                again.insert(i.key.clone(), (n, Instant::now() + wait));
            }
        }
    }
    let bad = review.len() + again.len();
    println!("{sent} sent, {bytes} bytes, {bad} need review.");
    ensure!(bad == 0, "{bad} files were not sent. The same command goes on with them");
    Ok(())
}

#[test]
fn parts() {
    assert_eq!(part_size(0), 32 * MIB);
    assert_eq!(part_size(320_000 * MIB), 32 * MIB);
    assert_eq!(part_size(320_000 * MIB + 1), 33 * MIB);
    for size in [1, 32 * MIB, 700 << 30, 5 << 40, 48 << 40] {
        assert!(size.div_ceil(part_size(size)) <= 10_000 && part_size(size) <= 5 << 30);
    }
}
