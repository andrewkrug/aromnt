use anyhow::{anyhow, bail, Result};
use aromnt::deleted::{Data, Deleted};
use aromnt::fs::{Attr, Fs, S_IFMT};
use aromnt::volumes::{Options, Set};
use clap::{Args, Parser, Subcommand};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

#[cfg(target_os = "linux")]
mod easy;
#[cfg(target_os = "linux")]
mod images;
#[cfg(target_os = "linux")]
mod resume;
#[cfg(target_os = "linux")]
mod unmount;
#[cfg(target_os = "linux")]
mod upload;

/// Read-only access to AIX disks (LVM, JFS, JFS2) for forensic analysis.
///
/// Sources are block devices or raw images. Give every disk of a volume group.
/// Sources are only ever opened for reading and journals are never replayed.
#[derive(Parser)]
#[command(version, arg_required_else_help = true, args_conflicts_with_subcommands = true)]
struct Cli {
    /// Do everything: find attached AIX disks (or use those given), set them read-only,
    /// report on them, list deleted files, search for personal data and signs of tampering, leave them mounted in
    /// /mnt/aix-*, and pack the results in one archive. A directory stands for the images in it
    #[arg(long, value_name = "DISK", num_args = 0..)]
    easy: Option<Vec<PathBuf>>,
    /// Where --easy puts its results [default: /mnt/forensic_data]. Made if missing. Each run
    /// adds a directory aromnt-report-TIME and the archive of it
    #[arg(short, long, value_name = "DIR", requires = "easy")]
    output: Option<PathBuf>,
    /// With --easy: also copy each whole AIX disk to DIR, like dd but compressed (.img.xz), with its
    /// SHA-256 before and after in MANIFEST.sha256
    #[arg(long, value_name = "DIR", requires = "easy")]
    image: Option<PathBuf>,
    /// With --easy: do not search files for personal data, secrets and malware
    #[arg(long, requires = "easy")]
    no_pii: bool,
    /// With --easy: also write the matched values, to a file beside the report that is not in the
    /// archive. Masked, as in ***-**-1234, unless given as --pii-values=full
    #[arg(
        long,
        value_name = "HOW",
        requires = "easy",
        conflicts_with = "no_pii",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "masked"
    )]
    pii_values: Option<Values>,
    /// With --easy: do not look for signs of intrusion and tampering, or make a timeline
    #[arg(long, requires = "easy")]
    no_hunt: bool,
    /// With --easy: do not search paging space, dumps and free space, which reads all of them
    #[arg(long, requires = "easy")]
    no_raw: bool,
    /// With --easy: do not make the compressed archive (.tar.xz) of the results
    #[arg(long, requires = "easy")]
    no_package: bool,
    /// With --easy: start a new report. Otherwise the same command goes on with a run that was
    /// stopped, and leaves a finished one as it is. Images are never made twice
    #[arg(long, requires = "easy")]
    fresh: bool,
    /// Mount images of disks made with --image, and the filesystems in them, in /mnt/aix-*, and do
    /// nothing else. Give their directory, or all images of a volume group
    #[arg(long, value_name = "DIR|IMAGE", num_args = 1.., conflicts_with = "easy")]
    mount_images: Option<Vec<PathBuf>>,
    /// With --mount-images: first check the images against MANIFEST.sha256, which reads all of them
    #[arg(long, requires = "mount_images")]
    verify: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Values {
    Masked,
    Full,
}

#[derive(Args)]
struct Sources {
    /// Disks or images
    #[arg(required = true)]
    sources: Vec<PathBuf>,
    /// Ignore LVM and search the disks for filesystems
    #[arg(long)]
    scan: bool,
    /// Read only this mirror copy (1-3) instead of the first that works
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=3))]
    mirror: Option<u8>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Describe volume groups, logical volumes and filesystems
    Info(Sources),
    /// Mount all volumes under a directory; runs until unmounted or interrupted
    Mount {
        mountpoint: PathBuf,
        #[command(flatten)]
        src: Sources,
        /// Let users other than the one mounting see the files
        #[arg(long)]
        allow_other: bool,
        /// Also search for deleted files and show them under _deleted/
        #[arg(long)]
        deleted: bool,
    },
    /// Unmount what --easy and mount have mounted: all of it, or only the mount points given
    #[command(alias = "umount")]
    Unmount { mountpoints: Vec<PathBuf> },
    /// Send finished images and reports to the S3 bucket named in AROMNT_S3_BUCKET, as
    /// DIRECTORY/FILE. Uses the AWS credentials that the AWS CLI would. Never replaces what others
    /// put there. The same command goes on after a stop
    Upload {
        /// Directories with images and reports, such as those given to --image and --output
        #[arg(required = true)]
        dirs: Vec<PathBuf>,
        /// Go on and send more as it is finished, until stopped with Ctrl-C
        #[arg(long)]
        watch: bool,
        /// Only list what would be sent, and as what
        #[arg(long, conflicts_with = "watch")]
        preview: bool,
        /// Also send the files made by --pii-values, which are left out otherwise
        #[arg(long)]
        include_pii_values: bool,
    },
    /// List deleted files whose inodes survive. Recover one with `cat VOLUME:#INODE`
    Deleted {
        volume: String,
        #[command(flatten)]
        src: Sources,
    },
    /// List a directory, given as VOLUME:/path
    Ls {
        target: String,
        #[command(flatten)]
        src: Sources,
    },
    /// Write a file's contents to stdout, given as VOLUME:/path
    Cat {
        target: String,
        #[command(flatten)]
        src: Sources,
    },
    /// Show an inode, decoded and in hex, given as VOLUME:/path or VOLUME:#inode
    Stat {
        target: String,
        #[command(flatten)]
        src: Sources,
    },
}

fn open(s: &Sources) -> Result<Set> {
    #[cfg(target_os = "linux")]
    for p in &s.sources {
        if aromnt::fusefs::is_writable_block_device(p) {
            eprintln!(
                "note: {0} is writable at the kernel level; aromnt will not write to it, but \
                 `blockdev --setro {0}` protects it from everything else",
                p.display()
            );
        }
    }
    let mirror = s.mirror.map(|m| m as usize - 1);
    Set::open(&s.sources, &Options { mirror, scan: s.scan })
}

fn print_info(set: &Set, out: &mut dyn Write) -> Result<()> {
    for l in &set.report {
        writeln!(out, "{l}")?;
    }
    for v in &set.volumes {
        let what = match &v.fs {
            None => "no JFS/JFS2 filesystem".to_string(),
            Some(Err(e)) => format!("UNREADABLE filesystem: {e:#}"),
            Some(Ok(f)) => format!("{}, {} MiB, block size {}", f.kind(), f.size() >> 20, f.block_size()),
        };
        writeln!(out, "{:<16} {:>8} MiB  {what}", v.name, v.dev.size() >> 20)?;
        let fs_notes = v.fs.iter().flatten().flat_map(|f| f.notes());
        for n in v.notes.iter().chain(fs_notes) {
            writeln!(out, "{:<16} - {n}", "")?;
        }
    }
    Ok(())
}

fn print_deleted(files: &[Deleted], out: &mut dyn Write) -> Result<()> {
    writeln!(
        out,
        "{:>10} {:>6} {:>6} {:>14} {:>11} {:<28} name",
        "inode", "mode", "uid", "size", "ctime", "data"
    )?;
    for d in files {
        let data = match &d.data {
            Data::Lost(why) => format!("lost: {why}"),
            Data::Mapped { reused: 0, .. } => "no reuse seen".into(),
            Data::Mapped { bytes, reused } => format!("REUSED {reused} of {bytes}"),
        };
        let names: Vec<String> =
            d.names.iter().map(|(p, n)| format!("{} (in dir #{p})", n.escape_ascii())).collect();
        let a = &d.attr;
        writeln!(
            out,
            "{:>10} {:06o} {:>6} {:>14} {:>11} {data:<28} {}",
            a.ino,
            a.mode,
            a.uid,
            a.size,
            a.ctime.sec,
            if names.is_empty() { "?".into() } else { names.join(" or ") }
        )?;
    }
    Ok(())
}

fn target(set: &Set, t: &str) -> Result<(Arc<dyn Fs>, u64)> {
    let (vol, path) = t.split_once(':').ok_or_else(|| anyhow!("expected VOLUME:/path, got {t:?}"))?;
    let fs = match &set.get(vol)?.fs {
        Some(Ok(f)) => f.clone(),
        Some(Err(e)) => bail!("{vol}: {e:#}"),
        None => bail!("{vol} has no JFS/JFS2 filesystem"),
    };
    let ino = match path.strip_prefix('#') {
        Some(n) => n.parse()?,
        None => fs.resolve(path)?,
    };
    Ok((fs, ino))
}

fn row(a: &Attr, name: &str) -> String {
    format!(
        "{:>10} {:06o} {:>4} {:>6} {:>6} {:>14} {:>11} {name}",
        a.ino, a.mode, a.nlink, a.uid, a.gid, a.size, a.mtime.sec
    )
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        // The reader went away, as in `aromnt ls ... | head`.
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) =>
        {
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    if let Some(disks) = cli.easy {
        #[cfg(target_os = "linux")]
        return easy::run(
            &disks,
            easy::Choices {
                output: cli.output.unwrap_or("/mnt/forensic_data".into()),
                images: cli.image,
                pii: !cli.no_pii,
                values: cli.pii_values.map(|v| match v {
                    Values::Masked => aromnt::pii_values::Show::Masked,
                    Values::Full => aromnt::pii_values::Show::Full,
                }),
                hunt: !cli.no_hunt,
                raw: !cli.no_raw,
                package: !cli.no_package,
                fresh: cli.fresh,
            },
        );
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (
                disks,
                cli.output,
                cli.image,
                cli.no_pii,
                cli.pii_values,
                cli.no_hunt,
                cli.no_raw,
                cli.no_package,
                cli.fresh,
            );
            bail!("--easy is only supported on Linux");
        }
    }
    if let Some(images) = cli.mount_images {
        #[cfg(target_os = "linux")]
        return images::run(&images, cli.verify);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (images, cli.verify);
            bail!("--mount-images is only supported on Linux");
        }
    }
    let mut out = std::io::stdout().lock();
    match cli.cmd.ok_or_else(|| anyhow!("nothing to do; see --help"))? {
        Cmd::Info(s) => print_info(&open(&s)?, &mut out)?,
        Cmd::Ls { target: t, src } => {
            let (fs, ino) = target(&open(&src)?, &t)?;
            if !fs.stat(ino)?.is_dir() {
                writeln!(out, "{}", row(&fs.stat(ino)?, &t))?;
                return Ok(());
            }
            let mut failed = 0;
            for e in fs.readdir(ino)? {
                let name = e.name.escape_ascii().to_string();
                match fs.stat(e.ino) {
                    Ok(a) => writeln!(out, "{}", row(&a, &name))?,
                    Err(err) => {
                        failed += 1;
                        writeln!(out, "{:>10} UNREADABLE {name}: {err:#}", e.ino)?;
                    }
                }
            }
            if failed > 0 {
                bail!("{failed} entries could not be read");
            }
        }
        Cmd::Deleted { volume, src } => {
            let (fs, _) = target(&open(&src)?, &format!("{volume}:/"))?;
            let found = aromnt::deleted::find(&*fs)?;
            for n in &found.notes {
                eprintln!("note: {n}");
            }
            print_deleted(&found.files, &mut out)?;
        }
        Cmd::Cat { target: t, src } => {
            let (fs, ino) = target(&open(&src)?, &t)?;
            let mode = fs.stat(ino)?.mode;
            if mode & S_IFMT != aromnt::fs::S_IFREG {
                bail!("{t} is not a regular file (mode {mode:o})");
            }
            let m = fs.map(ino)?;
            let mut off = 0;
            while off < m.size {
                let b = m.read(fs.dev(), off, 1 << 20)?;
                out.write_all(&b)?;
                off += b.len() as u64;
            }
        }
        Cmd::Stat { target: t, src } => {
            let (fs, ino) = target(&open(&src)?, &t)?;
            let (off, raw) = fs.raw_inode(ino)?;
            writeln!(out, "{:#?}", fs.stat(ino)?)?;
            writeln!(out, "on-disk inode at volume offset {off:#x}:")?;
            for (i, l) in raw.chunks(16).enumerate() {
                let words: Vec<String> = l.chunks(4).map(aromnt::lvm::hex).collect();
                writeln!(out, "{:04x}  {}  |{}|", i * 16, words.join(" "), printable(l))?;
            }
        }
        #[cfg(target_os = "linux")]
        Cmd::Mount { mountpoint, src, allow_other, deleted } => {
            let mut set = open(&src)?;
            if deleted {
                eprintln!("searching for deleted files; this reads every inode");
                set.find_deleted();
            }
            print_info(&set, &mut out)?;
            out.flush()?;
            if set.volumes.is_empty() {
                bail!("nothing to mount");
            }
            aromnt::fusefs::mount(set, &mountpoint, allow_other, "aromnt")?;
        }
        #[cfg(not(target_os = "linux"))]
        Cmd::Mount { .. } | Cmd::Unmount { .. } => bail!("mounting is only supported on Linux"),
        #[cfg(target_os = "linux")]
        Cmd::Unmount { mountpoints } => unmount::run(&mountpoints)?,
        #[cfg(target_os = "linux")]
        Cmd::Upload { dirs, watch, preview, include_pii_values: values } => {
            drop(out);
            return upload::run(&dirs, upload::Choices { watch, preview, values });
        }
        #[cfg(not(target_os = "linux"))]
        Cmd::Upload { .. } => bail!("uploading is only supported on Linux"),
    }
    out.flush()?;
    Ok(())
}

fn printable(b: &[u8]) -> String {
    b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' }).collect()
}
