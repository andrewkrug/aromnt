# aromnt

Mounts AIX disks read-only on Linux: AIX LVM, JFS2 and JFS (JFS1). It is one static
binary that needs only the kernel's `fuse` module, so it can be copied to any RHEL box.

> **Known problem.** Up to 0.10.0, JFS2 filesystems of real AIX disks were reported as UNREADABLE.
> 0.10.1 has the superblock and inode layout from a dump of a real one, but mounting a
> real one has not been confirmed yet. If you still see UNREADABLE, please send the
> `unreadable-NAME.txt` from the report. It can include file names, but no file contents.
>
> **Experimental.** The filesystem code has not been validated against a real AIX disk. Do not rely
> on it as evidence until you have checked it yourself: see [docs/VALIDATION.md](docs/VALIDATION.md).
> Reports from real disks, good or bad, are the most useful contribution you can make.

## Install

    curl -fsSL https://raw.githubusercontent.com/andrewkrug/aromnt/main/install.sh | bash

This installs the latest release: the RPM on Red Hat systems, otherwise a binary in
`/usr/local/bin`. It uses `sudo` if you are not root, and checks the download against the
release's SHA256SUMS. Set `AROMNT_VERSION=0.1.0` on `bash` to choose a version. For a machine
without internet access, copy a file from the
[releases page](https://github.com/andrewkrug/aromnt/releases); to check where it was
built, run `gh attestation verify FILE --repo andrewkrug/aromnt`. The RPMs are not signed.

## Easy mode

    sudo aromnt --easy                                    # every attached disk
    sudo aromnt --easy disk0.img disk1.img                # or just these disks or images
    sudo aromnt --easy --output /evidence/case1           # results here, not in /mnt/forensic_data

This checks every attached disk and, for those with AIX data on them, does the steps below.
If a disk does not start with an AIX label, all of it is searched for one, or for JFS/JFS2
filesystems. That reads the whole disk, with progress shown; name the disks you want, as in
the second line, to avoid searching others.

1. sets them read-only in the kernel (as `blockdev --setro`; it lasts until reboot or detach),
2. writes a report, and a list of deleted files for each filesystem, to
   `aromnt-report-TIME/` in the output directory: `/mnt/forensic_data`, or `--output DIR`,
3. leaves each volume group mounted read-only in the background, with deleted files under
   `_deleted/`: `/mnt/aix-rootvg`, `/mnt/aix-vg1` and so on. AIX does not store VG names on
   the disk; the report shows which disks each one is.

4. searches the files for personal data, secrets and malware (`--no-pii` to leave out),
5. looks for signs of intrusion and tampering, and makes a timeline (`--no-hunt` to leave out),
6. does both also for volumes without a filesystem, such as paging space and dumps, and for free
   space. That reads all of it (`--no-raw` to leave out),
7. with `--image DIR`, copies each disk to a raw image,
8. packs all of it in one archive (`--no-package` to leave out).

Disks that this system is using, or that hold nothing from AIX, are listed and not changed.
Every inode is read, so large disks take a while. Only root can see the mounts. They do not
come back after a reboot; run it again.

Browse the files as root in `/mnt/aix-rootvg/hd4` (AIX `/`), `hd2` (`/usr`), `hd9var` (`/var`), `hd1`
(`/home`) and so on. `_raw/` beside them has the same volumes as single `.img` files, for tools that
need an image; there is no need to mount those.

    sudo aromnt unmount                         # everything aromnt has mounted
    sudo aromnt unmount aix-vg1                 # or only this

If something is in use, it says by what. Disks stay read-only.

A kernel read-only flag is not a write blocker: use one if you have it. The report contains
names and IDs from the disks, so treat it as evidence.

### Stopping, continuing and how long it takes

It can be stopped at any time with Ctrl-C, or by a crash or restart of the system. **Give the same
command again to go on.** What was searched is not searched again, a half-written image is
continued, and the report says when it was stopped. After a run that finished, the same command only makes
sure that the disks are mounted. If the disks, options, scanners or version differ it makes a new
report; `--fresh` always does. Images are kept in every case: a disk that has one in the `--image`
directory, by its WWN (or path, if it has none) and samples of the contents, is not copied again.

While it runs it shows how much is done, and when that step and all the rest will be finished:

    imaging and compressing /dev/sdb: 42% of 128.0 GiB, 210 MiB/s, done in about 7 min (at 14:32 CET); everything in about 1 h 5 min (at 15:30 CET), not counting TruffleHog

The first estimate is a guess, and improves with each step. The time that ClamAV, YARA and TruffleHog
need cannot be known. These lines are also in `run.log` in the report directory.

### Signs of intrusion, tampering and cover-up

Results are in `signs/` in the report directory: `signs.txt` to read, `signs.tsv` for other tools,
each entry with its time, volume, disk, WWN and LUN.

| Area | What is looked for |
|---|---|
| System programs | files that differ from AIX's own signature database (`tsd.dat`), programs changed on their own and not with an update, system files anyone can change |
| Accounts | extra UID 0 accounts, no password, shared UIDs |
| Logins | password guessing and whether it then worked, direct root logins, `su` to root |
| Cover-up | erased `wtmp` records, missing, empty or redirected logs and histories, clock changes, deleted logs and histories, bursts of deletion |
| Commands | in histories, cron, `at`, `inittab` and profiles: network shells, download and run, clearing logs, setting file times, making set-UID programs, copying data out. Passwords are masked |
| Back doors | set-UID copies of shells, set-UID programs in odd places, `LDR_PRELOAD`, shells from `inetd`, `+` in `.rhosts`, SSH keys, programs that root runs and others can change |
| Hiding places | files under a mount point (invisible while the system ran), files in `/dev`, names made of dots or spaces, programs and large archives in temporary directories |

**These are leads, not proof.** Administrators and updates cause many of them, and an intruder with
root can alter anything, the signature database included. Nothing found does not mean nothing
happened.

`timeline.body` has the times of every file, live and deleted. With The Sleuth Kit:
`mactime -b timeline.body -z UTC -d > timeline.csv`.

### Personal data, secrets and malware

Every regular file, live or deleted, that looks like text and is up to 50 MiB is searched for
41 kinds of data: government IDs, birth, financial, credential, health and work data, keys and
others. Results are in `pii/` in the report directory, as text, HTML and `findings.tsv`. **Each
one names the volume and the disks that hold that file's data, with block device, WWN and LUN.**
The report has no values, only file names, kinds and counts.

To check findings, `--pii-values` writes the matched text too, each with its file or volume, byte offset
and disks. It is masked: only separators, words that the pattern looks for (such as `password`) and the last
four digits of numbers with nine or more are left, and of credentials no digits. `--pii-values=full` masks nothing.

    sudo aromnt --easy --pii-values             # aromnt-report-TIME-PII-VALUES-masked.tsv
    sudo aromnt --easy --pii-values=full        # aromnt-report-TIME-PII-VALUES-FULL.tsv

The file is beside the report directory, not in it, only root can read it, and it is **not in the
archive**. Added to the command of a finished run, it writes the values without searching again. Up to 1000 are
listed for each kind in a file, and of raw data those in `raw_matches.tsv`; each is cut to 500 characters. What
ClamAV, YARA and TruffleHog find is not included. Treat the full file like the evidence itself.

The patterns are broad, so expect false positives. Card and routing numbers must have a valid check
digit, and SSNs a valid range. Binary files, files over
50 MiB and the unused end of a live file's last block are not searched for them.

Paging space, dumps and free space are searched wherever they hold readable text. Findings there have
the state `raw`, and `raw_matches.tsv` gives byte offsets in the volume (up to 1000 for each kind).
Look at one with `dd if=/mnt/aix-rootvg/_raw/hd6.img bs=1 skip=OFFSET count=200 | strings`. Free
space includes deleted files, so those can be listed twice. How suspicious commands are found there, and
what they do and do not prove: [docs/RAW-COMMANDS.md](docs/RAW-COMMANDS.md).

These run too if they are there; the report says what did not run:

| Check | Needs |
|---|---|
| OCR of pictures and PDFs | `tesseract`, and `pdftoppm` for PDFs |
| Malware | `clamscan` with current signatures, or `MALWARE_SCANNER=clamdscan` |
| Credentials | `trufflehog` in `PATH`, `/usr/local/bin` or as a snap, or `TRUFFLEHOG_PATH=` its location |
| YARA | `yara`, and `YARA_RULES_PATH=` a rule file or directory |
| CSAM hash matching | `curl`, and `CSAM_WEBHOOK_URL=` a service you are authorised to use, with `CSAM_WEBHOOK_AUTH_HEADER=`. **This sends pictures and PDFs from the evidence to it.** It must answer `{"match": true}` or `false`. Matches go to a restricted log only, and no archive is made. |

Set variables after `sudo`: `sudo YARA_RULES_PATH=/opt/rules aromnt --easy`. `PARALLEL_JOBS` sets
the number of threads. These programs open untrusted files as root, so use a machine kept for that.

[TruffleHog](https://github.com/trufflesecurity/trufflehog) is not included and not installed for you.
Where it is present, it also searches binaries, archives, larger files, and volumes without a
filesystem such as paging space and dumps. Its findings are in the same report, as
`TruffleHog: AWS` and so on, without the credential itself. It is run so that it **never tests a
credential** against the live service: that would be a login with someone else's key, and could warn
an intruder.

The snap is sandboxed and should need `sudo snap connect trufflehog:removable-media` before it can
read `/mnt`. The report says so if it could not read the files. TruffleHog's own release has no such
limit.

### Images

    sudo aromnt --easy --output /evidence/case1 --image /evidence/case1     # with disk names as well, if you like

This also copies each AIX disk to `/evidence/case1/NAME.img.xz`: all of it, byte for byte, as `dd`
would, but compressed as it is written. The SHA-256 of the disk is taken before and again after, and
the image is unpacked again to check it. All three are in the report and in
`MANIFEST.sha256`, with the block device, WWN, LUN and serial number of the disk. That reads the disk
three times.

    /evidence/case1/NAME.img.xz         one for each disk
    /evidence/case1/MANIFEST.sha256     check with: sha256sum -c MANIFEST.sha256

### Mounting the images

    sudo aromnt --mount-images /evidence/case1            # all images in that directory
    sudo aromnt --mount-images /evidence/case1 --verify   # check them against MANIFEST.sha256 first

This mounts what is in them read-only and does nothing else, also on another machine, and beside the disks they
are of. In each `/mnt/aix-*`:

    hd1/, hd4/ ...           the filesystems, with their files
    _deleted/                deleted files that can be recovered
    _raw/hd1.img ...         each logical volume
    _disks/NAME.img ...      each whole disk as a plain dd image, unpacked as it is read; takes no space

`_disks` is for tools such as The Sleuth Kit. Reading all of it is as slow as unpacking it. To search images
and make a report, give the directory to `--easy` instead: `sudo aromnt --easy /evidence/case1`. If an image is there
both as `.img.xz` and `.img`, the first is used. `sudo aromnt unmount` ends it.

There is no need to unpack an image to use it: aromnt mounts `.img.xz` files directly. For other
tools, `xz -dc NAME.img.xz > NAME.img` gives the plain image, and its SHA-256 is that of the disk.

How far a disk compresses is not known beforehand, so if the full size of the disks might not fit, you
get a warning. If space does run out, that image fails and is left as `.partial`. A disk seen by several
paths is copied once, if the paths have the same WWN. Nothing is overwritten: if the name is taken by
another disk's image, `-2` is added. If the hashes differ, or areas cannot be read, the report says so and
the exit status is not 0. Unreadable areas are zeros in the image and are listed in
`MANIFEST.sha256`. An image called `.partial` was not finished: run the same command again and it goes on,
also with one that version 0.8.0 began. Keep the `.resume` file beside it until then. For a disk that is failing,
image it first with a tool such as `ddrescue`, then run aromnt on the image.

### The archive

The last step makes `aromnt-report-TIME.tar.xz` in the output directory, with the report, the findings
and a `MANIFEST.sha256`. `tar -xJf` opens it. Images are not in it: they are compressed already and
can be very large. Hand over the image directory with it.

`AGENTS.md` in it is a guide for an analyst or an AI agent on another machine: what is there, rules
for handling it, what to examine on an AIX system, and tables of this case's disks and volumes.

### Sending to S3

    export AROMNT_S3_BUCKET=your-bucket
    sudo -E aromnt upload --preview /evidence/case1      # what would be sent, and as what
    sudo -E aromnt upload /evidence/case1                # send what is finished
    sudo -E aromnt upload --watch /evidence/case1        # and go on as more is finished, until Ctrl-C

Start `--watch` before or during `--easy --image /evidence/case1 --output /evidence/case1`, in another terminal or
`tmux`. Several directories can be given. `/evidence/case1/sdb.img.xz` becomes `case1/sdb.img.xz` in the
bucket: the name of the directory, and the path in it.

**Credentials** come from where the AWS CLI looks: environment, `~/.aws` files with profiles, SSO, assumed roles or
`credential_process`, then container and instance roles. `sudo` can hide yours. If it does, name them:

    sudo env AROMNT_S3_BUCKET="$AROMNT_S3_BUCKET" AWS_PROFILE=... AWS_CONFIG_FILE="$HOME/.aws/config" \
        AWS_SHARED_CREDENTIALS_FILE="$HOME/.aws/credentials" aromnt upload /evidence/case1

- **All files in the directory are sent** once they have not changed for 30 seconds, except: incomplete images, reports of
  runs that are not over, hidden files, links, other filesystems mounted there, and `-PII-VALUES-` files
  (`--include-pii-values` sends those). Use a directory that has only evidence.
- Each part has a SHA-256 that S3 checks. An image or archive that does not have the SHA-256 in its manifest is not sent.
- **Nothing is replaced** but what it sent itself and has changed since, such as `MANIFEST.sha256`. Other
  objects with the same name are reported as `REVIEW`.
- After a stop, the same command goes on with the next part. Progress is in `.aromnt-upload-*` in the directory.
- If files on the CSAM hash list were found, it sends nothing.

It needs `s3:PutObject` on `arn:aws:s3:::your-bucket/*`. `s3:GetObject` and `s3:ListBucket` let it recognise what is there and
are needed to update a file; `s3:AbortMultipartUpload` lets it clean up. With a KMS key, also
`kms:GenerateDataKey` and `kms:Decrypt`. `AROMNT_S3_BUCKET_OWNER`, an account number, makes S3 refuse if the bucket is not
that account's. Images hold everything that was on the disks, so keep public access blocked, and consider Object Lock and
access logs. Parts of an upload that is never finished cost money until a lifecycle rule removes them.

**Neither the archive nor the images are encrypted**, and they can hold everything that was on the
disks. Encrypt them before they leave the machine, for example with `gpg -c`.

## SAN LUNs

    lsblk -o NAME,SIZE,TYPE,VENDOR,MODEL,WWN                   # which ones are they?
    sudo aromnt --easy /dev/mapper/LUN1 /dev/mapper/LUN2 --output /evidence/case1

Give every LUN of a volume group in one command. Under multipath, use the multipath device,
not its `sdX` paths. An AIX disk does not have to begin at the start of its LUN: the device is
searched until an AIX LVM label is found, and that is taken as the start of the disk. The
search ends at the first label. If there is no label, the whole device is searched and each
JFS/JFS2 filesystem is mounted as `scan_OFFSET`. That is right only for a filesystem in one
continuous piece; in any other, files can contain wrong data without an error.

What the report says about a LUN that does not mount:

| Report | Meaning |
|---|---|
| in use by this system (by /dev/dm-3) | Something here holds it, usually multipath. Use the device named. If nothing is named, check `lsblk` for a mount. |
| holds a whole AIX disk | The LUN is from a VIOS, and this LV is a client's disk. Leave it mounted and run `aromnt --easy /mnt/aix-vg1/_raw/LV.img`, with the path from the report. |
| PV ... MISSING | Another LUN of the volume group was not given. |
| cannot read the descriptor area | Damaged, or a scalable VG: see [Limits](#limits). |
| nothing from AIX found | Blank, encrypted, or in a format aromnt does not know. |

If that does not explain it, open an issue with that part of the report and the start of the
LUN. This only reads, but **the output is data from the disk**, so check it before posting:

    sudo dd if=/dev/mapper/LUN1 bs=64k count=1 | hexdump -C | head -40

## Use

    blockdev --setro /dev/sdb /dev/sdc          # or use a write blocker, or images
    aromnt info /dev/sdb /dev/sdc               # what is on these disks?
    mkdir -p /mnt/aix
    aromnt mount /mnt/aix /dev/sdb /dev/sdc     # runs until umount or Ctrl-C

Give every disk of a volume group; missing ones are reported and reads that need them
fail. Raw images work the same as devices, as does an image of a single LV.

    /mnt/aix/hd4/...          each filesystem, by LV name
    /mnt/aix/_raw/hd4.img     each LV as an image, for hashing or other tools

The `.img` files are not from the AIX system and take no space: each is a view of one logical
volume, made as it is read. They are there for every LV, with or without a filesystem:

| LV | What it is |
|---|---|
| `hd4` `hd2` `hd9var` `hd3` `hd1` `hd10opt` `hd11admin` `livedump` | filesystems `/` `/usr` `/var` `/tmp` `/home` `/opt` `/admin` `/var/adm/ras/livedump`, also mounted as directories |
| `fslv00`, `lv00`, ... | filesystems with a default name; `/etc/filesystems` in `hd4` says where they were mounted |
| `hd5` | boot image |
| `hd6` | paging space: can hold pieces of memory |
| `hd8` | JFS2 log |
| `lg_dumplv` | system dump device: can hold a memory dump |

Without mounting: `aromnt ls hd4:/etc DISK...`, `aromnt cat hd4:/etc/passwd DISK...`,
`aromnt stat hd4:/etc/passwd DISK...` (decoded inode plus hex; also `hd4:#1234`).

| Option | |
|---|---|
| `--mirror N` | read only mirror copy N, to compare copies |
| `--scan` | ignore LVM and search the whole disk for filesystems |
| `--allow-other` | (mount) let other users see the files |

### Mounting `.img` files

Linux cannot mount AIX filesystems itself, so `mount -o loop` fails on all of these. aromnt mounts
them, always read-only.

    # Images of whole disks: give all disks of a volume group
    aromnt --easy /evidence/case1/disk1.img.xz /evidence/case1/disk2.img.xz --output /evidence/case1

    # One volume, saved or straight from _raw
    mkdir -p /mnt/var
    aromnt mount --deleted /mnt/var /mnt/aix-rootvg/_raw/hd9var.img     # files in /mnt/var/hd9var

Volumes such as `hd5`, `hd6`, `hd8` and dump devices have no filesystem, so there is nothing to
mount. Read them directly:

    strings -n 8 /mnt/aix-rootvg/_raw/hd6.img | less
    losetup -r -f --show /mnt/aix-rootvg/_raw/hd6.img       # for tools that want a block device

## Install with Ansible

    cd ansible
    cp inventory.example.ini inventory.ini      # list your RHEL 8+ hosts
    ansible-playbook -K -i inventory.ini playbook.yml

This installs the RPM and loads `fuse`. The RPM is taken from `dist/`, or built there with
Docker on the machine running Ansible if it is missing. After changing the source, rerun
`./build.sh && scripts/package.sh` first. To also mount disks at `/mnt/aix`, as root:

    ansible-playbook -K -i inventory.ini -l forensics1.example.com playbook.yml \
      -e '{"aromnt_disks": ["/dev/disk/by-id/DISK1", "/dev/disk/by-id/DISK2"]}'

Block devices are set read-only first (`blockdev --setro`); that is not a substitute for a
write blocker. The mount is the `aromnt` service: `systemctl stop aromnt` unmounts it, and
it does not start at boot. Other settings are at the top of the playbook. RHEL 8 hosts
need ansible-core 2.16 or older, because newer versions do not support its Python.

## Deleted files

    aromnt deleted hd4 DISK...                  # list: inode, size, ctime, reuse, old names
    aromnt cat 'hd4:#1234' DISK... > out        # recover one by inode number
    aromnt mount --deleted /mnt/aix DISK...     # all under _deleted/hd4/<inode>_<name>

This finds files whose inode survives with a link count of 0. Every inode is read, so it
takes a while on a large filesystem. When reading the results:

- `REUSED` means another file, live or deleted, also claims some of the blocks: that part
  is probably someone else's data. "No reuse seen" is not proof that the content is
  original, since the blocks may have been reused by a file whose own inode is now gone.
- Names come from leftover directory entries. Inodes are reused, so a name may belong to an
  earlier file with that number; all candidates are listed.
- ctime is normally the deletion time.
- Files open but unlinked at capture time also appear here.
- Not found: files whose inode was reused, overwritten or released. There is no carving
  of free space by content; run a carver on `_raw/<lv>.img` for that.

## Forensic behaviour

- Sources are opened `O_RDONLY`. The mount is `ro,nosuid,nodev,noexec`.
- The journal is never replayed. If a filesystem was not cleanly unmounted, `info` says
  so, and recent metadata changes may be missing.
- Unreadable, missing or undecodable data gives an I/O error and a message on stderr,
  never zeros. Holes and allocated-but-unwritten extents read as zeros, as on AIX.
- The low 48 bits of `st_ino` are the AIX inode number.
- Owners are numeric AIX IDs; `ls -l` will show this machine's names for them. Use `ls -n`.

## Validate first

IBM does not publish the JFS2 layout. It was reconstructed (docs/FORMATS.md) and has only
been run on synthetic images plus a few captured AIX bytes. Before relying on it, check a
disk whose contents you know: compare hashes, sizes and all timestamps with `istat` and
`csum` output from AIX. If something is off, `aromnt stat` shows the raw inode.
[docs/VALIDATION.md](docs/VALIDATION.md) has scripts that do this for you.

## Limits

- **Scalable VGs**: the on-disk map is undocumented. aromnt falls back to scanning, which
  is only right for LVs contiguous on one disk; otherwise files may contain wrong data.
  On a live AIX system, `dd` of each LV avoids the problem.
- Big VGs and striped LVs are implemented from inference and are the least certain parts.
- Not exposed: ACLs, extended attributes, device numbers, JFS2 snapshots.
- Not decoded: JFS compression (I/O error), encrypted JFS2 (you get ciphertext).
- JFS files over 4 GiB that are very sparse can show a size too small by a multiple of 4 GiB.

## Build and test

    ./build.sh          # static x86_64 and aarch64 binaries in dist/, using Docker
    cargo test          # readers, LVM, corruption fuzzing; runs on macOS too
    AROMNT_OUT=/tmp/s cargo test --test images -- --ignored   # write sample disks
    tests/fuse.sh dist/aromnt-x86_64 /tmp/s                   # as root on Linux
    tests/easy.sh dist/aromnt-x86_64 /tmp/s                   # the same, uses loop devices
    scripts/package.sh  # tarballs, RPMs and SHA256SUMS in dist/, after build.sh

To release, update the version in `Cargo.toml`, `Cargo.lock` and `CHANGELOG.md`, then push a
matching tag such as `v0.1.0`. GitHub builds, attests and publishes it.

## Reporting problems

Open an issue with the output of `aromnt info` and, for a wrong file, `aromnt stat`.
**These include real data from the disk** (names, IDs, raw inodes). Post only what you are
allowed to share, and preferably reproduce the problem on a test filesystem.

aromnt parses untrusted disks. If a crafted image can do worse than produce an error,
please report it privately through GitHub's "Report a vulnerability".

## License

Apache License 2.0; see [LICENSE](LICENSE). Notices for bundled components are in
[THIRD-PARTY.txt](THIRD-PARTY.txt). The format knowledge comes partly from IBM's GPL EVMS
and Linux JFS sources; no code was copied from them. AIX is a trademark of IBM, which is
not affiliated with this project.
