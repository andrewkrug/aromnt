# Changelog

## 0.12.0 (2026-12-23)

- `aromnt upload DIR...` sends finished images and reports to the S3 bucket named in `AROMNT_S3_BUCKET`, in
  parts, with SHA-256 checks. With `--watch` it goes on and sends more as it is finished. It finds
  AWS credentials where the AWS CLI does, continues after a stop, and never replaces objects of others
- The binaries are larger, about 18 MB, because of the AWS SDK

## 0.11.0 (2026-12-23)

- `--mount-images DIR` mounts the images that `--image` made, and the filesystems in them, without searching or
  reporting. `--verify` checks them against `MANIFEST.sha256` first and mounts nothing if one differs
- Mounts of images have `_disks/NAME.img`, the whole disks as plain `dd` images, for tools that cannot
  read `.img.xz`. They take no space
- `--easy DIR` takes all images in a directory
- Images can be mounted at the same time as the disks they are of. Before, the disks' mount was taken for theirs

## 0.10.1 (2026-12-23)

- **Fixed:** JFS2 filesystems of real disks were UNREADABLE. The layout of the superblock (version 2) and
  of inodes is now that of a dump of a real one, which is replayed in the tests. Older
  versions fail on it. Mounting a real one is **not confirmed yet**, and owner and group may be the wrong
  way round
- Inode 3 is no longer passed over in searches and timelines, and inodes that were never used no longer
  keep a filesystem from being read
- `unreadable-NAME.txt` starts with the reason and what matters most
- The first characters of a filesystem's mount point are in the report

## 0.10.0 (2026-12-23)

- `--easy --pii-values` also writes the text that the PII patterns matched, masked (`***-**-1234`), and
  `--pii-values=full` writes it as it is. It goes to a file of its own beside the report, readable
  only by root and never in the archive. It can be added to a finished report without searching again

## 0.9.1 (2026-12-23)

- JFS2: where the fields of an inode are is now found out for each filesystem, by following it from the
  inode table to the root directory and checking sizes, extents, link counts and types against
  each other. Before, filesystems of real disks were UNREADABLE because the inode number was not where it
  was expected. This is tested with five layouts on synthetic disks, **not yet on a real one**
- For a JFS2 filesystem that still cannot be read, `--easy` saves its structures as `unreadable-NAME.txt` in
  the report. They can include file names, but no file contents
- `docs/RAW-COMMANDS.md` explains how suspicious commands are found in raw data and how to check one. In `signs.tsv`
  they have the state `raw`, not `live`

## 0.9.0 (2026-12-23)

- `--easy` can be stopped and goes on when the same command is given again: searches from where they
  were, and images from the last complete block, also those that 0.8.0 began. After a
  finished run it does nothing but mount. `--fresh` makes a new report
- `--image` keeps images that are already there instead of refusing to start
- Progress lines show when the step and everything after it will be done, and are kept in `run.log`
- If filesystems cannot be read, the report says so prominently and the exit status is not 0
- Checking an image after it was made uses all processors
- `scripts/jfs2-probe.sh` shows the JFS2 structures of a real disk. **Known problem:** JFS2 filesystems of
  real disks can be reported as UNREADABLE; this is being worked on

## 0.8.0 (2026-12-23)

- **Changed:** `--image` compresses while it copies, to `NAME.img.xz`. aromnt mounts these as they are,
  and `xz -dc` gives the plain image. Beside the images is only
  `MANIFEST.sha256`, with their checksums, the disks' and where each came from. They are no longer
  copied into the archive, which is always in the output directory
- Fixed: `--image` counted and copied a disk once for each path to it where multipath was not set up.
  Paths with the same WWN, PVID and size are now one disk. Possible copies are kept and pointed out
- `--image` lists the size of each disk. If they might not fit it warns, and no longer refuses

## 0.7.0 (2026-12-23)

- **Changed:** `--easy` puts all results in `/mnt/forensic_data`, or `--output DIR`. This replaces
  `--report-dir`
- `--easy` also searches paging space, dumps and free space for personal data, secrets and
  suspicious commands, with byte offsets in `raw_matches.tsv`. `--no-raw` leaves it out
- `aromnt unmount` releases all mounts, or those named, and says what is using one
- The report lists the directories to browse
- TruffleHog is also found as a snap, and the report says if it could not read the files

## 0.6.0 (2026-12-23)

- `--easy` searches for credentials with TruffleHog if it is installed, also in binaries, archives and
  volumes without a filesystem (paging space, dumps). It never tests them against live services

## 0.5.0 (2026-12-23)

- `--easy` looks for signs of intrusion, tampering and cover-up, and writes a timeline of all
  files for `mactime`. `--no-hunt` leaves it out
- Documented how to mount `.img` files

## 0.4.0 (2026-12-23)

- `--easy` searches live and deleted files for personal data, secrets and malware. Each finding
  names the volume and the disks, with WWN and LUN, that hold the file. `--no-pii` leaves it out
- `--easy --image DIR` also makes a raw image of each AIX disk, with SHA-256 of the disk before
  and after and of the image
- `--easy` packs its results in one `.tar.xz` with an `AGENTS.md` guide for analysis elsewhere.
  `--no-package` leaves it out
- The report gives block device, WWN, LUN, serial number and model of each disk

## 0.3.1 (2026-12-22)

- Documentation only: using SAN LUNs, and what to do when one does not mount

## 0.3.0 (2026-12-22)

- A disk with no AIX label at its start is searched for one, or for filesystems, so AIX disks
  that begin part of the way into a LUN can be mounted. Applies to all commands.
- An LV that holds a whole AIX disk, as on a VIOS, is pointed out

## 0.2.0 (2026-12-22)

Still experimental: not yet validated on a real AIX disk.

- `aromnt --easy`: find attached AIX disks, set them read-only, write a report and lists of
  deleted files, and leave them mounted in `/mnt/aix-*`

## 0.1.0 (2026-12-22)

First version. Experimental: not yet validated on a real AIX disk.

- AIX LVM: original and big volume groups, mirrors, stripes, missing disks
- JFS2 and JFS, read through FUSE or the `ls`, `cat` and `stat` commands
- Raw images of logical volumes
- Deleted file listing and recovery
- Filesystem scan for disks whose LVM metadata cannot be read
- Ansible playbook for installing and mounting on RHEL 8 and later
- One-line installer
