# Changelog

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
