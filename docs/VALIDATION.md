# Validating against real AIX

The goal is an empty `diff` between what AIX says and what aromnt says. Use a **test**
system or a spare disk: step 1 creates and deletes files.

## 1. On AIX, as root

Copy over `contrib/aix-testdata.pl` and `contrib/manifest.pl`. Use a volume group on a disk
you can image (here `testvg` on `hdisk1`). JFS cannot be created on every AIX release; skip
it if `crfs` refuses.

    crfs -v jfs2 -g testvg -m /aromtest2 -A no -a size=256M
    crfs -v jfs  -g testvg -m /aromtest1 -A no -a size=256M -a bf=true
    for n in 2 1; do
      mount /aromtest$n
      perl aix-testdata.pl /aromtest$n > /tmp/deleted$n.txt
      perl manifest.pl /aromtest$n     > /tmp/aix$n.txt
      istat /aromtest$n/times          > /tmp/istat$n.txt     # shows all three times
      umount /aromtest$n
    done
    (oslevel -s; lsvg testvg; lsvg -l testvg) > /tmp/system.txt

Write the manifests outside the test filesystems, and do not touch the filesystems between
the manifest and the image. Then image the whole disk:

    varyoffvg testvg
    dd if=/dev/rhdisk1 of=/bigfs/hdisk1.img bs=1024k

`lsvg` output with `MAX PVs: 1024` means a scalable VG, which aromnt cannot map. In that
case, create an original one (`mkvg -y testvg hdisk1`, without `-S`), or image each LV
instead (`dd if=/dev/rfslv00 of=...`): aromnt accepts single-LV images.

## 2. On Linux, as root

    ./aromnt info hdisk1.img
    mkdir -p /mnt/aix
    ./aromnt mount --deleted /mnt/aix hdisk1.img &
    perl manifest.pl /mnt/aix/fslv00 > linux2.txt     # use the LV name from `info`
    diff aix2.txt linux2.txt && echo IDENTICAL

Then the deleted files, whose inodes, sizes and MD5s are in `deleted2.txt`:

    ls /mnt/aix/_deleted/fslv00
    md5sum /mnt/aix/_deleted/fslv00/*

The 300 files removed from `dir3000` will be listed as well. Some deleted files may be
marked REUSED or be gone; one that is *not* marked but has the wrong MD5 is worth reporting.

## 3. Reading the result

| Difference | Likely meaning |
|---|---|
| `uid`, `gid`, `links` swapped | inode field order is wrong |
| `mtime` and `ctime` swapped | timestamp order is wrong |
| `size` of directories only | cosmetic; please report |
| symlinks above a certain length | wrong inline symlink location |
| `UNREADABLE` | see aromnt's stderr for the reason |
| MD5 only | extents or LVM mapping: serious |

Access times are not in the manifest. Compare `istat2.txt` with
`./aromnt stat fslv00:/times hdisk1.img`: modified should be 1100000000 (9 Nov 2004 UTC).

Please report results, including successes, with `system.txt`, the `info` output and the
`diff`. Test data made by the script contains nothing private, but `system.txt` and `info`
include machine and disk identifiers.
