# On-disk formats and where each fact came from

All integers are big-endian. Confidence: **A** documented by IBM or in IBM-authored code;
**B** seen in output or bytes from real AIX systems; **C** inferred.

## LVM

| Fact | Conf. | Source |
|---|---|---|
| IPL record sector 0, PVID at byte 128; LVM record sector 7 | A | EVMS 1.0.0 `aixregmgr.h` (IBM, GPL); Linux `block/partitions/aix.c` |
| LVM record backup in sector 70 | B | doc-tcpip.org LVM notes |
| VGDA: header, 16 sectors of LV entries, PV headers each followed by a 32-byte-per-PP map, 32 sectors of names, trailer | A | same as first row |
| PV descriptors packed to sector boundaries by PP count | C | EVMS uses a stride of 34 sectors, 1016 PPs need 64; the code searches, so either works |
| Big VG: same structures in a longer VGDA; 512 LVs double the LV and name areas | C | published VGDA size of 8242 sectors |
| Stripe order: round-robin over each group of *width* LPs | C | |

## JFS2

| Fact | Conf. | Source |
|---|---|---|
| Superblocks at 0x8000 and 0xF000, magic `J2FS` | A/B | IBM "Where are the superblocks"; `fsdb` output |
| Superblock version 2: creation time at +8, first 6 characters of the mount point at +24, 64-bit size in 512-byte units at +56, block size at +64, aggregate inode table's extent at +96 | B | dump of a real one; the size ends exactly where the last extent it names begins |
| State of the filesystem at +92, 0 for clean | C | order of Linux JFS; seen only as 0 |
| Aggregate inode table at 0xB000 | B | `fsdb`: `s_ait.address: 11` with 4 KiB blocks |
| 512-byte inodes; directory root at +224: 64-bit parent, flags at +16, sorted table at +24 | B | hex dump in Xephon *AIX Update* 113 (replayed in tests/images.rs) |
| Entry: 64-bit inode, next, length, 22 name bytes; continuation slots hold 30 | A/B | same dump; "up to 22 bytes" in AIX 5.1 docs |
| Extent tree root: `flag 0x83`, `maxentry 18`, as Linux | B | published `fsdb` tree output |
| Extent descriptor fields, 24-bit length, 8 entries or more in the inode | A | "JFS2 File Space Allocation" |
| Inode: 64-bit number at +0, own extent at +24, size at +32, blocks at +40, links at +56, mode at +60, four times from +64 | B | the inode of the inode map in the same dump (replayed in tests/images.rs) |
| Owner at +48, group at +52 | C | both were 0 there, so it could be the other way round |
| Inode map page: extents of inodes at +3072 | B | the aggregate inode map's in the same dump names the table's two extents |
| Fast symlink at +256 | C | Linux JFS, same ancestor |
| 64-bit seconds plus 32-bit nanoseconds; order atime, ctime, mtime, otime | B/C | field widths from `fsdb`; order and position from Linux JFS |

| Deletion zeroes the link count but keeps size, block count and extents | B | published `fsdb` undelete sessions |
| Freeing a directory slot overwrites only its first two bytes | B | same Xephon dump: "myfile", inode 33, still legible. Longer, multi-slot names: C |

An inode 2 that is a directory and its own parent, and has plausible links, mode and times in this layout, is
taken as proof of it. Otherwise the code tries
bit orders, block sizes and positions until one leads from the aggregate inode table over the inode map to
such a directory with numbered inodes around it. The other fields are the
places where: the mode's type agrees with the tree root; size and block count agree with the extents; the root's link
count is 2 plus its subdirectories; and four plausible times are in a row. Owner and group are taken to follow
the link count. What was found is in the notes if it is not the known layout.

Because of the C rows, opening a filesystem checks that the inode map leads to an
inode 2 that is a directory whose parent is itself, and that its timestamps are plausible. Every inode read must contain its own number. A failed check is
an error, or for timestamps a prominent note. **Not** covered by any check: the order of
owner and group, and which timestamp is which.

## JFS

Superblock and inode fields are from IBM's published `filsys.h` and `inode.h`; the field
widths add up to exactly the documented 128-byte inode and 48-byte private area. Address
format, indirect blocks, 128 KiB units past 4 MiB, inode placement and directories are from
the AIX 5.1 "JFS File Space Allocation", "JFS File System Layout" and "JFS Directories"
pages (all A). A deleted directory entry's
space joins the preceding entry with its contents intact (A). Block pointers surviving
deletion is B, from published `fsdb` undelete procedures. Inferred (C):

- Double-indirect entries are (segment id, disk address) pairs, by analogy with
  `di_vindirect`/`di_rindirect` and the documented 512 entries per 4 KiB block.
- Whether a file uses 128 KiB units, and size bits above 4 GiB, are deduced per file from
  its size, block count and last mapped block.
