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
| Superblocks at 0x8000 and 0xF000, magic `J2FS`; size at +8 in 512-byte units | A/B | IBM "Where are the superblocks"; `fsdb` output |
| Aggregate inode table at 0xB000 | B | `fsdb`: `s_ait.address: 11` with 4 KiB blocks |
| 512-byte inodes; directory root at +224: 64-bit parent, flags at +16, sorted table at +24 | B | hex dump in Xephon *AIX Update* 113 (replayed in tests/images.rs) |
| Entry: 64-bit inode, next, length, 22 name bytes; continuation slots hold 30 | A/B | same dump; "up to 22 bytes" in AIX 5.1 docs |
| Extent tree root: `flag 0x83`, `maxentry 18`, as Linux | B | published `fsdb` tree output |
| Extent descriptor fields, 24-bit length, 8 entries or more in the inode | A | "JFS2 File Space Allocation" |
| Inode field order through di_mode, inode map page layout, fast symlink at +256 | C | Linux JFS, same ancestor |
| 64-bit seconds plus 32-bit nanoseconds; order atime, ctime, mtime, otime | B/C | field widths from `fsdb`; order and position from Linux JFS |

| Deletion zeroes the link count but keeps size, block count and extents | B | published `fsdb` undelete sessions |
| Freeing a directory slot overwrites only its first two bytes | B | same Xephon dump: "myfile", inode 33, still legible. Longer, multi-slot names: C |

A real disk (2015, rootvg) had 1 at offset 8 of the inode at 0xD000, where the number 16 was expected (B).
So the offsets of the fields before the tree root are no longer taken as given. The code tries
bit orders, block sizes and positions until one leads from the aggregate inode table over the inode map to
an inode 2 that is a directory and its own parent, with numbered inodes around it. The other fields are the
places where: the mode's type agrees with the tree root; size and block count agree with the extents; the root's link
count is 2 plus its subdirectories; and four plausible times are in a row. Owner and group are taken to follow
the link count. What was found is in the notes if it is not the expected layout.

Because of the C rows, opening a filesystem checks that the inode map leads to an
inode 2 that is a directory whose parent is itself, and that its timestamps are plausible. Every inode read must contain its own number. A failed check is
an error, or for timestamps a prominent note. **Not** covered by any check: the order of
nlink/uid/gid, and which timestamp is which.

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
