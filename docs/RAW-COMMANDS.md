# Suspicious commands in raw data

`--easy` reports some findings as **suspicious command in raw data**. They are lines of text that look like a
command an intruder would type, found on the disk outside any live file. This is how they are
found, what they prove, and how to check one. The code is `scan` in `src/raw.rs` and `commands` in `src/hunt.rs`.

## Where it looks

| Area | In the report |
|---|---|
| Volumes without a filesystem: paging space (`hd6`), dump devices, boot image, JFS2 log, databases on raw volumes | `(the volume itself)` |
| Filesystems that could not be read (UNREADABLE) | `(the volume itself)` |
| Space in a filesystem that no live file uses, which includes deleted files | `(free space)` |

Free space is the filesystem less the extents of every file with a link count above 0. The unused end
of a live file's last block is not included. Live files are not searched here: histories, scheduled jobs and
start-up files have their own check, which gives the file's name.

**If a filesystem was UNREADABLE, all of it was searched this way.** A match can then be in any ordinary file,
such as a script, a manual or a history, and free space cannot be told from files.

## How it searches

1. The area is read in pieces of 4 MiB. Each piece is read with 64 bytes before it and 4 KiB after it, so that a
   line across the border is found, once. Pieces that are all zeros are skipped.
2. Runs of printable ASCII (space to `~`, tab, line ends) of at least 8 bytes are taken out, as `strings -n 8`
   does. Any other byte ends a run.
3. Each line of a run is compared with the patterns below. If one matches, the line is kept, up to 1000 bytes.
4. Passwords, tokens and logins in URLs are replaced by `[masked]`, and the line is cut to 200 characters.
5. Equal lines in one area are counted once, with how often they occur and the offset of the first. At most
   200 different ones are listed for each area; a note says if there were more.

No shell or memory structure is decoded. It is a search for text and nothing more.

## What it searches for

Only patterns that are rated High in files are used, because the others are common words in
programs and manuals.

| Reported as | Examples of what matches |
|---|---|
| network shell | `/dev/tcp/`, `nc -e`, `perl -e ... socket`, `mkfifo ... \| sh` |
| downloads and runs code | `curl ... \| sh`, `wget ... \| perl` |
| clears or removes logs | `rm`, `truncate`, `>`, `vi`, `sed -i` and similar with `wtmp`, `sulog`, `failedlogin`, `lastlog`, `errlog`, `syslog`, `_history`, `/audit/` |
| empties the error log | `errclear 0` |
| hides command history | `unset HISTFILE`, `HISTFILE=/dev/null`, `HISTSIZE=0` |
| stops logging or auditing | `audit off`, `audit shutdown`, `stopsrc ... syslogd`, `trustchk ... TE=OFF` |
| makes a set-UID program | `chmod 4755`, `chmod u+s` |

## Reading a result

    [Medium] suspicious command in raw data
      (the volume itself) (aix-rootvg/hd6, inode 0)
          clears or removes logs (byte 123456, 3 times): rm /var/adm/wtmp
          on /dev/sdb | block device sdb (8:16) | WWN naa.6005... | LUN 5 (2:0:0:5)

This says that the text is on that volume 3 times, first in the line that starts at byte 123456. Such an entry
has no inode. All are in `signs/signs.txt`, and in `signs/signs.tsv` with the state `raw`.

The level is always **Medium**. The text may have been:

- typed, and left in the memory of a shell that was paged out, or in a deleted history,
- part of a script, manual page, installation package or log that was deleted or paged out, which is common:
  AIX's own scripts trim logs and set set-UID bits,
- damaged or joined from two things that happened to lie next to each other.

There is **no time, user or proof that it ran**. Lines that are compressed, encrypted, in UTF-16 or
split over scattered blocks are missed, so finding nothing does not show that nothing happened.

## Checking one

Look at what surrounds it, with the offset from the report. This starts 2000 bytes before 123456:

    dd if=/mnt/aix-rootvg/_raw/hd6.img bs=1 skip=121456 count=6000 2>/dev/null | strings -n 4

Then ask:

1. **What is around it?** Other typed commands suggest a history or shell memory; `.SH`, comments and `if`/`fi`
   suggest a manual or script.
2. **Is it in a live file too?** If the same line is in one of AIX's own scripts, that is likely its source:
   `grep -rF 'rm /var/adm/wtmp' /mnt/aix-rootvg/hd2 /mnt/aix-rootvg/hd4`
3. **Is it in a deleted file?** For `(free space)`, search `_deleted/`; that gives an inode and a deletion time.
4. **Does anything agree with it?** Look for erased `wtmp` records, missing logs, logins and file times around then in
   `signs/timeline.body`.

Report it as a lead with its volume, offset and disk, and with the SHA-256 of the image it was read from.
Without a second source, do not report it as something that was done.

`--no-raw` leaves this search out, and `--no-hunt` leaves out the commands but still searches for personal data.
