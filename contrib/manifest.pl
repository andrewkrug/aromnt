#!/usr/bin/perl
# List every file under a directory with its metadata and MD5, for comparing AIX with
# aromnt:  perl manifest.pl DIR > OUTPUT
# Perl 5.8 or later, core modules only. Stays on one filesystem. MD5 because Perl on
# old AIX has nothing newer; it is only used here to detect mistakes, not tampering.
# Reading files updates their access time, which is therefore not listed.
use strict;
use warnings;
use Digest::MD5;

my $top = shift or die "usage: $0 DIR\n";
my $dev = (lstat $top)[0];
defined $dev or die "$top: $!\n";
my $bad = 0;

sub show {
    my ($n) = @_;
    $n =~ s/([^\x21-\x5b\x5d-\x7e])/sprintf('\\x%02x', ord $1)/ge;
    return $n;
}

sub visit {
    my ($rel) = @_;
    my $path = "$top/$rel";
    my @s = lstat $path;
    if (!@s) {
        print show($rel), " UNREADABLE $!\n";
        $bad++;
        return;
    }
    return if $s[0] != $dev;
    # AIX keeps extra flags above the 16 mode bits; aromnt shows only those 16.
    # aromnt puts the volume number above bit 48 of the inode number.
    my $ino = $s[1] - int($s[1] / 2**48) * 2**48;
    my $what = '-';
    if (-l _) {
        $what = '->' . show(readlink($path));
    } elsif (-f _) {
        if (open(my $f, '<', $path)) {
            binmode $f;
            my $md5 = Digest::MD5->new;
            $what = eval { $md5->addfile($f)->hexdigest };
        } else {
            $what = undef;
        }
        if (!defined $what) { $what = "UNREADABLE"; $bad++; }
    }
    printf "%s ino=%.0f mode=%o links=%d uid=%d gid=%d size=%.0f mtime=%d ctime=%d %s\n",
        show($rel), $ino, $s[2] & 0177777, @s[3, 4, 5, 7, 9, 10], $what;
    if (-d $path && !-l $path) {
        my $d;
        if (!opendir($d, $path)) {
            print show($rel), " UNREADABLE directory: $!\n";
            $bad++;
            return;
        }
        my @e = sort grep { $_ ne '.' && $_ ne '..' } readdir $d;
        closedir $d;
        visit($rel eq '.' ? $_ : "$rel/$_") for @e;
    }
}

visit('.');
print STDERR "$bad unreadable\n" if $bad;
exit($bad ? 1 : 0);
