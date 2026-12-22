#!/usr/bin/perl
# Fill an EMPTY test filesystem with cases that exercise aromnt. Run as root on AIX:
#   perl aix-testdata.pl /aromtest
# Needs about 60 MB. Works with any Perl 5.8 or later; uses core modules only.
use strict;
use warnings;
use Digest::MD5;

my $d = shift or die "usage: $0 EMPTY_DIRECTORY\n";
opendir(my $h, $d) or die "$d: $!\n";
my @in = grep { !/^(\.\.?|lost\+found)$/ } readdir $h;
die "$d is not empty; refusing to touch it\n" if @in;
chdir $d or die "$d: $!\n";

my $seed = 1;
sub bytes {
    my ($n) = @_;
    my $s = '';
    while (length($s) < $n) {
        $s .= Digest::MD5::md5($seed++);
    }
    return substr($s, 0, $n);
}
sub put {
    my ($name, $data) = @_;
    open(my $f, '>', $name) or die "$name: $!";
    binmode $f;
    print $f $data or die "$name: $!";
    close $f or die "$name: $!";
}

# Sizes around every allocation boundary.
mkdir 'sizes';
put("sizes/$_", bytes($_))
    for 0, 1, 511, 512, 513, 4095, 4096, 4097, 32767, 32768, 32769, 131073, 4194304, 4194305, 6000000;

# Owner, group and link count all different, so a mix-up shows.
put('owner', "owner\n");
chown(1234, 5678, 'owner') or warn "chown: $! (run as root)\n";
link('owner', 'owner_link2');
link('owner', 'owner_link3');
chmod(04751, 'owner');

# Access and modify times differ from each other and from the change time.
put('times', "times\n");
utime(1000000000, 1100000000, 'times');

# Names of every length class, and directories of increasing size.
mkdir 'names';
put('names/' . ('n' x $_), $_) for 1, 21, 22, 23, 51, 52, 53, 82, 83, 254, 255;
put("names/caf\xc3\xa9 with space", 'x');
for my $n (5, 100, 3000) {
    mkdir "dir$n";
    put(sprintf('dir%d/file_%05d', $n, $_), "$_\n") for 1 .. $n;
}
# Leave holes in a large directory.
unlink(sprintf('dir3000/file_%05d', $_ * 7)) for 1 .. 300;

mkdir 'links';
symlink('x' x $_, "links/len$_") for 1, 47, 48, 49, 127, 128, 129, 255, 256, 257, 1000;

# A sparse file and two interleaved, hence fragmented, ones.
open(my $s, '>', 'sparse') or die $!;
binmode $s;
seek($s, 20_000_000, 0);
print $s 'end';
close $s;
open(my $a, '>', 'frag_a') or die $!;
open(my $b, '>', 'frag_b') or die $!;
binmode $_ for $a, $b;
for (1 .. 600) {
    for my $f ($a, $b) {
        syswrite($f, bytes(8192)) == 8192 or die "write: $!";
    }
}
close $a;
close $b;

system('mkfifo', 'fifo');

# Deleted files. Their hashes go to stdout: keep them to compare with the recovery.
mkdir 'del';
my %del = (small => 700, medium => 100_000, large => 5_000_000, ('long' x 20) => 9000);
for my $n (sort keys %del) {
    put("del/$n", bytes($del{$n}));
    open(my $f, '<', "del/$n") or die $!;
    binmode $f;
    printf "deleted inode %d  size %d  md5 %s  name %s\n",
        (stat $f)[1], $del{$n}, Digest::MD5->new->addfile($f)->hexdigest, $n;
}
system('sync');
sleep 2;
unlink("del/$_") for keys %del;
system('sync');
