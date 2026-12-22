#!/usr/bin/env perl
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# THE SIZE TABLE (D11): per-crate and per-function-family code size of a RELEASE binary, read from
# the shipped (stripped, fat-LTO) ELF itself. No symbols are needed; the method is the pt2 "g2"
# attribution:
#
#   1. Every function is one FDE of .eh_frame (start and length, from .eh_frame_hdr's table).
#   2. Every `core::panic::Location { file: &str, line: u32, col: u32 }` is a relocated record in
#      .data.rel.ro pointing at a `*.rs` path in .rodata (bounds checks, unwraps, async-fn
#      "resumed after completion", overflow checks): it names the source line that owns the code.
#   3. Disassembly (llvm-objdump or GNU objdump): each function votes for the Locations it loads
#      (aarch64 adrp+add, x86_64 rip-relative lea) and records whom it calls (bl/b, call/jmp).
#   4. CRATE: a function belongs to the crate it references most (first-party/dependency crates
#      before std); a function with no Location inherits its callers' majority (8 rounds). Generics
#      count for the crate whose code they are (a sonic-rs visitor instantiated by the kernel is
#      sonic-rs code when it panics in sonic-rs, else the caller's).
#   5. FAMILY: among first-party code (crates/...), every function that references a Location
#      directly belongs to the source function that Location is in (path::fn, read from the source
#      tree; path:line when the source is not there). COPIES = how many machine functions carry
#      that source function: a generic or a much-inlined helper shows as one family with many
#      copies. BYTES = their total size. That is the number a thin generic shell + one
#      non-generic inner fn takes down.
#
# Usage:
#   perl ci/size/size-table.pl table BIN [SRC_ROOT] > table.tsv
#   perl ci/size/size-table.pl compare BASELINE.tsv CURRENT.tsv     (exit 1 when a row grew)
# Env: OBJDUMP (default: llvm-objdump of the active rustc sysroot, else llvm-objdump, else objdump);
#      SIZE_TOL_PCT (default 2), SIZE_SLACK (bytes, default 32768), SIZE_NEW_FAMILY (bytes, default
#      262144), SIZE_FAMILIES (rows kept, default 60), SIZE_DUMP (a family name part: print its
#      functions, start and size, on stderr).
use strict;
use warnings;

my $CRATE_MIN = 65536;    # bytes: a crate below this has no row in the table

my $mode = shift // '';
if ($mode eq 'table') { table(@ARGV) }
elsif ($mode eq 'compare') { exit compare(@ARGV) }
else { die "usage: size-table.pl table BIN [SRC_ROOT] | compare BASELINE CURRENT\n" }

sub objdump_tool {
    return $ENV{OBJDUMP} if $ENV{OBJDUMP};
    my $sysroot = `rustc --print sysroot 2>/dev/null`;
    chomp $sysroot;
    if ($sysroot) {
        my @found = glob("$sysroot/lib/rustlib/*/bin/llvm-objdump");
        return $found[0] if @found && -x $found[0];
    }
    for my $t (qw(llvm-objdump objdump)) {
        return $t if system("command -v $t >/dev/null 2>&1") == 0;
    }
    die "size-table: no objdump (set OBJDUMP)\n";
}

sub table {
    my ($bin, $src) = @_;
    die "size-table: table BIN [SRC_ROOT]\n" unless defined $bin && -f $bin;
    $src //= '.';
    open my $fh, '<:raw', $bin or die "size-table: $bin: $!\n";
    my $d = do { local $/; <$fh> };
    close $fh;
    die "size-table: $bin is not a 64-bit little-endian ELF\n"
      unless substr($d, 0, 4) eq "\x7fELF" && ord(substr($d, 4, 1)) == 2 && ord(substr($d, 5, 1)) == 1;
    my $machine = unpack('S<', substr($d, 0x12, 2));
    my ($arch, $relative) = $machine == 183 ? ('aarch64', 1027) : $machine == 62 ? ('x86_64', 8) : die "size-table: e_machine $machine unsupported\n";

    # Section headers (kept by strip).
    my ($shoff, $shentsize, $shnum, $shstrndx) = (unpack('Q<', substr($d, 0x28, 8)), unpack('S<S<S<', substr($d, 0x3A, 6)));
    my @sh;
    for my $i (0 .. $shnum - 1) {
        my @f = unpack('L<L<Q<Q<Q<Q<L<L<Q<Q<', substr($d, $shoff + $i * $shentsize, 64));
        push @sh, { name => $f[0], addr => $f[3], off => $f[4], size => $f[5] };
    }
    my $strtab = $sh[$shstrndx];
    my %sec;
    for my $s (@sh) {
        my $n = unpack('Z*', substr($d, $strtab->{off} + $s->{name}, 64));
        $sec{$n} = $s;
    }
    for my $n ('.text', '.rodata', '.data.rel.ro', '.rela.dyn', '.eh_frame_hdr', '.eh_frame') {
        die "size-table: no $n section\n" unless $sec{$n};
    }
    my $at = sub {    # bytes at a virtual address
        my ($va, $len) = @_;
        for my $s (values %sec) {
            return substr($d, $s->{off} + $va - $s->{addr}, $len) if $va >= $s->{addr} && $va + $len <= $s->{addr} + $s->{size} && $s->{off};
        }
        die sprintf("size-table: address %x not in a section\n", $va);
    };

    # 1. Functions: .eh_frame_hdr table (datarel sdata4 pairs), each FDE's pc_range.
    my $hdr = $sec{'.eh_frame_hdr'};
    my ($ver, $ptr_enc, $cnt_enc, $tab_enc) = unpack('C4', substr($d, $hdr->{off}, 4));
    die "size-table: .eh_frame_hdr encodings $ptr_enc/$cnt_enc/$tab_enc unsupported\n"
      unless $ver == 1 && $ptr_enc == 0x1b && $cnt_enc == 0x03 && $tab_enc == 0x3b;
    my $count = unpack('L<', substr($d, $hdr->{off} + 8, 4));
    my @f;    # [start, size]
    for my $i (0 .. $count - 1) {
        my ($loc, $fde) = unpack('l<l<', substr($d, $hdr->{off} + 12 + 8 * $i, 8));
        my $start = $hdr->{addr} + $loc;
        my $fva = $hdr->{addr} + $fde;
        my ($len, $cie, $begin, $range) = unpack('L<L<l<L<', $at->($fva, 16));
        die "size-table: 64-bit FDE unsupported\n" if $len == 0xffffffff;
        die sprintf("size-table: FDE at %x does not start at %x (pcrel sdata4 expected)\n", $fva, $start)
          unless $fva + 8 + $begin == $start;
        push @f, [$start, $range];
    }
    @f = sort { $a->[0] <=> $b->[0] } @f;
    my %start;
    $start{ $f[$_][0] } = $_ for 0 .. $#f;
    my $text = 0;
    $text += $_->[1] for @f;

    # 2. Locations.
    my ($ro, $dr, $rela) = @sec{ '.rodata', '.data.rel.ro', '.rela.dyn' };
    my (%loc, @locs, %locid);
    for (my $p = 0; $p + 24 <= $rela->{size}; $p += 24) {
        my ($o, $info, $a) = unpack('Q<Q<q<', substr($d, $rela->{off} + $p, 24));
        next unless ($info & 0xffffffff) == $relative;
        next unless $a >= $ro->{addr} && $a < $ro->{addr} + $ro->{size};
        next unless $o >= $dr->{addr} && $o + 24 <= $dr->{addr} + $dr->{size};
        my $rec = $dr->{off} + $o - $dr->{addr};
        my ($len, $line) = (unpack('Q<', substr($d, $rec + 8, 8)), unpack('L<', substr($d, $rec + 16, 4)));
        next unless $len > 4 && $len < 300;
        my $s = substr($d, $ro->{off} + $a - $ro->{addr}, $len);
        $s =~ s/\0+$//;
        next unless $s =~ /\.rs$/;
        my $key = "$s\t$line";
        $locid{$key} //= do { push @locs, [$s, $line]; $#locs };
        $loc{$o} = $locid{$key};
    }
    undef $d;

    # 3. One disassembly pass.
    my $tool = objdump_tool();
    open my $dis, '-|', $tool, '-d', '--no-show-raw-insn', $bin or die "size-table: $tool: $!\n";
    my ($i, %pg, %votes, %callers) = (0);
    while (<$dis>) {
        next unless /^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$/;
        my ($pc, $op, $args) = (hex $1, $2, $3);
        while ($i < $#f && $pc >= $f[$i][0] + $f[$i][1]) { $i++; %pg = () }
        next if $pc < $f[$i][0];
        my $target;
        if ($arch eq 'aarch64') {
            if ($op eq 'adrp' && $args =~ /^(x\d+),\s*(?:0x)?([0-9a-f]+)/) { $pg{$1} = hex $2; next }
            if ($op eq 'add' && $args =~ /^x\d+,\s*(x\d+),\s*#0x([0-9a-f]+)/ && exists $pg{$1}) { $target = $pg{$1} + hex $2 }
            elsif (($op eq 'bl' || $op eq 'b') && $args =~ /^(?:0x)?([0-9a-f]+)\b/) { $target = hex $1 }
        } else {
            if ($args =~ /\(%rip\).*#\s*(?:0x)?([0-9a-f]+)/) { $target = hex $1 }
            elsif ($op =~ /^(call|jmp)q?$/ && $args =~ /^(?:0x)?([0-9a-f]+)\b/) { $target = hex $1 }
        }
        next unless defined $target;
        if (exists $loc{$target}) { $votes{$i}{ $loc{$target} }++ }
        elsif (exists $start{$target} && $start{$target} != $i) { $callers{ $start{$target} }{$i} = 1 }
    }
    close $dis or die "size-table: $tool failed\n";

    # 4. Crates.
    my @crate_of_loc = map { crate_of($_->[0]) } @locs;
    my @own;
    for my $k (0 .. $#f) {
        my $v = $votes{$k} or next;
        my %c;
        $c{ $crate_of_loc[$_] } += $v->{$_} for keys %$v;
        my @ns = grep { !/^std:/ } keys %c;
        ($own[$k]) = sort { $c{$b} <=> $c{$a} || $a cmp $b } (@ns ? @ns : keys %c);
    }
    for my $round (1 .. 8) {
        my $changed = 0;
        for my $k (0 .. $#f) {
            next if defined $own[$k] && $own[$k] !~ /^std:/;
            my $cs = $callers{$k} or next;
            my %t;
            for my $c (keys %$cs) { my $o = $own[$c]; $t{$o}++ if defined $o && $o !~ /^std:/ }
            next unless %t;
            my ($b) = sort { $t{$b} <=> $t{$a} || $a cmp $b } keys %t;
            if (!defined $own[$k] || $own[$k] ne $b) { $own[$k] = $b; $changed++ }
        }
        last unless $changed;
    }
    my %crate;
    $crate{ $own[$_] // '(none)' } += $f[$_][1] for 0 .. $#f;

    # 5. First-party families.
    my %fn_cache;
    my (%fam_bytes, %fam_copies);
    for my $k (0 .. $#f) {
        my $v = $votes{$k} or next;
        my @bb = grep { $locs[$_][0] =~ m{(?:^|/)crates/[^/]+/} } keys %$v;
        next unless @bb;
        my ($best) = sort { $v->{$b} <=> $v->{$a} || $a <=> $b } @bb;
        my $key = family_key($src, @{ $locs[$best] }, \%fn_cache);
        $fam_bytes{$key} += $f[$k][1];
        $fam_copies{$key}++;
        printf STDERR "%x\t%d\t%s\n", $f[$k][0], $f[$k][1], $key if $ENV{SIZE_DUMP} && index($key, $ENV{SIZE_DUMP}) >= 0;
    }

    my $keep = $ENV{SIZE_FAMILIES} // 60;
    print "# busbar size table v1 (ci/size/size-table.pl; g2 attribution of a stripped release ELF)\n";
    print "# kind\tname\tbytes\tcopies\n";
    print "arch\t$arch\t0\t0\n";
    print "total\ttext\t$text\t", scalar(@f), "\n";
    for my $c (sort { $crate{$b} <=> $crate{$a} || $a cmp $b } keys %crate) {
        next if $crate{$c} < $CRATE_MIN;
        print "crate\t$c\t$crate{$c}\t0\n";
    }
    my @fam = sort { $fam_bytes{$b} <=> $fam_bytes{$a} || $a cmp $b } keys %fam_bytes;
    splice @fam, $keep if @fam > $keep;
    print "family\t$_\t$fam_bytes{$_}\t$fam_copies{$_}\n" for @fam;
}

sub crate_of {
    my ($s) = @_;
    return $1 =~ s/-[0-9][0-9.]*.*$//r if $s =~ m{registry/src/[^/]+/([^/]+)/};
    if ($s =~ m{git/checkouts/([^/]+)-[0-9a-f]{16}/[^/]+/(?:(crates|plane-[a-z]+|auth-[a-z]+|transport-[a-z]+|[a-z-]+)/)?}) {
        return $2 && $2 ne 'src' ? "git:$1/$2" : "git:$1";
    }
    return "bb:$1" if $s =~ m{(?:^|/)crates/([a-z0-9_-]+)/};
    return "std:$1" if $s =~ m{^/rustc/[0-9a-f]+/library/([a-z_]+)/} || $s =~ m{^library/([a-z_]+)/};
    return '?src' if $s =~ m{^src/};
    return '?' . substr($s, 0, 40);
}

# path::fn for a first-party Location: the nearest `fn name` at or above the line in the source
# tree (stable across edits that move lines); path:line when the file is not there.
sub family_key {
    my ($src, $path, $line, $cache) = @_;
    $path =~ s{^.*?(crates/[^/]+/)}{$1};
    my $lines = $cache->{$path} //= do {
        my @l;
        if (open my $fh, '<', "$src/$path") { @l = <$fh>; close $fh }
        \@l;
    };
    return "$path:$line" unless @$lines && $line <= @$lines;
    for (my $n = $line - 1; $n >= 0; $n--) {
        return "${path}::$1" if $lines->[$n] =~ /\bfn\s+([A-Za-z_][A-Za-z0-9_]*)/;
    }
    return "$path:$line";
}

sub read_table {
    my ($file) = @_;
    open my $fh, '<', $file or die "size-table: $file: $!\n";
    my %t;
    while (<$fh>) {
        next if /^#/ || !/\S/;
        chomp;
        my ($kind, $name, $bytes, $copies) = split /\t/;
        $t{"$kind\t$name"} = [$bytes, $copies // 0];
    }
    return \%t;
}

# The ratchet: a baseline row may shrink, never grow past tolerance; a NEW first-party family
# above SIZE_NEW_FAMILY bytes is a regression too (it is the next monomorphised helper). A crate the
# baseline does not list was below $CRATE_MIN there, so $CRATE_MIN is its baseline.
sub compare {
    my ($base_file, $cur_file) = @_;
    die "size-table: compare BASELINE CURRENT\n" unless defined $cur_file;
    my ($base, $cur) = (read_table($base_file), read_table($cur_file));
    my $tol = ($ENV{SIZE_TOL_PCT} // 2) / 100;
    my $slack = $ENV{SIZE_SLACK} // 32768;
    my $new_family = $ENV{SIZE_NEW_FAMILY} // 262144;
    my ($ba) = map { (split /\t/)[1] } grep { /^arch\t/ } keys %$base;
    my ($ca) = map { (split /\t/)[1] } grep { /^arch\t/ } keys %$cur;
    die "size-table: baseline is $ba, current is $ca: compare one architecture\n"
      unless defined $ba && defined $ca && $ba eq $ca;
    my ($fail, $down) = (0, 0);
    for my $k (sort keys %$base) {
        my ($kind) = split /\t/, $k;
        next if $kind eq 'arch';
        my $b = $base->{$k}[0];
        my $c = exists $cur->{$k} ? $cur->{$k}[0] : 0;
        if ($c > $b * (1 + $tol) + $slack) {
            printf "GREW\t%s\t%d -> %d (+%d)\n", $k, $b, $c, $c - $b;
            $fail++;
        } elsif ($c < $b - $slack) {
            printf "SHRANK\t%s\t%d -> %d (-%d)\n", $k, $b, $c, $b - $c;
            $down++;
        }
    }
    for my $k (sort keys %$cur) {
        my ($kind) = split /\t/, $k;
        next if exists $base->{$k};
        if ($kind eq 'crate' && $cur->{$k}[0] > $CRATE_MIN * (1 + $tol) + $slack) {
            printf "NEW\t%s\t%d\n", $k, $cur->{$k}[0];
            $fail++;
        } elsif ($kind eq 'family' && $cur->{$k}[0] >= $new_family) {
            printf "NEW\t%s\t%d bytes in %d copies\n", $k, @{ $cur->{$k} };
            $fail++;
        }
    }
    print $fail ? "size ratchet: $fail row(s) grew: shrink the code or, if the growth is wanted, commit the new table\n"
      : $down ? "size ratchet: green; $down row(s) shrank: commit the new table to lock the gain in\n"
      : "size ratchet: green\n";
    return $fail ? 1 : 0;
}
