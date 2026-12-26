package Traverse::Encode;
use strict;
use warnings;

use Exporter qw(import);
use Traverse::Sequences qw(split_prefix);

our @EXPORT_OK = qw(url unurl double overlong nullext nullphp nulljpg encoders apply variants);

sub url {
    my ($path) = @_;
    $path //= '';
    $path =~ s/([^A-Za-z0-9])/sprintf('%%%02x', ord($1))/ge;
    return $path;
}

sub unurl {
    my ($path) = @_;
    $path //= '';
    $path =~ s/%([0-9a-fA-F]{2})/chr(hex($1))/ge;
    return $path;
}

sub double { return url(url($_[0] // '')) }

sub overlong {
    my ($path) = @_;
    $path //= '';
    $path =~ s/\./%c0%ae/g;
    return $path;
}

sub nullext {
    my ($path, $ext) = @_;
    $path //= '';
    $ext //= 'php';
    return $path . '%00.' . $ext;
}

sub nullphp { return nullext($_[0], 'php') }

sub nulljpg { return nullext($_[0], 'jpg') }

my %encoders = (
    url      => \&url,
    double   => \&double,
    overlong => \&overlong,
    nullphp  => \&nullphp,
    nulljpg  => \&nulljpg,
);

sub encoders { return qw(url double overlong nullphp nulljpg) }

sub apply {
    my ($name, $path) = @_;
    my $code = $encoders{$name};
    die "unknown encoder: $name\n" unless $code;
    return $code->($path);
}

sub variants {
    my ($payload, $enc, $depth) = @_;
    $enc   //= 'url';
    $depth //= 1;
    my ($unit, $levels, $target) = split_prefix($payload // '');
    my $top = $depth > $levels ? $depth : $levels;
    my @range = $levels > 0 ? ($levels .. $top) : (1 .. $top);
    my @out;
    for my $d (@range) {
        push @out, { depth => $d, sequence => apply($enc, ($unit x $d) . $target) };
    }
    return @out;
}

1;
