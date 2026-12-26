package Traverse::Check;
use strict;
use warnings;

use Exporter qw(import);
use Traverse::Encode qw(unurl);

our @EXPORT_OK = qw(analyse);

my $max_passes = 8;

sub analyse {
    my ($input) = @_;
    $input //= '';
    my $decoded = $input;
    my $passes = 0;
    for (1 .. $max_passes) {
        my $next = unurl($decoded);
        last if $next eq $decoded;
        $decoded = $next;
        $passes++;
    }
    $decoded =~ s/\xc0\xae/./g;
    $decoded =~ s/\xc0\xaf/\//g;
    my ($levels, $style) = traversal_profile($decoded);
    my $absolute = $decoded =~ /^\// || $decoded =~ /^[A-Za-z]:[\/\\]/ ? 1 : 0;
    if ($decoded =~ /^[A-Za-z]:[\/\\]/) { $style = 'windows' }
    my $nullbyte = index($decoded, "\x00") >= 0 ? 1 : 0;
    return {
        input    => $input,
        decoded  => $decoded,
        decodes  => $passes,
        levels   => $levels,
        style    => $style,
        absolute => $absolute,
        escapes  => $levels > 0 || $absolute ? 1 : 0,
        nullbyte => $nullbyte,
    };
}

sub traversal_profile {
    my ($path) = @_;
    my $slashes      = 0;
    my $backslashes  = 0;
    my $levels       = 0;
    while ($path =~ /^\.\.[\/\\]/) {
        $levels++;
        $backslashes = 1 if $path =~ /^\.\.\\/;
        $slashes     = 1 if $path =~ /^\.\.\//;
        $path = substr($path, 3);
    }
    my $style = 'none';
    if ($slashes && $backslashes) { $style = 'mixed' }
    elsif ($backslashes)          { $style = 'windows' }
    elsif ($slashes)              { $style = 'unix' }
    return ($levels, $style);
}

1;
