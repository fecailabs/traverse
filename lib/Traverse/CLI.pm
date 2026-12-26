package Traverse::CLI;
use strict;
use warnings;

use Getopt::Long qw(GetOptionsFromArray);

my $usage = <<'USAGE';
traverse - path traversal sequence generator, encoder and attack runner

usage:
  traverse sequences [--depth n] [--json] [-o file] [-q]
  traverse encode -p path [--enc url|double|overlong|nullphp|nulljpg] [--depth n] [--json] [-o file] [-q]
  traverse validate -p path [--json] [-o file] [-q]
  traverse attack url -p param [--marker list] [--depth n] [-c n] [-t sec] [--suffix] [--json] [-o file] [-q]
  traverse help
  traverse version
USAGE

sub run {
    my ($argv, $writer, $errwriter) = @_;
    $writer    //= sub { print @_ };
    $errwriter //= sub { print STDERR @_ };

    for my $flag (@$argv) {
        if ($flag eq '--version') {
            $writer->("traverse $Traverse::VERSION\n");
            return 0;
        }
    }
    my $mode = shift @$argv // 'help';

    if ($mode eq 'help')    { $writer->($usage); return 0 }
    if ($mode eq 'version') { $writer->("traverse $Traverse::VERSION\n"); return 0 }

    $errwriter->("unknown mode: $mode\n");
    $errwriter->($usage);
    return 2;
}

sub parse_options {
    my ($argv, $specs) = @_;
    my %opt;
    my $ok = eval {
        GetOptionsFromArray($argv, \%opt, @$specs);
        1;
    };
    return ({}, 2) unless $ok;
    return (\%opt, 0);
}

1;
