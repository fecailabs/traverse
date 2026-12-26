package Traverse::CLI;
use strict;
use warnings;

use Getopt::Long qw(GetOptionsFromArray);
use Traverse::Attack ();
use Traverse::Check qw(analyse);
use Traverse::Encode qw(encoders variants);
use Traverse::Output qw(json save banner attack_text sequences_text encode_text validate_text);
use Traverse::Sequences qw(corpus split_prefix);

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
    $mode = 'help' if $mode eq '-h' || $mode eq '--help';

    if ($mode eq 'help')    { $writer->($usage); return 0 }
    if ($mode eq 'version') { $writer->("traverse $Traverse::VERSION\n"); return 0 }

    if ($mode eq 'sequences') {
        my ($opt, $code) = parse_options($argv, ['depth=i', 'json', 'o=s', 'q']);
        return bail($errwriter, $code) if $code;
        my $depth = $opt->{depth} // 6;
        unless ($depth =~ /^\d+$/ && $depth >= 1) {
            $errwriter->("depth must be a positive integer\n");
            return 2;
        }
        my @entries = corpus($depth);
        my $content = $opt->{json} ? json([@entries]) : sequences_text(\@entries);
        return emit($writer, $errwriter, $opt, $content);
    }

    if ($mode eq 'encode') {
        my ($opt, $code) = parse_options($argv, ['p=s', 'enc=s', 'depth=i', 'json', 'o=s', 'q']);
        return bail($errwriter, $code) if $code;
        unless (defined $opt->{p}) {
            $errwriter->("no payload given (-p)\n");
            return 2;
        }
        my $enc = $opt->{enc} // 'url';
        unless (grep { $_ eq $enc } encoders()) {
            $errwriter->("unknown encoder: $enc\n");
            return 2;
        }
        my $depth = $opt->{depth} // 1;
        unless ($depth =~ /^\d+$/ && $depth >= 1) {
            $errwriter->("depth must be a positive integer\n");
            return 2;
        }
        my ($unit, $levels) = split_prefix($opt->{p});
        my $report = {
            input    => $opt->{p},
            enc      => $enc,
            depth    => $depth,
            unit     => $unit,
            levels   => $levels,
            variants => [variants($opt->{p}, $enc, $depth)],
        };
        my $content = $opt->{json} ? json($report) : encode_text($report);
        return emit($writer, $errwriter, $opt, $content);
    }

    if ($mode eq 'validate') {
        my ($opt, $code) = parse_options($argv, ['p=s', 'json', 'o=s', 'q']);
        return bail($errwriter, $code) if $code;
        unless (defined $opt->{p}) {
            $errwriter->("no payload given (-p)\n");
            return 2;
        }
        my $report = analyse($opt->{p});
        my $content = $opt->{json} ? json($report) : validate_text($report);
        my $rc = emit($writer, $errwriter, $opt, $content);
        return $rc if $rc;
        return $report->{escapes} ? 0 : 1;
    }

    if ($mode eq 'attack') {
        my ($opt, $code) = parse_options($argv,
            ['p=s', 'marker=s', 'depth=i', 'c=i', 't=i', 'suffix', 'json', 'o=s', 'q']);
        return bail($errwriter, $code) if $code;
        my $url = shift @$argv;
        unless (defined $url && length $url) {
            $errwriter->("no target url given\n");
            return 2;
        }
        my $depth = $opt->{depth} // 6;
        unless ($depth =~ /^\d+$/ && $depth >= 1) {
            $errwriter->("depth must be a positive integer\n");
            return 2;
        }
        my $concurrency = $opt->{c} // 8;
        unless ($concurrency =~ /^\d+$/ && $concurrency >= 1) {
            $errwriter->("concurrency must be a positive integer\n");
            return 2;
        }
        my $timeout = $opt->{t} // 10;
        unless ($timeout =~ /^\d+$/ && $timeout >= 1) {
            $errwriter->("timeout must be a positive integer\n");
            return 2;
        }
        my @markers = defined $opt->{marker} ? split /,/, $opt->{marker} : ();
        banner($opt->{q}, $errwriter);
        my $result = eval {
            Traverse::Attack::run(
                url         => $url,
                param       => $opt->{p} // 'file',
                depth       => $depth,
                markers     => \@markers,
                concurrency => $concurrency,
                timeout     => $timeout,
                suffix      => $opt->{suffix} ? 1 : 0,
            );
        };
        if ($@) {
            $errwriter->($@);
            return 2;
        }
        my $content = $opt->{json} ? json($result) : attack_text($result);
        my $rc = emit($writer, $errwriter, $opt, $content);
        return $rc if $rc;
        return @{ $result->{hits} } ? 0 : 1;
    }

    $errwriter->("unknown mode: $mode\n");
    $errwriter->($usage);
    return 2;
}

sub parse_options {
    my ($argv, $specs) = @_;
    my %opt;
    my $ok;
    {
        local $SIG{__WARN__} = sub { };
        $ok = eval { GetOptionsFromArray($argv, \%opt, @$specs) };
    }
    return ({}, 2) unless $ok;
    return (\%opt, 0);
}

sub bail {
    my ($errwriter, $code) = @_;
    $errwriter->($usage) if $code == 2;
    return $code;
}

sub emit {
    my ($writer, $errwriter, $opt, $content) = @_;
    if ($opt->{o}) {
        my $err = save($opt->{o}, $content);
        if (defined $err) {
            $errwriter->("write $opt->{o}: $err\n");
            return 2;
        }
        return 0;
    }
    $writer->($content);
    return 0;
}

1;
