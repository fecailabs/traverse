package Traverse::Output;
use strict;
use warnings;

use Exporter qw(import);
use JSON::PP;

our @EXPORT_OK = qw(json save banner sequences_text encode_text validate_text attack_text);

sub json {
    my ($data) = @_;
    return JSON::PP->new->canonical->pretty->encode($data);
}

sub save {
    my ($path, $content) = @_;
    open my $fh, '>', $path or return "$!";
    print {$fh} $content;
    close $fh or return "$!";
    return undef;
}

sub banner {
    my ($quiet, $writer) = @_;
    return if $quiet;
    $writer //= sub { print STDERR @_ };
    $writer->("traverse $Traverse::VERSION - authorised security testing only\n");
}

sub sequences_text {
    my ($entries) = @_;
    my $text    = '';
    my $current = undef;
    for my $entry (@$entries) {
        if (!defined $current || $current ne $entry->{family}) {
            $current = $entry->{family};
            $text .= "$current\n";
        }
        $text .= "  $entry->{sequence}\n";
    }
    return $text;
}

sub encode_text {
    my ($report) = @_;
    my $text = '';
    $text .= "input $report->{input}\n";
    $text .= "enc $report->{enc}\n";
    $text .= "unit $report->{unit}\n";
    $text .= "levels $report->{levels}\n";
    for my $variant (@{ $report->{variants} }) {
        $text .= sprintf("%3d %s\n", $variant->{depth}, $variant->{sequence});
    }
    return $text;
}

sub validate_text {
    my ($report) = @_;
    my $text = '';
    $text .= "input $report->{input}\n";
    $text .= "decoded $report->{decoded}\n";
    $text .= "decodes $report->{decodes}\n";
    $text .= "levels $report->{levels}\n";
    $text .= "style $report->{style}\n";
    $text .= $report->{absolute} ? "absolute yes\n" : "absolute no\n";
    $text .= $report->{escapes}  ? "escapes yes\n" : "escapes no\n";
    $text .= $report->{nullbyte} ? "nullbyte yes\n" : "nullbyte no\n";
    return $text;
}

sub attack_text {
    my ($result) = @_;
    my $text = '';
    $text .= "target $result->{url}\n";
    $text .= "param $result->{param}\n";
    $text .= "depth $result->{depth}\n";
    $text .= "requests $result->{requests} errors $result->{errors}\n";
    if (@{ $result->{hits} }) {
        my $n = 0;
        for my $hit (@{ $result->{hits} }) {
            $n++;
            $text .= "hit $n sequence=$hit->{sequence} reason=$hit->{reason}";
            $text .= " marker=$hit->{marker}" if defined $hit->{marker};
            $text .= " status=$hit->{status} length=$hit->{length}\n";
        }
        $text .= "winner $result->{winner}{sequence}\n";
    }
    else {
        $text .= "no hit\n";
    }
    return $text;
}

1;
