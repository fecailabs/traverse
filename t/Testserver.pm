package Testserver;
use strict;
use warnings;

use IO::Socket::INET;
use POSIX qw(_exit);

sub start {
    my ($mode, $magic) = @_;
    $mode  //= 'magic';
    $magic //= '';

    my $listener = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        LocalPort => 0,
        Proto     => 'tcp',
        Listen    => 128,
        ReuseAddr => 1,
    ) or die "listener: $!";
    my $port = $listener->sockport;

    pipe(my $reader, my $writer) or die "pipe: $!";
    select((select($writer), $| = 1)[0]);

    my $pid = fork;
    die "fork: $!" unless defined $pid;
    if ($pid == 0) {
        close $reader;
        while (my $client = $listener->accept) {
            my $request = read_request($client);
            next unless defined $request;
            print {$writer} "$request\n";
            my $hit = $mode eq 'magic' && index($request, $magic) >= 0 ? 1 : 0;
            my $status = $hit ? '200 OK' : '404 Not Found';
            my $body   = $hit ? "root:x:0:0:root\n" : "nope\n";
            print {$client} "HTTP/1.0 $status\r\nContent-Type: text/plain\r\n"
                . "Content-Length: " . length($body) . "\r\n\r\n$body";
            close $client;
        }
        _exit(0);
    }
    close $writer;
    close $listener;
    return { pid => $pid, port => $port, reader => $reader };
}

sub read_request {
    my ($client) = @_;
    $client->timeout(10);
    my $raw = '';
    while (1) {
        my $line = <$client>;
        last unless defined $line;
        $raw .= $line;
        last if $raw =~ /\r\n\r\n\z/ || $raw =~ /\n\n\z/;
    }
    return undef unless length $raw;
    return (split /\r?\n/, $raw)[0];
}

sub stop {
    my ($server) = @_;
    kill 'TERM', $server->{pid};
    waitpid $server->{pid}, 0;
    my @lines = readline $server->{reader};
    chomp @lines;
    return \@lines;
}

1;
