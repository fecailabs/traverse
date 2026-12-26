use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin";
use Test::More;
use Testserver;
use Traverse;
use Traverse::Attack qw(run parse_url escape_value request_path);
use Traverse::Sequences qw(corpus);

my $magic = '..%2fetc/passwd';

is escape_value('a b&c#d+e'), 'a%20b%26c%23d%2be', 'escape_value protects query syntax only';
is escape_value('../../etc/passwd'), '../../etc/passwd', 'escape_value leaves traversal intact';
is escape_value('..%2fetc/passwd'), '..%2fetc/passwd', 'escape_value leaves encoding intact';

is request_path('/page', 'file', '../etc/passwd'), '/page?file=../etc/passwd', 'request path appends param';
is request_path('/page?lang=en', 'file', 'x'), '/page?lang=en&file=x', 'request path reuses an existing query';

is_deeply [parse_url('http://127.0.0.1:8080/page')], ['127.0.0.1', 8080, '/page', undef],
    'parse url splits host, port and path';
is_deeply [parse_url('http://host')], ['host', 80, '/', undef], 'parse url defaults port and path';
is_deeply [parse_url('http://host?a=1')], ['host', 80, '/', '?a=1'], 'parse url keeps an existing query';

ok !eval { run(url => undef) }, 'run without url dies';
ok !eval { run(url => 'https://host/page') }, 'https target is rejected';
like $@, qr/plain http/, 'https rejection message';

my $server = Testserver::start('magic', $magic);
my $result = run(
    url         => "http://127.0.0.1:$server->{port}/page",
    param       => 'file',
    depth       => 2,
    concurrency => 1,
    timeout     => 10,
);
my $expected_requests = scalar(corpus(2)) + 1;
is $result->{requests}, $expected_requests, 'runner counts baseline plus every sequence';
is $result->{errors}, 0, 'no connection errors against the magic server';
is $result->{winner}{sequence}, $magic, 'winner is the encoded sequence';
is $result->{winner}{reason}, 'marker', 'winner is classified by marker';
is $result->{winner}{marker}, 'root:x:0:', 'winning marker is reported';
is $result->{winner}{status}, 200, 'winner status is 200';
is $result->{winner}{family}, 'encoded', 'winner family is reported';
is scalar(@{ $result->{hits} }), 2, 'exactly two corpus entries carry the magic substring';
for my $hit (@{ $result->{hits} }) {
    like $hit->{sequence}, qr/\Q$magic\E/, 'every hit carries the magic sequence';
}
my $log = Testserver::stop($server);
is scalar(@$log), $expected_requests, 'server observed baseline plus every sequence';
my @magic_seen = grep { index($_, $magic) >= 0 } @$log;
is scalar(@magic_seen), 2, 'server saw the magic sequence twice';

my $quiet = Testserver::start('never');
my $none = run(
    url         => "http://127.0.0.1:$quiet->{port}/page",
    param       => 'file',
    depth       => 2,
    concurrency => 1,
    timeout     => 10,
);
is scalar(@{ $none->{hits} }), 0, 'never matching server yields no hits';
is $none->{winner}, undef, 'no winner without hits';
is $none->{requests}, $expected_requests, 'never matching server still receives every request';
is $none->{errors}, 0, 'never matching server causes no errors';
Testserver::stop($quiet);

my $served = Testserver::start('never');
my $suffixed = run(
    url         => "http://127.0.0.1:$served->{port}/page",
    param       => 'file',
    depth       => 2,
    concurrency => 1,
    timeout     => 10,
    suffix      => 1,
);
is $suffixed->{suffix}, 1, 'suffix mode is reported in the result';
my $suffix_log = Testserver::stop($served);
my @jpg = grep { /%00\.jpg/ } @$suffix_log;
ok @jpg > 0, 'suffix mode appends the null byte jpg suffix';
my @double = grep { /%00\.php%00\.jpg/ } @$suffix_log;
is scalar(@double), 0, 'sequences already carrying a null byte are not double suffixed';
my @php = grep { /%00\.php/ } @$suffix_log;
ok @php > 0, 'null php corpus entries keep their own suffix';

my $concurrent = Testserver::start('never');
my $parallel = run(
    url         => "http://127.0.0.1:$concurrent->{port}/page",
    param       => 'file',
    depth       => 2,
    concurrency => 4,
    timeout     => 10,
);
is scalar(@{ $parallel->{hits} }), 0, 'concurrent run against never matching server yields no hits';
is $parallel->{requests}, $expected_requests, 'concurrent run issues every request';
is $parallel->{errors}, 0, 'concurrent run records no errors';
my $parallel_log = Testserver::stop($concurrent);
is scalar(@$parallel_log), $expected_requests, 'server observed every concurrent request';

my $hit_server = Testserver::start('magic', $magic);
my $parallel_hit = run(
    url         => "http://127.0.0.1:$hit_server->{port}/page",
    param       => 'file',
    depth       => 2,
    concurrency => 4,
    timeout     => 10,
);
is $parallel_hit->{winner}{sequence}, $magic, 'concurrent run still reports the lowest indexed hit as winner';
Testserver::stop($hit_server);

done_testing();
