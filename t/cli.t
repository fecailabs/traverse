use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin";
use File::Temp qw(tempdir);
use JSON::PP qw(decode_json);
use Test::More;
use Testserver;
use Traverse;

my @stdout;
my @stderr;
my $out = sub { push @stdout, @_ };
my $err = sub { push @stderr, @_ };

my $json = sub {
    my $text = join '', @_;
    return decode_json $text;
};

@stdout = ();
is Traverse::CLI::run(['sequences', '--depth', '2', '--json'], $out), 0, 'sequences json exits zero';
my $entries = $json->(@stdout);
is scalar(@$entries), 26, 'sequences json has one entry per corpus sequence';
is $entries->[0]{family},   'unix',          'first corpus entry family';
is $entries->[0]{sequence}, '../etc/passwd', 'first corpus entry sequence';

@stdout = ();
is Traverse::CLI::run(['sequences', '--depth', '1'], $out), 0, 'sequences text exits zero';
my $text = join '', @stdout;
like $text, qr/^unix\n/, 'sequences text groups by family';
like $text, qr/^  \.\.\/etc\/passwd$/m, 'sequences text lists unix depth one';
like $text, qr/^windows\n/m, 'sequences text lists windows family';
like $text, qr/^absolute\n/m, 'sequences text lists absolute family';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['sequences', '--depth', '0'], $out, $err), 2, 'sequences rejects depth zero';
like join('', @stderr), qr/depth must be a positive integer/, 'sequences depth message';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['sequences', '--bogus'], $out, $err), 2, 'sequences rejects unknown option';

@stdout = ();
is Traverse::CLI::run(['encode', '-p', '../../etc/passwd', '--enc', 'url', '--depth', '4', '--json'], $out), 0,
    'encode json exits zero';
my $encoded = $json->(@stdout);
is $encoded->{input},  '../../etc/passwd', 'encode json keeps input';
is $encoded->{enc},    'url',              'encode json keeps encoder';
is $encoded->{unit},   '../',              'encode json keeps detected unit';
is $encoded->{levels}, 2,                  'encode json keeps payload levels';
is scalar(@{ $encoded->{variants} }), 3, 'encode json emits variants from payload depth';
is $encoded->{variants}[0]{sequence}, '%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'encode json depth two variant';

@stdout = ();
is Traverse::CLI::run(['encode', '-p', '../etc/passwd', '--enc', 'overlong'], $out), 0, 'encode text exits zero';
$text = join '', @stdout;
like $text, qr/^input \.\.\/etc\/passwd$/m, 'encode text shows input';
like $text, qr/^enc overlong$/m, 'encode text shows encoder';
like $text, qr/^  1 %c0%ae%c0%ae\/etc\/passwd$/m, 'encode text shows numbered variant';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['encode'], $out, $err), 2, 'encode without payload exits two';
like join('', @stderr), qr/no payload given/, 'encode payload message';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['encode', '-p', 'x', '--enc', 'rot13'], $out, $err), 2, 'encode rejects unknown encoder';
like join('', @stderr), qr/unknown encoder: rot13/, 'encode encoder message';

@stdout = ();
is Traverse::CLI::run(['validate', '-p', '..%2f..%2fetc%2fpasswd', '--json'], $out), 0, 'validate escaping exits zero';
my $report = $json->(@stdout);
is $report->{input},   '..%2f..%2fetc%2fpasswd', 'validate json keeps input';
is $report->{decoded}, '../../etc/passwd',       'validate json keeps decoded path';
is $report->{levels},  2,                        'validate json keeps levels';
is $report->{escapes}, 1,                        'validate json flags escape';
is $report->{style},   'unix',                   'validate json keeps style';

@stdout = ();
is Traverse::CLI::run(['validate', '-p', 'etc/passwd', '--json'], $out), 1, 'validate contained path exits one';
$report = $json->(@stdout);
is $report->{escapes}, 0, 'validate json reports no escape';

@stdout = ();
is Traverse::CLI::run(['validate', '-p', '../etc/passwd'], $out), 0, 'validate text escaping exits zero';
$text = join '', @stdout;
like $text, qr/^decoded \.\.\/etc\/passwd$/m, 'validate text shows decoded path';
like $text, qr/^escapes yes$/m, 'validate text shows escape verdict';

@stdout = ();
is Traverse::CLI::run(['validate', '-p', 'etc/passwd'], $out), 1, 'validate text contained exits one';
like join('', @stdout), qr/^escapes no$/m, 'validate text shows contained verdict';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['validate'], $out, $err), 2, 'validate without payload exits two';
like join('', @stderr), qr/no payload given/, 'validate payload message';

my $dir  = tempdir CLEANUP => 1;
my $file = "$dir/out.txt";
@stdout = ();
is Traverse::CLI::run(['sequences', '--depth', '1', '-o', $file], $out), 0, 'output flag exits zero';
is join('', @stdout), '', 'output flag keeps stdout empty';
ok -s $file, 'output flag writes the file';
open my $fh, '<', $file or die "read $file: $!";
my $saved = do { local $/; <$fh> };
close $fh;
like $saved, qr/\.\.\/etc\/passwd/, 'saved output carries sequences';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['sequences', '-o', "$dir/no/such/dir/out.txt"], $out, $err), 2, 'unwritable output exits two';
like join('', @stderr), qr/write /, 'unwritable output message';

my $magic  = '..%2fetc/passwd';
my $server = Testserver::start('magic', $magic);
@stdout = ();
@stderr = ();
my $rc = Traverse::CLI::run(
    ['attack', "http://127.0.0.1:$server->{port}/page", '-p', 'file', '--depth', '2', '-c', '1', '-t', '5', '--json'],
    $out, $err
);
is $rc, 0, 'attack with hits exits zero';
like join('', @stderr), qr/authorised security testing only/, 'attack prints banner on stderr';
my $result = $json->(@stdout);
is $result->{winner}{sequence}, $magic, 'attack json winner is the encoded sequence';
is $result->{winner}{reason},   'marker', 'attack json winner reason';
is $result->{requests},         27, 'attack json counts baseline plus every sequence';
is $result->{param},            'file', 'attack json keeps param name';
is scalar(@{ $result->{hits} }), 2, 'attack json keeps every hit';

@stdout = ();
@stderr = ();
$rc = Traverse::CLI::run(
    ['attack', "http://127.0.0.1:$server->{port}/page", '--depth', '2', '-c', '1', '-t', '5', '-q'],
    $out, $err
);
is $rc, 0, 'attack text mode exits zero';
is join('', @stderr), '', 'quiet flag suppresses the banner';
$text = join '', @stdout;
like $text, qr/^target http:\/\/127\.0\.0\.1:\d+\/page$/m, 'attack text shows target';
like $text, qr/^param file$/m, 'attack text shows param';
like $text, qr/^winner \.\.%2fetc\/passwd$/m, 'attack text shows winner';
Testserver::stop($server);

my $quiet = Testserver::start('never');
@stdout = ();
@stderr = ();
$rc = Traverse::CLI::run(
    ['attack', "http://127.0.0.1:$quiet->{port}/page", '--depth', '2', '-c', '2', '-t', '5', '--json'],
    $out, $err
);
is $rc, 1, 'attack without hits exits one';
$result = $json->(@stdout);
is scalar(@{ $result->{hits} }), 0, 'attack json has no hits';
is $result->{winner}, undef, 'attack json winner is null without hits';
Testserver::stop($quiet);

my $custom = Testserver::start('magic', $magic);
@stdout = ();
$rc = Traverse::CLI::run(
    ['attack', "http://127.0.0.1:$custom->{port}/page", '--depth', '2', '-c', '1', '-t', '5', '--marker', 'root:x:0', '--json'],
    $out, $err
);
is $rc, 0, 'custom marker attack exits zero';
$result = $json->(@stdout);
is $result->{winner}{marker}, 'root:x:0', 'custom marker is used and reported';
Testserver::stop($custom);

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['attack'], $out, $err), 2, 'attack without url exits two';
like join('', @stderr), qr/no target url given/, 'attack url message';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['attack', 'https://host/page'], $out, $err), 2, 'attack rejects https targets';
like join('', @stderr), qr/plain http/, 'attack https message';

my $outfile = "$dir/attack.json";
@stdout = ();
is Traverse::CLI::run(
    ['attack', "http://127.0.0.1:$quiet->{port}/page", '--depth', '2', '-c', '1', '-t', '5', '--json', '-o', $outfile],
    $out, $err
), 1, 'attack output flag keeps exit code';
is join('', @stdout), '', 'attack output flag keeps stdout empty';
ok -s $outfile, 'attack output flag writes the file';

done_testing();
