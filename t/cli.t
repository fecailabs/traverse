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

done_testing();
