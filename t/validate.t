use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use Traverse;
use Traverse::Check qw(analyse);

my $report = analyse('..%2f..%2fetc%2fpasswd');
is_deeply $report, {
    input    => '..%2f..%2fetc%2fpasswd',
    decoded  => '../../etc/passwd',
    decodes  => 1,
    levels   => 2,
    style    => 'unix',
    absolute => 0,
    escapes  => 1,
    nullbyte => 0,
}, 'single encoded payload decodes to two escape levels';

my $double = analyse('%252e%252e%252fetc%2fpasswd');
is $double->{decoded}, '../etc/passwd', 'double encoded payload decodes to one level';
is $double->{decodes}, 2, 'double encoded payload needs two decode passes';
is $double->{levels}, 1, 'double encoded payload escapes one level';
is $double->{escapes}, 1, 'double encoded payload escapes the document root';

my $plain = analyse('../../etc/passwd');
is $plain->{decodes}, 0, 'plain payload needs no decode passes';
is $plain->{levels}, 2, 'plain payload keeps two levels';
is $plain->{escapes}, 1, 'plain payload escapes';
is $plain->{style}, 'unix', 'plain payload style is unix';

my $safe = analyse('etc/passwd');
is $safe->{escapes}, 0, 'relative path does not escape';
is $safe->{levels}, 0, 'relative path has no levels';
is $safe->{style}, 'none', 'relative path has no style';
is $safe->{absolute}, 0, 'relative path is not absolute';

my $windows = analyse('..\..\boot.ini');
is $windows->{levels}, 2, 'windows payload has two levels';
is $windows->{style}, 'windows', 'windows payload style';
is $windows->{escapes}, 1, 'windows payload escapes';

my $mixed = analyse('..\../etc/passwd');
is $mixed->{levels}, 2, 'mixed payload has two levels';
is $mixed->{style}, 'mixed', 'mixed payload style is mixed';

my $overlong = analyse('%c0%ae%c0%ae/etc/passwd');
is $overlong->{decoded}, '../etc/passwd', 'overlong bytes normalise to dots';
is $overlong->{decodes}, 1, 'overlong payload needs one decode pass';
is $overlong->{levels}, 1, 'overlong payload escapes one level';
is $overlong->{escapes}, 1, 'overlong payload escapes';

my $null = analyse('../etc/passwd%00.php');
is $null->{nullbyte}, 1, 'null byte suffix is reported';
is $null->{levels}, 1, 'null byte payload keeps its level';
is $null->{decoded}, "../etc/passwd\x00.php", 'null byte survives decoding';

my $absolute = analyse('/etc/passwd');
is $absolute->{absolute}, 1, 'absolute path is flagged';
is $absolute->{levels}, 0, 'absolute path has no traversal levels';
is $absolute->{escapes}, 1, 'absolute path escapes by override';

my $drive = analyse('c:\\windows\\win.ini');
is $drive->{absolute}, 1, 'windows drive path is flagged absolute';
is $drive->{style}, 'windows', 'windows drive path style';
is $drive->{escapes}, 1, 'windows drive path escapes by override';

my $deep = analyse('%25252e%25252e%25252f');
is $deep->{decodes}, 3, 'triple encoded payload needs three passes';
is $deep->{decoded}, '../', 'triple encoded payload decodes to traversal';
is $deep->{levels}, 1, 'triple encoded payload escapes one level';

my $capped = analyse('%25' x 12 . '2e2e%252f');
ok defined $capped->{levels}, 'deeply encoded payload terminates';
ok $capped->{decodes} <= 8, 'decode passes stay bounded';

my $empty = analyse();
is $empty->{input}, '', 'missing input becomes empty string';
is $empty->{escapes}, 0, 'missing input does not escape';

done_testing();
