use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use Traverse;
use Traverse::Encode qw(url unurl double overlong nullext nullphp nulljpg encoders apply variants);

is url('../../etc/passwd'), '%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'url encodes dots and slashes';
is url('a b'), 'a%20b', 'url encodes space';
is url('ABCxyz019'), 'ABCxyz019', 'url keeps alphanumerics';
is url('/etc/hosts'), '%2fetc%2fhosts', 'url encodes path slashes';
is url('..%2fetc/passwd'), '%2e%2e%252fetc%2fpasswd', 'url re encodes percent signs';

is unurl('%2e%2e%2f%2e%2e%2fetc%2fpasswd'), '../../etc/passwd', 'unurl decodes path';
is unurl(url('../../etc/passwd')), '../../etc/passwd', 'url roundtrip';
is unurl('%c0%ae'), chr(0xc0) . chr(0xae), 'unurl produces raw overlong bytes';
is unurl('%252e%252e%252f'), '%2e%2e%2f', 'unurl peels one encoding layer';

is double('../../etc/passwd'), '%252e%252e%252f%252e%252e%252fetc%252fpasswd', 'double encodes twice at byte level';
is double('a b'), 'a%2520b', 'double encodes space twice';
is double('../../'), url(url('../../')), 'double equals two url passes';

is overlong('../../etc/passwd'), '%c0%ae%c0%ae/%c0%ae%c0%ae/etc/passwd', 'overlong maps dots at byte level';
is overlong('..'), '%c0%ae%c0%ae', 'overlong maps bare dots';
is overlong('a.b'), 'a%c0%aeb', 'overlong keeps neighbours literal';
is overlong('..\..\boot.ini'), '%c0%ae%c0%ae\%c0%ae%c0%ae\boot%c0%aeini', 'overlong maps every dot and keeps backslashes literal';

is nullphp('../etc/passwd'), '../etc/passwd%00.php', 'nullphp appends null byte and php';
is nulljpg('../etc/passwd'), '../etc/passwd%00.jpg', 'nulljpg appends null byte and jpg';
is nullext('../etc/passwd', 'log'), '../etc/passwd%00.log', 'nullext takes a custom extension';

is_deeply [encoders()], [qw(url double overlong nullphp nulljpg)], 'encoder list is stable';
is apply('url', 'a b'), 'a%20b', 'apply dispatches url';
is apply('double', '../'), url(url('../')), 'apply dispatches double';
is apply('overlong', '..'), '%c0%ae%c0%ae', 'apply dispatches overlong';
is apply('nullphp', 'x'), 'x%00.php', 'apply dispatches nullphp';
ok !eval { apply('rot13', 'x') }, 'unknown encoder dies';
like $@, qr/unknown encoder/, 'unknown encoder message';

my @as_is = variants('../../etc/passwd', 'url', 1);
is scalar(@as_is), 1, 'payload depth above requested depth yields the payload itself';
is $as_is[0]{depth}, 2, 'single variant keeps payload depth';
is $as_is[0]{sequence}, '%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'single variant is the encoded payload';

my @deep = variants('../../etc/passwd', 'url', 4);
is scalar(@deep), 3, 'depth four yields variants from payload depth up';
is_deeply [map { $_->{depth} } @deep], [2, 3, 4], 'variant depths ascend from payload depth';
is $deep[0]{sequence}, '%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'first variant encodes two levels';
is $deep[1]{sequence}, '%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'second variant encodes three levels';
is $deep[2]{sequence}, '%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'third variant encodes four levels';

my @plain = variants('etc/passwd', 'url', 2);
is scalar(@plain), 2, 'payload without traversal starts at depth one';
is $plain[0]{sequence}, '%2e%2e%2fetc%2fpasswd', 'depth one variant';
is $plain[1]{sequence}, '%2e%2e%2f%2e%2e%2fetc%2fpasswd', 'depth two variant';

my @win = variants('..\..\boot.ini', 'overlong', 3);
is scalar(@win), 2, 'windows payload keeps its backslash unit and starts at its own depth';
is_deeply [map { $_->{depth} } @win], [2, 3], 'windows variant depths start at payload depth';
is $win[0]{sequence}, '%c0%ae%c0%ae\%c0%ae%c0%ae\boot%c0%aeini', 'windows depth two variant';
is $win[1]{sequence}, '%c0%ae%c0%ae\%c0%ae%c0%ae\%c0%ae%c0%ae\boot%c0%aeini', 'windows depth three variant';

my @null = variants('etc/passwd', 'nullphp', 2);
is scalar(@null), 2, 'nullphp variants carry the suffix';
is $null[0]{sequence}, '../etc/passwd%00.php', 'nullphp depth one variant';
is $null[1]{sequence}, '../../etc/passwd%00.php', 'nullphp depth two variant';

my @already = variants('..%2fetc/passwd', 'url', 1);
is scalar(@already), 1, 'encoded payload yields one variant';
is $already[0]{sequence}, '%2e%2e%252fetc%2fpasswd', 'encoding an encoded payload doubles the encoding';

my @default = variants('etc/passwd');
is scalar(@default), 1, 'variants default to depth one';
is $default[0]{sequence}, '%2e%2e%2fetc%2fpasswd', 'variants default to the url encoder';

ok !eval { variants('etc/passwd', 'bogus') }, 'variants rejects unknown encoder';
like $@, qr/unknown encoder/, 'variants encoder error message';

done_testing();
