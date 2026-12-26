use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use Traverse;
use Traverse::Sequences qw(corpus families probes traversal_units split_prefix);

my @one = corpus(1);
is scalar(@one), 15, 'depth one corpus has 15 entries';

my @depth_one = (
    ['unix',     '../etc/passwd'],
    ['windows',  '..\\boot.ini'],
    ['encoded',  '..%2fetc/passwd'],
    ['encoded',  '..%5cboot.ini'],
    ['encoded',  '%2e%2e%2fetc/passwd'],
    ['encoded',  '....//etc/passwd'],
    ['encoded',  '..;/etc/passwd'],
    ['double',   '%252e%252e%252fetc/passwd'],
    ['overlong', '%c0%ae%c0%ae/etc/passwd'],
    ['null',     '../etc/passwd%00.php'],
    ['null',     '../etc/passwd%00.jpg'],
    ['absolute', '/etc/passwd'],
    ['absolute', '/etc/hosts'],
    ['absolute', 'c:\\windows\\win.ini'],
    ['absolute', 'boot.ini'],
);
for my $pair (@depth_one) {
    my ($family, $sequence) = @$pair;
    my @found = grep { $_->{family} eq $family && $_->{sequence} eq $sequence } @one;
    ok @found == 1, "depth one contains $family sequence $sequence";
}

my @three  = corpus(3);
my @twelve = corpus(12);
ok scalar(@three) > scalar(@one), 'corpus grows with depth';
ok scalar(@twelve) > scalar(@three), 'corpus keeps growing with depth';
is scalar(@twelve), 136, 'depth twelve corpus has 136 entries';
is scalar(corpus(6)), 70, 'depth six corpus has 70 entries';
is scalar(corpus()), 70, 'corpus defaults to depth six';

is_deeply [families()], [qw(unix windows encoded double overlong null absolute)], 'family order is stable';
is_deeply [probes()], ['/etc/passwd', '/etc/hosts', 'c:\\windows\\win.ini', 'boot.ini'], 'absolute probes are fixed';

my %counts;
$counts{$_->{family}}++ for corpus(4);
is $counts{unix},     4,  'four unix sequences at depth four';
is $counts{windows},  4,  'four windows sequences at depth four';
is $counts{encoded},  20, 'twenty encoded sequences at depth four';
is $counts{double},   4,  'four double sequences at depth four';
is $counts{overlong}, 4,  'four overlong sequences at depth four';
is $counts{null},     8,  'eight null sequences at depth four';
is $counts{absolute}, 4,  'four absolute probes at any depth';

my %seen;
my $duplicates = 0;
for my $entry (corpus(6)) {
    $duplicates++ if $seen{$entry->{sequence}}++;
}
is $duplicates, 0, 'no duplicate sequences in the corpus';

ok scalar(traversal_units()) >= 9, 'traversal units available for parsing';

is_deeply [split_prefix('../../etc/passwd')],          ['../', 2, 'etc/passwd'],            'split unix payload';
is_deeply [split_prefix('..\\..\\boot.ini')],          ['..\\', 2, 'boot.ini'],             'split windows payload';
is_deeply [split_prefix('..%2fetc/passwd')],           ['..%2f', 1, 'etc/passwd'],          'split encoded payload';
is_deeply [split_prefix('..%2f..%2fetc/passwd')],      ['..%2f', 2, 'etc/passwd'],          'split repeated encoded payload';
is_deeply [split_prefix('%252e%252e%252fetc/passwd')], ['%252e%252e%252f', 1, 'etc/passwd'], 'split double url payload';
is_deeply [split_prefix('....//etc/passwd')],          ['....//', 1, 'etc/passwd'],         'split filter evasion payload';
is_deeply [split_prefix('..;/etc/passwd')],            ['..;/', 1, 'etc/passwd'],           'split semicolon payload';
is_deeply [split_prefix('%c0%ae%c0%ae/etc/passwd')],   ['%c0%ae%c0%ae/', 1, 'etc/passwd'],  'split overlong payload';
is_deeply [split_prefix('etc/passwd')],                ['../', 0, 'etc/passwd'],            'payload without traversal keeps whole target';

my @six = corpus(6);
for my $i (0 .. 5) {
    my $unix_depth   = (split_prefix($six[$i]{sequence}))[1];
    my $windows_depth = (split_prefix($six[6 + $i]{sequence}))[1];
    is $unix_depth,    $i + 1, "unix sequence at index $i has depth " . ($i + 1);
    is $windows_depth, $i + 1, "windows sequence at index $i has depth " . ($i + 1);
}
for my $entry (@six) {
    next if $entry->{family} eq 'absolute';
    my ($unit, $levels, $target) = split_prefix($entry->{sequence});
    my $rebuilt = ($unit x $levels) . $target;
    ok $levels >= 1, "corpus entry $entry->{sequence} carries traversal";
    is $rebuilt, $entry->{sequence}, "corpus entry $entry->{sequence} reconstructs from prefix split";
}

ok !eval { corpus(0) },  'depth zero is rejected';
ok !eval { corpus(-1) }, 'negative depth is rejected';
ok !eval { corpus('many') }, 'non numeric depth is rejected';

done_testing();
