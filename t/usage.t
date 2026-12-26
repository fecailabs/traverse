use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib";
use Test::More;
use Traverse;

my @stdout;
my @stderr;
my $out = sub { push @stdout, @_ };
my $err = sub { push @stderr, @_ };

@stdout = ();
is Traverse::CLI::run(['help'], $out), 0, 'help exits zero';
like join('', @stdout), qr/usage:/, 'help prints usage header';
like join('', @stdout), qr/traverse sequences/, 'usage lists sequences';
like join('', @stdout), qr/traverse encode/, 'usage lists encode';
like join('', @stdout), qr/traverse validate/, 'usage lists validate';
like join('', @stdout), qr/traverse attack/, 'usage lists attack';
like join('', @stdout), qr/traverse version/, 'usage lists version';

@stdout = ();
is Traverse::CLI::run([], $out), 0, 'no mode defaults to help';
like join('', @stdout), qr/usage:/, 'default help prints usage';

@stdout = ();
is Traverse::CLI::run(['-h'], $out), 0, 'short help flag exits zero';
like join('', @stdout), qr/usage:/, 'short help flag prints usage';

@stdout = ();
is Traverse::CLI::run(['--help'], $out), 0, 'long help flag exits zero';
like join('', @stdout), qr/usage:/, 'long help flag prints usage';

@stdout = ();
is Traverse::CLI::run(['version'], $out), 0, 'version exits zero';
is join('', @stdout), "traverse 0.1.0\n", 'version prints version string';

@stdout = ();
is Traverse::CLI::run(['--version'], $out), 0, 'version flag exits zero';
is join('', @stdout), "traverse 0.1.0\n", 'version flag prints version string';

@stdout = ();
is Traverse::CLI::run(['--version', 'sequences'], $out), 0, 'version flag wins over mode';
is join('', @stdout), "traverse 0.1.0\n", 'version flag prints version even with mode';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['bogus'], $out, $err), 2, 'unknown mode exits two';
like join('', @stderr), qr/unknown mode: bogus/, 'unknown mode reported';
like join('', @stderr), qr/usage:/, 'unknown mode prints usage';

@stdout = ();
@stderr = ();
is Traverse::CLI::run(['SEQUENCES'], $out, $err), 2, 'mode names are case sensitive';
like join('', @stderr), qr/unknown mode: SEQUENCES/, 'uppercase mode rejected';

done_testing();
