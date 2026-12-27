#!/usr/bin/env perl
# Real remote numeric resolver transport only inside the existing independent
# private namespace; no public DNS and no host route change.
use strict;use warnings;use FindBin;
die "arguments\n" unless @ARGV==4;
exec {$^X} $^X, "$FindBin::Bin/remote_upstream_native.pl", @ARGV, '--resolver-endpoint' or die "exec: $!\n";
