#!/usr/bin/env perl
use strict;use warnings;use FindBin;
die "arguments\n" unless @ARGV==4;
exec {$^X} $^X, "$FindBin::Bin/remote_upstream_native.pl", @ARGV, '--bootstrap-hostname' or die "exec: $!\n";
