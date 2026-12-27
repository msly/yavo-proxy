#!/usr/bin/env perl
# Same independently proved private namespace and real application exchange,
# but the named upstream is an actual HTTP CONNECT proxy (clear or TLS).
use strict;use warnings;use FindBin;
die "arguments\n" unless @ARGV==4;
exec {$^X} $^X, "$FindBin::Bin/remote_upstream_native.pl", @ARGV, '--http-outbound' or die "exec: $!\n";
