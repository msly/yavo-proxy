#!/usr/bin/env perl
# Reuse the existing self-proving private namespace fixture and its actual
# application/TLS exchange, but authorize only by request-local policy.
use strict;
use warnings;
use FindBin;
die "arguments\n" unless @ARGV==4;
exec {$^X} $^X, "$FindBin::Bin/remote_upstream_native.pl", @ARGV, '--target-policy' or die "exec: $!\n";
