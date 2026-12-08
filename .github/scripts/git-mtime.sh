#!/bin/sh
# Content-derived mtimes for the checkout (rc2 CI speed), so Go's test cache
# carries over between CI runs. Run from the repo root right after checkout.
#
# Why: `go test` reuses a cached result only if every file the test opened
# inside the module has the same size AND mtime as when it was cached
# (cmd/go hashOpen: it never hashes file contents). actions/checkout writes
# every file with the current time, so any package whose tests read testdata
# (internal/keyprovider, pkg/mobile, pkg/core, ...) re-ran on every run even
# with a restored GOCACHE.
#
# What: each tracked file gets mtime = f(its git blob id), each tracked
# directory mtime = f(its git tree id), f(id) = 1000000000 + (first 8 hex
# digits of id) mod 600000000 (a date in 2001-2020). Same content -> same
# mtime in every run; changed content -> a different blob id -> a different
# mtime, so Go re-runs the test (a stale hit would need the same size AND a
# collision of 1 in 6e8). Symlinks and submodules are left alone. Times are
# far in the past, so Go's "modified in the last 2 s" rule never applies.
# Only mtimes change, never contents; untracked files are not touched. Never
# fails the job: an mtime it cannot set only costs a test-cache miss.
# Needs git and perl (ubuntu, macOS and the Git for Windows bash all have both).
set -eu

{
	git ls-files -s -z
	printf '040000 tree %s\t.\0' "$(git rev-parse 'HEAD^{tree}')"
	git ls-tree -r -d -z HEAD
} | perl -0ne '
	chomp;
	my ($meta, $path) = split /\t/, $_, 2;
	next unless defined $path;
	my @f = split / /, $meta;
	next if $f[0] eq "120000" || $f[0] eq "160000";
	my $id = $f[1] eq "tree" ? $f[2] : $f[1];
	my $t = 1000000000 + hex(substr($id, 0, 8)) % 600000000;
	if (utime($t, $t, $path)) { $n++ } elsif (-e $path) { $bad++; warn "git-mtime: $path: $!\n" if $bad <= 5 }
	END {
		print "git-mtime: content-derived mtimes on ", $n + 0, " files and directories\n";
		print "::warning::git-mtime: could not set $bad mtimes (those tests just miss the test cache)\n" if $bad;
	}
'
