#!/bin/zsh
# Runs the DNSKit package tests with the number of tests running at once bounded to the Mac's active cores.
#
#   Scripts/test-package.sh                    the whole suite
#   Scripts/test-package.sh --filter Name      any other `swift test` arguments are passed on
#
# Why: Swift Testing starts every test at once by default, so a full run puts several hundred tests on the Swift runtime's
# thread pool (one thread per core). A test that suspends then resumes only after the queued tests ahead of it. The
# timing tests (a refusal at its own deadline, a hand-over without waiting for the stagger, the seven-second rule) then
# measure that queue, not the code. Unbounded, 3 of 3 full runs failed one to three of them (1.2–2.8 s against bounds of
# 1–2 s). Bounded to the core count, 3 of 3 passed with every assertion unchanged, and the run took about 3.5 s longer.
# `TestRunnerWidthTests` fails a full run that is not bounded, so it fails clearly instead of intermittently.
set -euo pipefail
cd "$(dirname "$0")/../Packages/DNSKit"
export SWT_EXPERIMENTAL_MAXIMUM_PARALLELIZATION_WIDTH="${SWT_EXPERIMENTAL_MAXIMUM_PARALLELIZATION_WIDTH:-$(sysctl -n hw.activecpu)}"
# Test preference domains (`TestPreferences.name`: dnsresolver.tests.<tag>-p<pid>-<UUID>) are written out by cfprefsd as empty files
# only after the test process exits, seconds later (about 8 s measured). A file is removed only when its name has exactly that form
# and the process it names is no longer running, so a test run going on at the same time keeps its own; never the app's own domain or
# anything else in ~/Library/Preferences. Swept before the run (what earlier runs left), after it, and once more a minute later in
# the background.
sweep='setopt null_glob; for f in ~/Library/Preferences/dnsresolver.tests.*.plist; do
  [[ ${f:t} =~ "^dnsresolver\.tests\.([a-z0-9-]+-)?p([0-9]+)-[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\.plist$" ]] || continue
  ps -p $match[2] >/dev/null 2>&1 || rm -f -- "$f"; done'
zsh -fc "$sweep"
result=0
swift test "$@" || result=$?
zsh -fc "$sweep"
nohup zsh -fc "sleep 60; $sweep" >/dev/null 2>&1 &!
exit $result
