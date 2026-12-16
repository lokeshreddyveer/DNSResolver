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
exec swift test "$@"
