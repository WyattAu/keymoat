#!/usr/bin/env bash
# llvm-cov gate — tier a threshold (>=90% lines). Override: ./scripts/coverage.sh 80
set -euo pipefail
cd "$(dirname "$0")/.."
# `--fail-under-lines`: cargo-llvm-cov 0.8+ removed the bare `--fail-under`
# alias; lines was always the metric the threshold meant.
exec cargo llvm-cov --workspace --all-features --summary-only --fail-under-lines "${1:-90}"
