#!/bin/sh
# Runs every fuzz target. Needs nightly Rust and cargo-fuzz.
#
#   fuzz/run.sh [seconds for each target]
#
# New inputs are kept in fuzz/corpus. An input that fails is written to
# fuzz/artifacts; turn it into a regression test.
set -eu
cd "$(dirname "$0")/.."
seconds=${1:-60}
for target in dns client_hello lists domain_set page; do
    mkdir -p "fuzz/corpus/$target"
    set -- "fuzz/corpus/$target"
    [ ! -d "fuzz/seeds/$target" ] || set -- "$@" "fuzz/seeds/$target"
    echo "# $target"
    cargo +nightly fuzz run "$target" "$@" -- -max_total_time="$seconds" -max_len=4096 -timeout=10 -print_final_stats=1
done
echo "no target failed"
