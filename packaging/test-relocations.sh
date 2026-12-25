#!/bin/sh
# Checks that the linker packed the relocations of a musl build, which it skips
# with no more than a warning:  packaging/test-relocations.sh <tipitid>
set -eu
sections=$(readelf -SW "$1")
if ! echo "$sections" | grep -q ' \.relr\.dyn '; then
    echo "FAILED: relocations of $1 | expected: a section .relr.dyn | received:"
    echo "$sections" | grep ' \.rel' || echo "no section with relocations"
    exit 1
fi
echo "ok: the relocations are packed"
