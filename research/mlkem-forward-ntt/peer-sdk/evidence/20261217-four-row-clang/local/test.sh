#!/bin/sh
set -eu
cd "$(dirname "$0")"
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
gcc --version
for options in '-O3' '-O2 -fsanitize=undefined -fno-sanitize-recover=all'; do
    echo "$options"
    for src in test.c cbd-pairs.c; do
        gcc $options -std=c99 -Werror -Wall -Wextra -Wconversion -Wsign-conversion -pedantic-errors "$src" -o "$dir/test"
        "$dir/test"
    done
done
