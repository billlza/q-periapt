#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -f "$tmp/check"; rmdir "$tmp"' EXIT
for f in '-O3' '-O2 -fsanitize=undefined -fno-sanitize-recover=all'; do
  echo "$f"
  gcc $f -std=c99 -Wall -Wextra -Werror -Wconversion -Wsign-conversion -pedantic-errors check.c -o "$tmp/check"
  "$tmp/check"
done
