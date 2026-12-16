#!/bin/sh
# Run from crates/q-periapt-mlkem-native-sys in the source checkout.
set -eu
out="$1"
shift
mkdir -p "$out"
cflags="-Isrc -Ivendor/mlkem-native -Ivendor/mlkem-native/src -O3 -mno-avx -mno-avx2 -std=c99 -Wall -Wextra -Werror -Wconversion -Wsign-conversion -Wshadow -Wpointer-arith -Wmissing-prototypes -Wstrict-prototypes -Wundef -pedantic-errors -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections"
for unit in arithmetic codec sampler; do
  isa="-mavx512bw"
  if test "$unit" = "sampler"; then isa="$isa -mavx512vbmi -mavx512vbmi2 -mbmi2 -mpopcnt"; fi
  gcc $cflags "$@" $isa -c src/chained/$unit.c -o "$out"/$unit.o
done
gcc -fPIC -Isrc -Ivendor/mlkem-native -mavx2 -Wa,--fatal-warnings -c src/mlkem_bridge_x86_64_asm.S -o "$out"/avxasm.o
gcc -fPIC -Wa,--fatal-warnings -c src/chained/registers.S -o "$out"/registers.o
gcc $cflags "$@" -c src/chained/bridge.c -o "$out"/bridge.o
gcc $cflags "$@" -c src/mlkem_bridge_x86_64.c -o "$out"/avxbridge.o
gcc $cflags "$@" -c src/mlkem_bridge_portable.c -o "$out"/portable.o
gcc -shared -Wl,-z,defs "$@" "$out"/*.o -o "$out"/all.so
ar crs "$out/libq_periapt_mlkem_native.a" "$out"/*.o
