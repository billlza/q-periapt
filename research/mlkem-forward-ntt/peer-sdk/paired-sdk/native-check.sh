#!/bin/bash
set -euo pipefail
root=$(realpath "$1")
out=$(realpath -m "$2")
test -n "$CC"
test -n "$out"
mkdir -p "$out"
cd "$out"
lib="$root/crates/q-periapt-mlkem-native-sys"
dir="$root/research/mlkem-forward-ntt/peer-sdk"
src="$lib/src"
vend="$lib/vendor/mlkem-native"
sed '/^#include "src\/poly_k.c"/a #if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "aarch64_one_shot.h"\n#include "check_arm_rows.h"\n#endif' "$vend/mlkem_native.c" > mlkem_native.c
cat > native.c <<'C'
#include <stdio.h>
#include <string.h>
#include "mlkem_bridge_native.c"
#define main archive_check
#include "check_archive.c"
#undef main
int main(void) {
    if (qpn_test_public_rows()) return 10;
    puts("PASS 1024 complete native matrices and public digests");
    return archive_check();
}
C
python3 -ISB - "$root" > inputs.bin <<'PY'
import json,pathlib,sys
src=pathlib.Path(sys.argv[1])/'crates/q-periapt-backends/vectors/acvp-ml-kem-768.json'
for r in json.loads(src.read_bytes())['encap']:
 for k in ('ek','m','c','k'):sys.stdout.buffer.write(bytes.fromhex(r[k]))
PY
opts=(-I. -I"$dir" -I"$src" -I"$vend" -march=armv8-a)
if [[ -n "${ROOT_CROSS:-}" ]]; then
 opts+=("--sysroot=$ROOT_CROSS")
 if [[ "$CC" == *clang* ]]; then opts+=("--target=aarch64-linux-gnu" "--gcc-toolchain=$ROOT_CROSS/usr"); fi
fi
"$CC" --version |head -1
"$CC" "${opts[@]}" -c "$src/mlkem_bridge_asm.S" -o asm.o
"$CC" "${opts[@]}" -std=c99 -pedantic-errors -O3 -Wall -Wextra -Werror -Wconversion -Wsign-conversion -Wshadow -Wundef native.c asm.o -o native
sha256sum native inputs.bin
if [[ -n "${ROOT_CROSS:-}" ]]; then qemu-aarch64 -cpu cortex-a72 ./native < inputs.bin
else ./native < inputs.bin; fi
