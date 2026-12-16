"""Check every signed first-layer sum and difference with the candidate C code."""
import sys
from pathlib import Path
import tempfile
import importlib.util
import subprocess
from hashlib import sha256
here = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('experiment',here/'bench.py')
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)
program = r"""
#include <stdio.h>
#include "candidate.h"
#include "split.h"

static int32_t ref_root(unsigned k)
{
    int32_t x = 1;
    for (unsigned b = 0; b < 7; ++b) {
        x = (x * x) % 3329;
        if ((k >> b) & 1u) x = (x * 17) % 3329;
    }
    return x;
}

int main(void)
{
    for (unsigned j = 0; j < 65; ++j) {
        const int16_t z = j == 64 ? 1441 : first_root[j];
        const int32_t factor = j == 64 ? 512 : (ref_root(64+j) * 512) % 3329;
        if (z < -1664 || z > 1664) return 1;
        for (int32_t x = -65536; x <= 65536; ++x) {
            int32_t y = qpn_peer_mont(x,z);
            if (y < -3328 || y > 3328 || (y - factor*x) % 3329 != 0) return 2;
        }
    }
    for (int32_t x = -32768; x < 32768; ++x) {
        uint32_t r = (uint32_t)((x % 3329 + 3329) % 3329);
        uint32_t q = ((1024u*r + 1664u) / 3329u) & 1023u;
        if (qpn_peer_digit_10((int16_t)x) != q) return 3;
    }
    /* Also force all other private inline functions through the compiler. */
    int16_t input[256] = {0};
    uint8_t bytes[320] = {0};
    qpn_peer_inverse(input);
    qpn_peer_emit_4(bytes,input);
    qpn_peer_emit_10(bytes,input);
    if (bytes[0] != 0) return 4;
    puts("PASS 65 x 131073 products, abs(y) <= 3328 and 65536 packing inputs");
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)
    for path, data in [('candidate.h',bench.folded((bench.src/'peer_inverse.h').read_text())),
                      ('split.h',bench.split((bench.src/'peer_pack.h').read_text())),('verify.c',program)]:
        (out/path).write_text(data)
        print(path,sha256(data.encode()).hexdigest(),flush=True)
    flags = ['clang','-std=c99','-Wall','-Wextra','-Wconversion','-Wsign-conversion','-Werror','-pedantic-errors']
    for profile in [['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'],['-O3']]:
        print(*profile,flush=True)
        subprocess.run([*flags,*profile,'verify.c','-o','check'],cwd=out,check=True)
        subprocess.run([str(out/'check')],cwd=out,check=True)
    text = program[program.index('#include "candidate.h"'):program.index('static int32_t ref_root')]
    text += """
void apply(uint8_t *out, int16_t p[256])
{
    qpn_peer_inverse(p);
    qpn_peer_emit_10(out,p);
    qpn_peer_emit_4(out+320,p);
}
"""
    (out/'unit.c').write_text(text)
    for target in ['x86_64-none-elf','i386-none-elf','aarch64-none-elf','aarch64_be-none-elf',
                   'thumbv7em-none-eabihf','wasm32-unknown-unknown']:
        subprocess.run([*flags,'-O3','-ffreestanding','--target='+target,'-c','unit.c'],cwd=out,check=True)
        data=(out/'unit.o').read_bytes()
        print(target,len(data),sha256(data).hexdigest())
