"""Count immediate Rust overflow-handler destinations in two pinned test artifacts.
This is secondary attribution only. It never changes the Memcheck verdict.
"""
from pathlib import Path
from collections import Counter
import hashlib, json, re, struct, subprocess as sp, tempfile, zipfile, sys

if not __debug__:
    raise RuntimeError("run without -O")

pins = {
    "17115808579":"6454a23b613b55280eefac8885f207d49fbf43892b7d197b01f6a5c7ff091cda",
    "17114548145":"e73880758533690759a22877e53bb7b0c4ff386b23fb9c97401e9cb1381aa029",
}

def arm_target(elf, pc):
    word = lambda p: struct.unpack_from("<I",elf,p)[0]
    def signed(x,n):
        return x - (1 << n) if x >> (n - 1) else x
    b = word(pc)
    if b & 0xff000010 == 0x54000000 or b & 0x7e000000 == 0x34000000:
        target = pc + 4 * signed((b >> 5) & 0x7ffff,19)
    elif b & 0x7e000000 == 0x36000000:
        target = pc + 4 * signed((b >> 5) & 0x3fff,14)
    else: return None
    page, add = word(target), word(target+4)
    assert page & 0x9f00001f == 0x90000000 and add & 0xffc003ff == 0x91000000
    offset = signed(((page>>29)&3) | (((page>>5)&0x7ffff)<<2), 21)
    location = (target & -4096) + 4096*offset + ((add >> 10) & 4095)
    for i in range(3):
        op = word(target)
        if op >> 26 == 0b100101:
            return target + 4 * signed(op & 0x3ffffff,26), location
        if op & 0x9f000000 != 0x90000000 and op & 0xffc00000 != 0x91000000:
            return None
        target += 4

def amd_target(code,rel,pc):
    m = re.match(r"j(?!mp)[a-z]+\s+([0-9a-f]+) ",code[pc])
    if not m: return None
    landing = int(m.group(1),16)
    inst = code[landing]
    match = re.fullmatch(r"lea\s+.*\(%rip\),%rdi\s+# ([a-f0-9]+) .*", inst)
    assert match, inst
    location = int(match[1],16)
    call = code[code["next"][landing]]
    m = re.fullmatch(r"call\s+\*.*# ([0-9a-f]+) .*",call)
    if m: return rel.get(int(m.group(1),16)), location

def check(num):
    with zipfile.ZipFile(Path(sys.argv[1])/(num+".zip")) as z:
        elf = z.read("probe")
        assert hashlib.sha256(elf).hexdigest() == pins[num]
        sources = z.read("sources.txt").decode().splitlines()
        assert sources[0] == "9a65b8b3ae39cc6245a1eee5016f52fa2a6744054f4c07b604e1998f9430874c  crates/q-periapt-sdk/src/lib.rs"
        assert sources[1] == "ec380e590d14883461d5ae7d78e05f0c6cd5e5801b3064e85841e4e9cca0b1a9  Cargo.lock"
        text = z.read("verify.log").decode()
        assert z.read("status.txt") == b"control 99\nverify 97\n"
        assert text.count("COMPACT_MATCH scalars=64 matches=64 marked_bytes=32 output_flow=64") == 1
        arch = z.read("platform.txt").decode().splitlines()[0]
        for line in z.read("SHA256SUMS").decode().splitlines():
            h,f = line.split()
            assert hashlib.sha256(z.read(f)).hexdigest() == h
    hits = re.findall(r"Conditional jump or move depends on uninitialised value\(s\)\n==\d+==    at 0x([0-9A-Fa-f]+): (.*?) \(in ",text)
    assert len(hits) == 1312 and all('curve25519_dalek::' in name for _,name in hits)
    assert text.count("ERROR SUMMARY: 1932288 errors from 1312 contexts (suppressed: 0 from 0)") == 1
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)/"probe"
        p.write_bytes(elf)
        syms = sp.check_output(["nm","-n",str(p)],text=True)
        traps = {int(pc,16):kind for pc,kind in re.findall(r"(?m)^([0-9a-f]+) T .*panic_const_(add|mul|sub)_overflow$",syms)}
        assert len(traps)==3
        reloc = sp.check_output(["readelf","-rW",str(p)],text=True)
        rel = {int(a,16):int(b,16) for a,b in re.findall(r"(?m)^([0-9a-f]+) +\w+ R_(?:X86_64|AARCH64)_RELATIVE +([0-9a-f]+)$",reloc)}
        loads = []
        for row in sp.check_output(["readelf","-lW",str(p)],text=True).splitlines():
            parts = row.split()
            if parts and parts[0] == "LOAD":
                loads.append(tuple(int(parts[i],16) for i in (1,2,4)))
        if arch=="x86_64":
            obj = sp.check_output(["objdump","-d","--no-show-raw-insn",str(p)],text=True)
            code = {int(pc,16): op.strip() for pc,op in re.findall(r"(?m)^ +([0-9a-f]+):\t(.*)$",obj)}
            code["next"] = dict(zip(code,list(code)[1:]))
    # The two immutable Memcheck logs share the same PIE base.
    sites = [int(a,16)-0x108000 for a,_ in hits]
    where = lambda x: arm_target(elf,x) if arch=="aarch64" else amd_target(code,rel,x)
    def address(x, size):
        off, = (file + x - va for file,va,total in loads if va <= x and x + size <= va + total)
        return off

    counts = Counter()
    records = []
    for pc, n in sorted(Counter(sites).items()):
        handler, loc = where(pc)
        kind = traps[handler]
        _, length, line, col = struct.unpack_from("<QQII",elf,address(loc,24))
        start = address(rel[loc],length)
        name = elf[start:start+length].decode()
        assert name.endswith("/curve25519-dalek-5.1.0/src/backend/serial/u64/field.rs"), name
        records.append(dict(pc=hex(pc), line=line, column=col, operation=kind, contexts=n))
        counts[kind] += n
    assert len(records) == 148 and counts == dict(add=1014,sub=50,mul=248)
    return dict(arch=arch,sha256=pins[num],contexts=len(sites),distinct_sites=len(set(sites)),immediate_checked_overflow=dict(counts),memcheck_exit=97, field_rs=records)

# Source positions in the SHA-256 pinned dalek field.rs. Restrict
# attribution to the expressions represented in bounds.py. Keep the
# source line, column and operation distinct for compound expressions.
def locations():
    groups = {
        "add": [(92,13), (151,13), (271,9), (679,5)],
        "sub": [(151,13), (358,67)],
        "mul": [(271,19), (615,17), (616,17), (679,13)],
    }
    groups["add"].extend((i,28) for i in range(210,215))
    groups["add"].extend((i,9) for i in range(241,251,3))
    groups["add"].extend((i,24) for i in range(623,628))
    groups["add"].extend((i,43) for i in range(623,627))
    groups["add"].extend((i,5) for i in range(650,660,3))
    groups["mul"].extend((i,21) for i in range(204,208))
    groups["mul"].extend((i,41) for i in range(623,627))
    return {(line, col, k) for k, pairs in groups.items() for line, col in pairs}


if __name__ == "__main__":
    reports = [check(num) for num in pins]
    assert {r["arch"] for r in reports} == {"aarch64","x86_64"}
    expected = locations()
    previous = None
    for report in reports:
        histogram = Counter()
        for site in report["field_rs"]:
            histogram[site["line"],site["column"],site["operation"]] += site["contexts"]
        assert set(histogram) == expected and len(histogram) == 40
        assert previous is None or histogram == previous
        previous = histogram
    print(json.dumps(reports,indent=2))
