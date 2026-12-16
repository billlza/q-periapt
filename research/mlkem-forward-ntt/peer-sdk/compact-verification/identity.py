"""Compare the build identity of CompactTable::mul_base_clamped on Apple arm64."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess


def require(test, why):
    if not test:
        raise ValueError(why)


def output(*args):
    return subprocess.check_output(args, text=True)


def collect(name):
    data = Path(name).read_bytes()
    symbols = [(int(m[1], 16), m[2]) for m in re.finditer(
        r"^([0-9a-f]{16}) [ts] (\S+)$", output("nm", "-an", name), re.M)]
    starts = [i for i, (_, label) in enumerate(symbols)
              if "compact_validation" in label and label.endswith("CompactTable16mul_base_clamped")]
    require(len(starts) == 1, "expected a single non-inlined scalar method")
    i = starts[0]
    low, high = symbols[i][0], symbols[i + 1][0]
    require(low < high and symbols[i+1][1].endswith("CompactTable6create"), "method boundary")
    sections = output("otool", "-l", name)

    def read_section(section, start, end):
        m = re.search(r"sectname " + section + r"\s+segname __TEXT\s+addr (0x\w+)"
                      r"\s+size (0x\w+)\s+offset (\d+)", sections)
        require(m, "missing text section")
        base, size, pos = int(m[1], 16), int(m[2], 16), int(m[3])
        require(base <= start < end <= base + size and pos + size <= len(data), "section bounds")
        return data[pos + start - base:pos + end - base]

    body = read_section("__text", low, high)
    print(name, "file_sha256", sha256(data).hexdigest(), "method_bytes", len(body),
          "method_sha256", sha256(body).hexdigest())
    if not name.endswith(".o"):
        return body
    relocs = []
    for line in output("otool", "-rv", name).split("Relocation information (__TEXT,__text)")[1].split(
            "Relocation information")[0].splitlines():
        parts = line.split()
        if not parts or not re.fullmatch("[0-9a-f]{8}", parts[0]):
            continue
        off = int(parts[0], 16)
        if not low <= off < high:
            continue
        require(len(parts) == 7 and parts[2] == "long" and parts[3] == "True", "relocation size")
        target = parts[-1]
        if target.startswith("l_anon."):
            j, = [j for j, (_, sym) in enumerate(symbols) if sym == target]
            start = symbols[j][0]
            end = next(addr for addr, _ in symbols[j+1:] if addr > start)
            literal = read_section("__const", start, end)
            target = "constant-sha256:" + sha256(literal).hexdigest()
        relocs.append((off - low, *parts[1:-1], target))
    require(len(relocs) > 0, "missing relocations")
    print(name, "references", len(relocs), "reference_sha256", sha256(repr(relocs).encode()).hexdigest())
    return body, relocs


a, ra = collect("control.o")
b, rb = collect("candidate.o")
require(ra == rb and a == b, "scalar object text or references changed")
x, y = collect("control"), collect("candidate")
require(len(x) == len(y) == len(a), "linked size changed")
changed = {i for i, (u, v) in enumerate(zip(x, y)) if u != v}
fixups = {i for r in ra for i in range(r[0], r[0] + 4)}
require(changed <= fixups, "linked differences outside relocation words")
print("PASS linked_byte_differences", len(changed), "outside_relocation_words", len(changed - fixups))
