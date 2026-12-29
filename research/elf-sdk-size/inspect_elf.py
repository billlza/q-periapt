import gzip
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import zipfile

filename = "libq_periapt_ffi.so.2"
base, slim = (Path(role) / filename for role in ("base", "trimmed"))
if sys.argv[1] == "extract":
    with zipfile.ZipFile("input.zip") as z:
        [archive] = [x for x in z.namelist() if x.endswith(".tar.gz")]
        with tarfile.open(fileobj=io.BytesIO(z.read(archive)), mode="r:gz") as tar:
            [member] = [m for m in tar if m.isfile() and m.name.endswith("/lib/" + filename)]
            base.write_bytes(tar.extractfile(member).read())
    sys.exit(0)


def mapped(file):
    data = file.read_bytes()
    assert data[:6] == b"\x7fELF\x02\x01"
    table = struct.unpack_from("<Q", data, 40)[0]
    step, count, strings = struct.unpack_from("<HHH", data, 58)
    assert step == 64
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, table + i * step) for i in range(count)]
    offset, length = sections[strings][4:6]
    names = data[offset:offset+length]
    result = {}
    for start, kind, flags, addr, pos, size, link, info, align, entsize in sections:
        if not flags & 2:
            continue
        name = names[start:].split(b"\0")[0].decode("ascii")
        assert name not in result
        body = b"" if kind == 8 else data[pos:pos+size]
        result[name] = (addr, size, flags, kind, align, hashlib.sha256(body).hexdigest())
    assert all(k in result for k in [".text", ".dynsym", ".dynamic"])
    return result


def exports(file):
    return subprocess.check_output(["nm","-D","--defined-only",str(file)]).decode().splitlines()


a, b = mapped(base), mapped(slim)
assert a == b, [k for k in a if a[k] != b.get(k)]
symbols = exports(base)
assert symbols == exports(slim) and len(symbols) > 0
for tool in (["readelf","-dW"], ["readelf","-lW"]):
    x, y = [subprocess.check_output(tool+[str(lib)]) for lib in (base,slim)]
    assert x == y, tool
Path("results/exports.txt").write_text("\n".join(symbols) + "\n")
Path("results/sections.txt").write_text("\n".join(f"{k} {v}" for k,v in sorted(a.items()))+"\n")
print(f"ELF PASS {len(symbols)} exports and {len(a)} allocated sections, same program headers and dynamic table")
lines = ["metric,base,trimmed,saved_pct"]
for tag, transform in (("bytes",lambda x:x),("gzip9",lambda x:gzip.compress(x,mtime=0))):
    old,new = (len(transform(p.read_bytes())) for p in (base,slim))
    assert new < old
    lines.append(f"{tag},{old},{new},{100*(1-new/old):.4f}")
print("\n".join(lines))
Path("results/sizes.csv").write_text("\n".join(lines)+"\n")
