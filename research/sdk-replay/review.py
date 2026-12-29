"""Verify previous runs without rebuilding or timing a new pair of binaries."""
import csv
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

archives = [
    ("sdk-arm64", 18150905892, "07ddc3fb5f0913a7342aff1232d2ad8c350a58b8415c0275ec81d74a6cc4d2a8"),
    ("sdk-x86_64", 18150751253, "47d314a9d8b91a432c5b0b265f531eb608dd2b76000265c7c9c0293a1a353f07"),
    ("schedule-arm64", 18150636526, "90c662dc5ab4d36f1e430eebc6dc48170e0515982e4b1bf1aff671ec900f4c9c"),
    ("schedule-x86_64", 18149163171, "38d3e39e40ded7b4f82434a2050cc94d2836e212cde33d611e62780fc4fe114f"),
]
dest = Path("evidence")
dest.mkdir()
shutil.copyfile("data/PR314.md", dest / "PR314.md")
shutil.copyfile(__file__, dest / "review.py")
shutil.copytree("sdk/research/sdk-jni-e2e", dest / "sdk-harness")
shutil.copytree("schedule/research/sdk-external-schedule", dest / "schedule-harness")
report = [
    "# Q-Periapt 0.3.0 SDK candidate, draft PR 314",
    "",
    "The PR314.md snapshot includes the M1 Max host results. Raw macOS samples are outside this archive.",
    "The four original Linux archives are included unchanged. Both comparisons on each architecture",
    "were replayed from the recorded samples. The x86 SDK host and x86 scheduling host differ.",
    "Read each sizes.txt for the exact shared objects. These are the benchmark build outputs measured by",
    "file length. Each combined row includes one Rust ABI library and one JNI adapter. The two compiler",
    "rows share the same ABI file. The macOS packaging flag has no effect on this Linux measurement.",
    "",
    "## Linux binary sizes",
    "",
    "| Host | Provider | Object | Base B | Candidate B | Change B | Change % |",
    "|---|---|---|---:|---:|---:|---:|",
]
result = [["host","provider","object","base_B","candidate_B","delta_B","size_change_pct"]]
for name, ident, digest in archives:
    src = Path("data") / f"{ident}.zip"
    assert hashlib.sha256(src.read_bytes()).hexdigest() == digest
    shutil.copyfile(src, dest / f"{name}.zip")
    data = Path("replay") / name
    data.mkdir(parents=True)
    with zipfile.ZipFile(src) as z:
        assert z.testzip() is None
        for key in z.namelist():
            p = Path(key)
            if p.name in {"jvm.csv", "abi.csv", "sizes.txt", "summary.csv", "launches.csv", "host.txt"}:
                out = data / p.name
            elif p.parent.name == "raw" and p.suffix == ".log":
                out = data / "raw" / p.name
            else:
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            assert not out.exists()
            out.write_bytes(z.read(key))
    summary = data / "summary.csv"
    expected = summary.read_bytes()
    shutil.copyfile(summary, dest / f"{name}.csv")
    if name.startswith("schedule-"):
        check = data / "analyze.py"
        shutil.copyfile(dest / "schedule-harness/analyze.py", check)
        launches = (data / "launches.csv").read_bytes()
        subprocess.run([sys.executable, "-I", str(check)], check=True, stdout=subprocess.DEVNULL)
        assert expected == summary.read_bytes() and launches == (data / "launches.csv").read_bytes()
        print("Verified scheduling data", name)
        continue
    actual = subprocess.check_output([sys.executable, "-I", str(dest / "sdk-harness/measure.py"), str(data)])
    assert expected == actual
    print("Verified ABI and JNI data", name)
    sizes = {}
    for line in (data / "sizes.txt").read_text().splitlines():
        n, path = line.split(maxsplit=1)
        bits = Path(path).parts
        if bits[-1] == "libq_periapt_ffi_abi2.so":
            role, provider = bits[-3:-1]
            kind = "ffi"
        else:
            assert bits[-1] == "libqperiapt_jni_abi2.so"
            role, provider, kind = bits[-4:-1]
        assert (role,provider,kind) not in sizes
        sizes[role,provider,kind] = int(n)
    assert len(sizes) == 12
    for provider in ("default", "aws"):
        for kind in ("ffi","gcc","clang","ffi+gcc","ffi+clang"):
            a,b = [sum(sizes[r,provider,k] for k in kind.split("+")) for r in ("base","candidate")]
            row = [name,provider,kind,str(a),str(b),str(b-a),f"{100*(b/a-1):+.5f}"]
            print(",".join(row))
            result.append(row)
            report.append("| " + " | ".join(row) + " |")
with (dest / "linux-sizes.csv").open("w", newline="") as out:
    csv.writer(out).writerows(result)
report += [
    "",
    "The sizes above cover uncompressed ELF shared objects, excluding Java classes and application packaging.",
    "Unpack a Linux SDK ZIP and run `python3 sdk-harness/measure.py RESULTS_DIR` to replay its measurements.",
    "Run `python3 analyze.py` inside a copy of an extracted scheduling ZIP to recalculate its CSVs.",
    "See PR314.md for commit identifiers, direct archive links, benchmark limits and paired comparisons.",
]
text = "\n".join(report) + "\n"
(dest / "README.md").write_text(text)
with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as out:
    out.write(text)
with (dest / "SHA256SUMS").open("w") as out:
    for p in sorted(dest.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            print(hashlib.sha256(p.read_bytes()).hexdigest(), " " + str(p.relative_to(dest)), file=out)
