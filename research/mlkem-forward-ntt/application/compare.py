"""Compare the portable and two-layer SSE2 bridges in the original Linux delivery workload."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARAMS = json.loads((HERE / "inputs.json").read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def edit(path, old, new):
    content = path.read_text()
    require(content.count(old) == 1, "unexpected source in " + str(path))
    path.write_text(content.replace(old, new))


def files(archive, directory, expected):
    with zipfile.ZipFile(archive) as source:
        names = source.namelist()
        require(len(names) == len(set(names)) and set(names) == set(expected), "source inventory")
        for name in names:
            rel = Path(name)
            require(not rel.is_absolute() and ".." not in rel.parts, "source member")
            data = source.read(name)
            require(hashlib.sha256(data).hexdigest() == expected[name], "source digest " + name)
            path = directory / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)


def readers(packet, directory):
    require(digest(packet) == PARAMS["prior_packet"], "original evidence archive")
    with zipfile.ZipFile(packet) as z:
        manifest = json.loads(z.read("FILES.json"))
        for name, info in manifest.items():
            if not name.startswith("readers/"):
                continue
            rel = Path(name)
            require(not rel.is_absolute() and ".." not in rel.parts, "reader path")
            data = z.read(name)
            require(hashlib.sha256(data).hexdigest() == info["sha256"], "original reader " + name)
            path = directory / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    modules = directory / "readers/research/continuity-persistence-030/service/maintenance"
    sys.path.insert(0, str(modules))
    return runpy.run_path(str(modules / "mixed_witness_service.py"))


def prepare(where, role, archive):
    product = where / "product"
    observer = where / "observer"
    product.mkdir(parents=True)
    with subprocess.Popen(["git", "archive", "HEAD", *PARAMS["trees"]], cwd=ROOT, stdout=subprocess.PIPE) as proc:
        subprocess.run(["tar", "-xf", "-", "-C", product], stdin=proc.stdout, check=True)
        require(proc.wait() == 0, "bound product source")
    files(archive, observer, PARAMS["observer"])
    # The concurrent Linux observer does not link the separate Mach memory sampler.
    # Keep its complete original build script on the Apple platform.
    edit(observer / "build.rs", "fn main() {", 'fn main() {\n    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") { return; }')
    native = product / "crates/q-periapt-mlkem-native-sys/src"
    builder = native.parent / "build.rs"
    # Use the same vendor include roots as the standalone NTT fixture on every arm.
    edit(builder, 'build.include("src").include(VENDORED_ROOT);',
         'build.include("src").include(VENDORED_ROOT).include("vendor/mlkem-native/src");')
    wrapper = native / "mlkem_bridge_portable.c"
    touched = {"native_builder": digest(builder), "original_wrapper": digest(wrapper), "build_script": digest(observer / "build.rs")}
    if role != "portable":
        for name in ("config.h", "profile.h", "twiddles.h"):
            require(not (native / name).exists(), "pre-existing experiment header")
            shutil.copyfile(HERE.parent / name, native / name)
        edit(wrapper, '#define MLK_CONFIG_FILE "mlkem_config.h"', '#define MLK_CONFIG_FILE "config.h"')
        if role == "proof":
            edit(wrapper, "#define QPN_MLKEM_BUILD_PORTABLE", "#define QPN_TEST_COUNT_NTT\n#define QPN_MLKEM_BUILD_PORTABLE")
            edit(native / "profile.h", "++qpn_test_ntt_calls;", "__atomic_fetch_add(&qpn_test_ntt_calls, 1ul, __ATOMIC_RELAXED);")
            with wrapper.open("a") as f:
                f.write("\nunsigned long qpn_study_calls(void);\nunsigned long qpn_study_calls(void) { return __atomic_load_n(&qpn_test_ntt_calls, __ATOMIC_RELAXED); }\n")
            timed = observer / "tests/concurrent_service.rs"
            edit(timed, "const MESSAGES: usize = 24;", '''const MESSAGES: usize = 24;
extern "C" { fn qpn_study_calls() -> u64; }
fn calls() -> u64 { unsafe { qpn_study_calls() } }
''')
            edit(timed, "        if i == MESSAGES / 2 {", '        if i == MESSAGES / 2 {\n            let before_ntt = calls();')
            edit(timed, "            rekey_ns = Some(mark.elapsed().as_nanos());", '            println!("QPN_REKEY {} {}", before_ntt, calls());\n            rekey_ns = Some(mark.elapsed().as_nanos());')
            edit(timed, "        let (body, ad) = workload_bytes(", '        let before_ntt = calls();\n        let (body, ad) = workload_bytes(')
            edit(timed, '        rows.push(json!({"index":i,', '        println!("QPN_MESSAGE {} {} {}", i, before_ntt, calls());\n        rows.push(json!({"index":i,')
            edit(timed, "    let start = Instant::now();", '    println!("QPN_START {}", calls());\n    let start = Instant::now();')
        touched.update({n: digest(native / n) for n in ("config.h", "profile.h", "twiddles.h")})
    touched["selected_wrapper"] = digest(wrapper)
    touched["service_source"] = digest(observer / "tests/concurrent_service.rs")
    return product, observer, touched


def build(work, role, archive, output):
    where = work / role
    product, observer, changes = prepare(where, role, archive)
    env = os.environ.copy()
    for key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_ENCODED_RUSTFLAGS"):
        require(not env.get(key), "unexpected compiler override " + key)
    target = where / "cargo"
    env.update(CARGO_TARGET_DIR=str(target), CARGO_BUILD_BUILD_DIR=str(target), CARGO_INCREMENTAL="0",
               CARGO_BUILD_JOBS="4", RUSTFLAGS="-Dwarnings --cfg qperiapt_performance_evidence")
    cmd = ["cargo", "+1.98.1"]
    subprocess.run([*cmd, "fetch", "--locked"], cwd=observer, env=env, check=True, timeout=500)
    metadata = json.loads(subprocess.check_output([*cmd, "metadata", "--locked", "--offline", "--format-version", "1"], cwd=observer, env=env))
    packages = {p["id"]: p for p in metadata["packages"]}
    roots = {p["name"]: Path(p["manifest_path"]).resolve() for p in packages.values() if p["name"].startswith("q-periapt-") and p["name"] != "q-periapt-continuity-throughput-observer"}
    require("q-periapt-mlkem-native-sys" in roots and all(p.is_relative_to(product.resolve()) for p in roots.values()), "resolved full SDK graph")
    features = {packages[n["id"]]["name"]: n["features"] for n in metadata["resolve"]["nodes"] if packages[n["id"]]["name"] in ("p256","primeorder","q-periapt-mlkem-native-sys")}
    require("precomputed-tables" in features["p256"] and "basepoint-table" in features["primeorder"] and "linux-x86_64-avx2" not in features["q-periapt-mlkem-native-sys"], "one variable isolated in both arms")
    buildlog = where / "build.jsonl"
    with buildlog.open("xb") as stdout:
        proc = subprocess.run([*cmd, "test", "--locked", "--offline", "--release", "--test", "concurrent_service", "--no-run", "--message-format=json"], cwd=observer, env=env, stdout=stdout, timeout=1200)
    if proc.returncode:
        for line in buildlog.read_bytes().splitlines():
            row=json.loads(line)
            if row.get("reason") == "compiler-message": print(row["message"]["rendered"], file=sys.stderr)
        raise RuntimeError("failed to compile " + role)
    rows = map(json.loads, buildlog.read_bytes().splitlines())
    exe, = [Path(v["executable"]) for v in rows if v.get("executable") and v["target"]["name"]=="concurrent_service" and v["profile"]["test"]]
    require(exe.resolve().is_relative_to(target.resolve()), "source-bound executable")
    symbols = subprocess.check_output(["nm", str(exe)])
    require((b"qpn_study_calls" in symbols) == (role=="proof"), "counting excluded from measured binaries")
    record = dict(source=git("rev-parse","HEAD"), product=PARAMS["product"], observer_lock=digest(observer/"Cargo.lock"),
                  features=features, inputs=changes, platform="x86_64-linux", storage="native-local-block",
                  binaries={"concurrent_service":digest(exe)})
    save(output / (role+"-build.json"), record)
    return exe, record


def proof(exe, work, output, common):
    for profile in ("local","witness"):
        area=work/("count-"+profile)
        area.mkdir()
        env={k:v for k,v in os.environ.items() if not k.startswith(("QPC_","QPERIAPT_","LD_","DYLD_"))}
        env.update(QPC_JOURNAL_PROFILE=profile,QPC_SERVICE_LANES="1",QPC_JOURNAL_OUTPUT=str(area/"result.json"),QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(area/"private"))
        p=subprocess.run([exe,"--exact","measure_concurrent_service","--nocapture","--test-threads=1"],env=env,capture_output=True,timeout=300)
        require(p.returncode==0 and not p.stderr, (profile,p.stderr.decode(errors="replace")[-600:]))
        lines=p.stdout.decode()
        start,=re.findall(r"QPN_START (\d+)",lines)
        before,after,=re.findall(r"QPN_REKEY (\d+) (\d+)",lines)[0]
        messages=[list(map(int,m)) for m in re.findall(r"QPN_MESSAGE (\d+) (\d+) (\d+)",lines)]
        require(int(start)>0 and int(after)>=int(before) and [x[0] for x in messages]==list(range(24)) and all(c>=b for _,b,c in messages),"actual call counters")
        row=json.loads((area/"result.json").read_bytes())
        dest=output/("proof-"+profile+".zip")
        with zipfile.ZipFile(dest,"x",zipfile.ZIP_DEFLATED) as z:
            for f in sorted((area/"private/lane-0/responder/measured-effects").iterdir()):
                require(f.is_file() and not f.is_symlink(),"receiver file");z.write(f,"effects/0/"+f.name)
        with zipfile.ZipFile(dest) as z: require(common["concurrent"](z,z.namelist(),"",row,False,True)["effects"]==24,"proof receivers")
        shutil.copyfile(area/"result.json",output/("proof-"+profile+"-result.json"))
        save(output/("proof-"+profile+".json"),dict(start=int(start),rekey=int(after)-int(before),messages=[c-b for _,b,c in messages],samples=messages,rekey_start=int(before),rekey_end=int(after),binary=digest(exe),effects=digest(dest)))


def run(packet, output):
    require(platform.system()=="Linux" and platform.machine()=="x86_64" and sys.byteorder=="little","native Linux x86-64 required")
    require(git("rev-parse","HEAD")==os.environ.get("EXPECTED_COMMIT",git("rev-parse","HEAD")),"requested source")
    require(all(git("rev-parse","HEAD:"+key)==v for key,v in PARAMS["trees"].items()),"unchanged 0.3 product")
    require((PARAMS["blocks"],PARAMS["required"],PARAMS["latency_target"],PARAMS["throughput_target"])==(8,7,.7,2),"original gates")
    archive=HERE/"observer.zip";require(digest(archive)==PARAMS["observer_zip_sha256"],"original observer sources")
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    cpu=next(x.split(":",1)[1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines() if x.startswith("model name"))
    mount=subprocess.check_output(["findmnt","-n","-T",output,"-o","SOURCE,FSTYPE"],text=True).strip().split()
    require(len(mount)==2 and mount[0].startswith("/dev/") and mount[1] in ("ext4","xfs","btrfs"),"native local storage "+repr(mount))
    compiler=subprocess.check_output(["rustc","+1.98.1","-vV"],text=True)
    require("host: x86_64-unknown-linux-gnu" in compiler and "release: 1.98.1" in compiler,"compiler")
    save(output/"DESIGN.json",dict(source=git("rev-parse","HEAD"),product=PARAMS["product"],cpu=cpu,mount=mount,rustc=compiler,
         comparison="Two-layer SSE2 versus the unmodified same-tree portable KEM. All product files apart from the research C selector and headers match. The metrics are supplemental native Linux results."))
    with tempfile.TemporaryDirectory(prefix="ntt-service-",dir=output.parent) as tmp:
        work=Path(tmp);m=readers(packet,work);compare=m["COMPARE"];identity={}
        for role in ("proof","portable","two-layer"):
            exe,record=build(work,role,archive,output)
            if role=="proof":
                proof(exe,work,output,compare["READ"])
            else:
                arm="control" if role=="portable" else "candidate"
                dest=work/("qual-"+arm);dest.mkdir()
                shutil.copy2(exe,dest/"concurrent_service")
                identity[arm]=dict(record,variant=arm,mode="qualification",sink="files",treatment=role)
                save(dest/"identity.json",identity[arm])
        require(identity["control"]["features"]==identity["candidate"]["features"] and identity["control"]["inputs"]["service_source"]==identity["candidate"]["inputs"]["service_source"]==PARAMS["observer"]["tests/concurrent_service.rs"],"identical original measured workloads")
        save(work/"inputs.json",identity);shutil.copyfile(work/"inputs.json",output/"inputs.json")
        pin=digest(work/"inputs.json");total=0
        for kind in ("offered","throughput"):
            args=argparse.Namespace(inputs=work/"inputs.json",pin=pin,archive=work/(kind+".zip"),raw=work/("raw-"+kind),workload=kind)
            compare["record"](args)
            result=m["window"]("linux",work,kind,pin,candidate_mode="two-layer")
            require(result["cohorts"]==32 and result["effects"]==(768 if kind=="offered" else 3072),"original complete receiver census")
            total+=result["effects"];save(output/(kind+".json"),result);shutil.copyfile(args.archive,output/(kind+".zip"))
        require(total==3840,"all independent receiver readbacks")
        save(output/"COMPLETE.json",dict(source=git("rev-parse","HEAD"),inputs=pin,confirmed=total,proof_confirmed=48))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    options=parser.parse_args()
    run(options.prior.resolve(strict=True),options.output.resolve())
