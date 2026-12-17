"""Use real libtest selection and scheduling with deterministic public markers."""
from pathlib import Path
import subprocess, sys, tempfile
sys.path.insert(0,str(Path("artifact").resolve()))
import continuity_configuration_policy_credential as pg
from test_continuity_configuration_policy_credential import fixture
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    evidence = d / "evidence"
    source = ["use std::sync::Barrier;", "static START: Barrier = Barrier::new(4);"]
    for key, name in pg.TESTS.items():
        fixture(evidence, "Swift", key)
        source.append(f"#[test] fn {name}() {{ START.wait();")
        for line in pg._phases("Swift", key):
            source.append('println!("\\n'+line+'"); std::thread::yield_now();')
        source.append('if std::env::var_os("REJECT").is_some() { panic!("control"); } }')
    source.extend(f'#[test] fn excluded{i}() {{panic!()}}' for i in range(7))
    src, exe = d/'check.rs',d/'check'
    src.write_text("\n".join(source))
    subprocess.run(["rustc", "--test","--edition=2021","-Dwarnings",str(src),"-o",str(exe)],check=True)
    argv = [str(exe), "--exact", *pg.TESTS.values(), "--show-output", "--test-threads=4"]
    for _ in range(32):
        raw = subprocess.check_output(argv, timeout=20)
        try:
            pg._verify_run(raw, evidence, "Swift", tuple(pg.TESTS))
        except ValueError:
            print(raw.decode(), flush=True)
            raise
    import os
    bad = subprocess.run(argv, capture_output=True, timeout=20, env=dict(os.environ,REJECT="1"))
    if bad.returncode==0:
        raise ValueError("control did not fail")
    try:
        pg._verify_run(bad.stdout,evidence,"Swift",tuple(pg.TESTS))
    except ValueError:
        print("PASS libtest four-worker barrier, selectors, 32 public readbacks and failure control")
    else:
        raise ValueError("failed execution accepted")
