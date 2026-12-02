"""Install and identify the two bounded witness-ingress implementations in an isolated observer."""
import hashlib
import json
from pathlib import Path
import subprocess


HERE = Path(__file__).resolve().parent
ENGINE = Path("research/continuity-identity-candidate/src/anchor")
OBSERVER = Path("tests/observer_io.rs")
SUITES = ("serial-ingress", "grouped-advances")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def install_engine(product, mode, pins):
    expected = pins["original_engine"]
    result = {name: sha(product / name) for name in expected}
    require(result == expected, "different original Witness implementation")
    new = product / ENGINE / "store/grouped_advances.rs"
    require(not new.exists() and not new.is_symlink(), "group handler already present")
    if mode == "grouped-advances":
        patch = HERE.parent / "ready-advances.patch"
        require(sha(patch) == pins["patch"], "different Witness patch")
        subprocess.run(["patch", "-f", "-p1", "-i", str(patch)], cwd=product, check=True)
        result = {name: sha(product / name) for name in pins["grouped_engine"]}
        require(result == pins["grouped_engine"], "different compiled Witness inputs")
    return result


def install_observer(observer, mode):
    require(mode in SUITES, "unknown witness-dispatch experiment")
    path = observer / OBSERVER
    text = path.read_text()
    observer_sha = hashlib.sha256(text.encode()).hexdigest()
    expected = json.loads((HERE / "observer-inputs.json").read_bytes())[OBSERVER.as_posix()]
    require(observer_sha == expected, "original framed Witness observer changed")
    old = "struct Measurements { rows:Vec<Value>,handle_ns:u128,read_ns:u128,write_ns:u128 }"
    new = old[:-1] + ",ready_widths:[u64;4],eligible_widths:[u64;4],group_widths:[u64;4] }"
    require(text.count(old) == 1, "unrecognized measurement record")
    text = text.replace(old, new)
    start = text.index("        let worker=thread::spawn(move||")
    end = text.index("        Ok(Self{configured:", start)
    text = text[:start] + "        let worker=thread::spawn(move|| serve_ready_witness(listener,cancellation,owned,captured));\n" + text[end:]
    # Both observers retain the same socket budget, ordered dispatch and signed wire shape.
    text = text.replace("let mut listener=Listener::bind()?;", "let listener=Listener::bind()?;")
    tag = '"framed_bytes":v.rows.len()*7341'
    require(text.count(tag) == 2, "missing Witness totals")
    counters = ',"ready_widths":v.ready_widths,"eligible_widths":v.eligible_widths,"group_widths":v.group_widths'
    text = text.replace(tag, tag + counters)
    shared = (HERE / "ready_witness_ingress.rs").read_text()
    if mode == "grouped-advances":
        selector = """fn try_ready_group(owner: &mut p::AnchorStore, frames: &[&[u8]], now: u64,
            run: &p::session_exchange::Run<'_>) -> Result<Option<Vec<Vec<u8>>>> {
            Ok(owner.try_handle_ready_advances(frames, now, || {
                run.check().map_err(|error| {
                    let kind = match &error {
                        p::session_exchange::Error::Cancelled => io::ErrorKind::Interrupted,
                        p::session_exchange::Error::Deadline => io::ErrorKind::TimedOut,
                        _ => io::ErrorKind::Other,
                    };
                    p::DurableError::Io(io::Error::new(kind, error))
                })
            })?)
        }"""
    else:
        selector = """fn try_ready_group(_owner: &mut p::AnchorStore, _frames: &[&[u8]], _now: u64,
            run: &p::session_exchange::Run<'_>) -> Result<Option<Vec<Vec<u8>>>> {
            run.check()?;
            Ok(None)
        }"""
    data = (text + "\n" + shared + "\n" + selector + "\n").encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def install(product, observer, mode):
    require(mode in SUITES, "unsupported Witness treatment")
    pins = json.loads((HERE / "ready-witness-inputs.json").read_bytes())
    engine = install_engine(product, mode, pins)
    wire = install_observer(observer, mode)
    observed = {"engine": engine, "framed_witness_sha256": wire}
    require(observed == pins[mode], "observed implementation differs from registration")
    return observed


def check_dispatch(result, mode):
    """Check that every measured exchange has one response and dispatch-group credit."""
    require(mode in SUITES and result["profile"] == "witness", "wrong dispatch population")
    before, after = result["witness_before"], result["witness_after"]
    delta = {}
    for key in ("ready_widths", "eligible_widths", "group_widths"):
        a, b = before[key], after[key]
        require(len(a) == len(b) == 4 and all(
            type(x) is int and type(y) is int and 0 <= x <= y
            for x, y in zip(a, b, strict=True)), "invalid ready-frame census")
        delta[key] = [y - x for x, y in zip(a, b, strict=True)]
    ready, eligible, committed = (delta[k] for k in ("ready_widths", "eligible_widths", "group_widths"))
    requests = after["requests"] - before["requests"]
    require(requests == sum(width * n for width, n in enumerate(ready, 1))
            and after["framed_bytes"] - before["framed_bytes"] == 7341 * requests,
            "group counts do not account for the original signed wire")
    require(eligible[0] == committed[0] == 0
            and all(used <= proposed for used, proposed in zip(committed, eligible, strict=True))
            and sum(width * n for width, n in enumerate(eligible, 1)) <= requests,
            "impossible shared-commit census")
    if mode == "serial-ingress":
        require(sum(committed) == 0, "serial storage unexpectedly grouped a commit")
    return delta
