"""Select and verify the existing RustCrypto P-256 fixed-generator implementation."""
import hashlib
import json
from pathlib import Path
import tomllib

HERE = Path(__file__).resolve().parent
MANIFEST = Path("research/continuity-identity-candidate/Cargo.toml")
MODE = "p256-basepoint"
ADDED = {"p256": "precomputed-tables", "primeorder": "basepoint-table"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def spec():
    return json.loads((HERE / "basepoint-inputs.json").read_bytes())


def enable(product, form="packaged"):
    path = product / MANIFEST
    expected = spec()["manifests"][form]
    check(digest(path) == expected["before"], "different original Continuity manifest")
    old, new = ((b'[dependencies.p256]\nversion = "=0.14.0"\nfeatures = [\n    "ecdsa",\n',
                 b'[dependencies.p256]\nversion = "=0.14.0"\nfeatures = [\n    "ecdsa",\n    "precomputed-tables",\n')
                if form == "packaged" else
                (b'p256 = { version = "=0.14.0", default-features = false, features = ["ecdsa", "std"] }',
                 b'p256 = { version = "=0.14.0", default-features = false, features = ["ecdsa", "precomputed-tables", "std"] }'))
    raw = path.read_bytes()
    check(raw.count(old) == 1, "different P-256 declaration")
    source = tomllib.loads(raw.decode())
    new_raw = raw.replace(old,new)
    source["dependencies"]["p256"]["features"].insert(1,ADDED["p256"])
    check(tomllib.loads(new_raw.decode()) == source and hashlib.sha256(new_raw).hexdigest() == expected["after"],
          "another manifest item changed")
    path.write_bytes(new_raw)
    return expected


def graph(metadata, candidate):
    """Resolve local path IDs to package identities while retaining features and every dependency edge."""
    packages = {p["id"]: (p["name"],p["version"],p["source"] or "path") for p in metadata["packages"]}
    check(len(packages) == len(set(packages.values())), "ambiguous package identity")
    rows = []
    found = set()
    for node in metadata["resolve"]["nodes"]:
        key = packages[node["id"]]
        features = list(node["features"])
        if key[0] in ADDED:
            feature = ADDED[key[0]]
            check((feature in features) == candidate and key[1] == "0.14.0", "incorrect provider selection")
            if candidate:
                features.remove(feature)
            found.add(key[0])
        edges = [(d["name"], packages[d["pkg"]], sorted((e["kind"] or "",e["target"] or "") for e in d["dep_kinds"]))
                 for d in node["deps"]]
        rows.append((key,sorted(features),sorted(edges)))
    check(found == ADDED.keys(), "incomplete resolved provider graph")
    raw = json.dumps(sorted(rows), separators=(",",":")).encode()
    return hashlib.sha256(raw).hexdigest()


def expected_features(candidate):
    baseline = spec()["compiler_features"]
    return {name: sorted(features + ([ADDED[name]] if candidate and name in ADDED else []))
            for name,features in baseline.items()}


def compiled(path, candidate):
    expected = expected_features(candidate)
    actual = {}
    with path.open("rb") as records:
        for line in records:
            item = json.loads(line)
            if item.get("reason") == "compiler-artifact" and item["target"]["name"] in expected:
                name = item["target"]["name"]
                check(name not in actual, "duplicate compiler record for " + name)
                actual[name] = sorted(item["features"])
    check(actual == expected, "incorrect compiled provider features")
    return actual


def receipt(host, resolution, compiler):
    fingerprint = graph(json.loads(resolution.read_bytes()), True)
    check(fingerprint == spec()["original_graph"][host], "different dependency graph beyond the two selected features")
    return {"manifest": spec()["manifests"]["packaged"], "original_graph": fingerprint,
            "compiled_features": compiled(compiler, True), "compiler_log_sha256": digest(compiler)}
