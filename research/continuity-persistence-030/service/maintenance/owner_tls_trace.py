"""Classify actual signed attempts from the installed C client's two successful TLS carriers."""
from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import zipfile


def commit(domain, body):
    return hashlib.sha3_256(struct.pack(">Q", len(domain)) + domain
                           + struct.pack(">Q", len(body)) + body).digest()


def analyze(directory, *, adjacent_queries=False):
    report, = directory.glob("c-witness-*-public-result.json")
    facts = json.loads(report.read_bytes())
    data = (directory / "owner-tls-audit-wire").read_bytes()
    ends = [(name, int(end)) for name, end in (
        line.split() for line in (directory / "owner-tls-audit-phases").read_text().splitlines())]
    if [name for name, _ in ends] != ["preflight","bootstrap","next","delivery","cleanup"]:
        raise ValueError("unknown TLS phase registration")
    start = 0
    tags = []
    observations = []
    nonces = set()
    while start < len(data):
        frames = []
        for width, inner in ((3674, 297), (3659, 282)):
            if data[start:start+4] != struct.pack(">I", width):
                raise ValueError("wrong captured frame length")
            frame = data[start+4:start+4+width]
            if len(frame) != width or frame[:4] != struct.pack(">I", inner):
                raise ValueError("incorrect signed frame")
            frames.append(frame[4:4+inner])
            start += 4+width
        request, response = frames
        challenge = request[168:200]
        command = commit(b"Q-PERIAPT-CONTINUITY-ANCHOR-COMMAND/v1",request[8:136]+request[200:])
        attempt = commit(b"Q-PERIAPT-CONTINUITY-ANCHOR-REQUEST/v1",request)
        if (request[:8] != b"QPANRQ01" or response[:8] != b"QPANRS01"
                or request[8:136] != response[8:136] or request[136:168] != command
                or response[136:168] != attempt or response[168:200] != command
                or challenge == bytes(32) or challenge in nonces):
            raise ValueError("misbound signed operation or reused attempt")
        nonces.add(challenge)
        tags.append((request[200], response[200]))
        if adjacent_queries:
            # Subject, command ID, outcome, observed head and last command.
            # The nonce and response's attempt binding must remain unique.
            observations.append((request[8:168], response[200:]))
    if start != len(data) or len(tags) != facts["witness_exchanges"] or ends[-1][1] != len(tags):
        raise ValueError("mismatching original census")
    phase = {}
    before = 0
    for name, end in ends:
        if not before <= end <= len(tags):
            raise ValueError("nonmonotone phase boundary")
        counts = Counter(tags[before:end])
        phase[name] = {"admitted":end-before, "operations":{f"{a}/{b}":n for (a,b),n in sorted(counts.items())}}
        if adjacent_queries:
            phase[name]["adjacent_equal_query_observations"] = sum(
                tags[i-1] == tags[i] == (1, 1) and observations[i-1] == observations[i]
                for i in range(before + 1, end)
            )
        before = end
    expected = bytes.fromhex(facts["session"]+facts["message"])+b"persisted before process exit"
    if (directory/"application.bin").read_bytes() != expected:
        raise ValueError("reopened application effect differs")
    return {"exchanges":len(tags), "distinct_challenges":len(nonces), "phases":phase,
            "recording_sha256":hashlib.sha256(data).hexdigest(),
            "application_sha256":hashlib.sha256(expected).hexdigest(),
            "signed_operation_outcome_tags":bytes(o for pair in tags for o in pair).hex()}


def replay(archive, *, adjacent_queries=False):
    arms = [(version, carrier) for version in ("0.2.0", "0.2.1") for carrier in ("native", "openssl")]
    results = {}
    with zipfile.ZipFile(archive) as reader, tempfile.TemporaryDirectory() as work:
        expected = set()
        for version, carrier in arms:
            key = version + "-" + carrier
            folder = Path(work) / key
            folder.mkdir()
            report = "c-witness-tls-public-result.json" if carrier == "native" else "c-witness-openssl-public-result.json"
            leaves = ["owner-tls-audit-wire","owner-tls-audit-phases","application.bin",report]
            if carrier == "openssl":
                leaves.append("negotiations.txt")
            for leaf in leaves:
                name = key + "/" + leaf
                member = reader.getinfo(name)
                if not 0 < member.file_size <= 2 * 1024 * 1024:
                    raise ValueError("invalid size for " + name)
                (folder / leaf).write_bytes(reader.read(member))
                expected.add(name)
            results[key] = analyze(folder, adjacent_queries=adjacent_queries)
            if carrier == "openssl":
                count = results[key]["exchanges"]
                original = "".join("OPENSSL_WITNESS_OK role=server tls=1.3 group=X25519MLKEM768 "
                                   f"alpn=q-periapt-anchor/1 exchange={i}\n" for i in range(1, count+1))
                if (folder/"negotiations.txt").read_bytes() != original.encode():
                    raise ValueError("independent TLS negotiation or sequence differs")
        if sorted(reader.namelist()) != sorted(expected):
            raise ValueError("unexpected or duplicate archive member")
    for version in ("0.2.0","0.2.1"):
        if results[version+"-native"]["phases"] != results[version+"-openssl"]["phases"]:
            raise ValueError("the two real TLS carriers disagree")
    return results


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--adjacent-queries", action="store_true")
    args = cli.parse_args()
    print(json.dumps(replay(args.archive, adjacent_queries=args.adjacent_queries), sort_keys=True, indent=2))
