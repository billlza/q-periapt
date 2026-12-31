"""Public P/G linkage for C and Swift; signatures are checked by native execution."""
from pathlib import Path
import hashlib
import re
import sys
import tempfile
import continuity_first_account as account
import continuity_first_configuration as first
import continuity_configuration_policy as policy
import rust_sdk_profile as sdk
from evidence_io import fresh_output_directory, parse_strict_json_bytes

TESTS = {carrier + "-" + profile: "managed_policy_credential_" + carrier + "_" + profile
         for carrier in ("signed", "tls") for profile in ("fixed", "recoverable")}
COMMANDS = ("credential-request", "credential-request-replayed", "credential-next-request", "credential-original-identity",
    "credential-absent", "credential-refused", "credential-after-refusal", "credential-staged", "credential-stage-replayed",
    "credential-proposal", "credential-proposal-replayed", "credential-unknown", "credential-recovered", "credential-commit-replayed",
    "credential-close-applied", "credential-renewed-identity")
INPUTS = ("credential-operation", "credential-next-operation", "credential-statement", "credential-renewal", "renewal-version", "renewal-digest",
    "renewal-statement", "renewed-certificate", "renewed-roster", "grant-certificate", "grant-roster")
RECORDS = ("credential-lost-commit-request", "credential-lost-commit-reply", "credential-historical-transcript", "credential-peer.stdout", "credential-peer.stderr")


def _request(data: bytes, byteorder: str) -> tuple:
    sdk.require(len(data) == 33120 and data[200:208] == (1).to_bytes(4, byteorder) + bytes(4) and any(data[168:200]), "retained P request shape")
    records = []
    for start in (336, 8532, 16728, 24924):
        length = int.from_bytes(data[start:start + 4], byteorder)
        sdk.require(0 < length <= 8192 and not any(data[start + 4 + length:start + 8196]), "issuer record length/tail")
        records.append(data[start + 4:start + 4 + length])
    return tuple(records)


def verify_execution(stdout: bytes, evidence: Path, *, language: str, carrier: str, profile: str, byteorder: str = sys.byteorder) -> dict:
    label = carrier + "-" + profile
    sdk.require(language in ("C", "Swift", "Kotlin") and label in TESTS and byteorder in ("little", "big"), "P/G qualification scope")
    return _verify_run(stdout, evidence, language, (label,), byteorder)[label]


def _phases(language, label):
    carrier, profile = label.split("-", 1)
    renewal = (f"INDEPENDENT_CONFIGURATION_POLICY_CREDENTIAL_RENEWAL_PASS language={language} carrier={carrier} profile={profile} "
               "original_session=true original_message=true uncertain_before_update=true acknowledged=true effects=1")
    managed = (f"MANAGED_POLICY_CREDENTIAL_CONFIGURATION_PASS language={language} carrier={carrier} profile={profile} "
               "request_before_association=true original_registry=true missing_registry=211 release_qualified=false")
    return (policy.expiry_marker(language, carrier, profile), renewal,
            first.connection_marker(language, carrier, profile), managed)


def _verify_run(stdout, evidence, language, labels, byteorder=sys.byteorder):
    # Accept one exact route or the entire four-test catalog. Each route
    # must still finish its own phases in order, regardless of interleaving.
    sdk.require(language in ("C", "Swift", "Kotlin") and byteorder in ("little", "big")
                and (labels == tuple(TESTS) or (len(labels) == 1 and labels[0] in TESTS)), "P/G run scope")
    text = stdout.decode()
    passed = re.findall(r"^test (\S+) \.\.\. ok$", text, re.M)
    summaries = re.findall(r"^test result: .*$", text, re.M)
    summary = f"test result: ok. {len(labels)} passed; 0 failed; 0 ignored; 0 measured; {11-len(labels)} filtered out;"
    sdk.require(sorted(passed) == sorted(TESTS[key] for key in labels)
                and len(summaries) == 1 and summaries[0].startswith(summary), "P/G native execution incomplete")
    markers = re.findall(r"^(?:INDEPENDENT_|MANAGED_).*$", text, re.M)
    expected = [_phases(language, key) for key in labels]
    sdk.require(sorted(markers) == sorted(item for row in expected for item in row), "P/G marker set")
    for row in expected:
        positions = [markers.index(item) for item in row]
        sdk.require(positions == sorted(positions), "P/G phase order")
    # Select directory names from the fixed catalog, never from a client marker.
    selected = tuple(key for key in TESTS if key in labels)
    sdk.require(not evidence.is_symlink() and evidence.is_dir(), "P/G evidence directory")
    entries = {path.name: path for path in evidence.iterdir()}
    sdk.require(set(entries) == set(selected)
                and all(not path.is_symlink() and path.is_dir() for path in entries.values()),
                "P/G scenario set")
    return {key: _read_route(evidence, language, key, byteorder) for key in selected}


def _read_route(evidence, language, label, byteorder):
    carrier, profile = label.split("-", 1)
    folder = evidence / label
    commands = dict(account.COMMANDS)
    lifetime = {"registry-closed": "REGISTRY_CLOSED", "registry-released": "REGISTRY_RELEASED"} if language in ("Swift", "Kotlin") else {}
    commands.update(lifetime)
    names = ({"registry-gc.bin"} if language == "Kotlin" else set()) | account.BASE | {n + ".bin" for n in lifetime} | {n + "." + ext for n in commands for ext in ("stdout", "stderr")} | policy.names(carrier) | policy.EXPIRY
    sdk.require({p.name for p in folder.iterdir()} == names | {"credential"}, "P/G public root inventory")
    data = {name: sdk.snapshot(folder / name, maximum=65536).data for name in names}
    sdk.require(parse_strict_json_bytes(data["manifest.json"], label="P/G manifest") == dict(schema_version=1, language=language, carrier=carrier, profile=profile, release_claim_eligible=False), "P/G manifest")
    owner, family, until, original_digest = first.verify_original(data)
    policy_operation = policy.verify(data, carrier=carrier, account=owner, family=family, byteorder=byteorder)
    policy.verify_expiry(data, family=family, original_request=data["request.bin"], identity_until=until)
    sdk.require(data["account"] == owner and data["family"] == family and data["revision"] == (1).to_bytes(8, "big")
        and all(len(data[n]) == 32 and any(data[n]) for n in ("registry-id", "application", "witness-id"))
        and len(data["witness-public"]) == 1985 and data["registry-required.bin"] == data["request.bin"], "P/G managed account binding")
    for command, outcome in commands.items():
        sdk.require(data[command + ".stdout"] == f"QPC_CONFIGURATION_{outcome}\n".encode() and not data[command + ".stderr"], "P/G original process outcome")
    for name in lifetime: sdk.require(data[name + ".bin"] == data["request.bin"], "P/G registry lifetime scope")
    if language == "Kotlin":
        raw = data["registry-gc.bin"]
        sdk.require(len(raw) == 16 and 1 <= int.from_bytes(raw[:8], "big") <= 1024
            and 1 <= int.from_bytes(raw[8:12], "big") <= 32 and int.from_bytes(raw[12:16], "big") == 63,
            "P/G Kotlin registry collection or slot reclamation was not observed")
    directory = folder / "credential"
    members = set(COMMANDS) | {n + "." + ext for n in COMMANDS for ext in ("stdout", "stderr")} | {n + ".bin" for n in INPUTS} | set(RECORDS)
    sdk.require(not directory.is_symlink() and directory.is_dir()
                and {p.name for p in directory.iterdir()} == members, "G public inventory")
    g = {name: sdk.snapshot(directory / name, maximum=1024 * 1024).data for name in members}
    for name in COMMANDS:
        marker = b"QPC_CONFIGURATION_CREDENTIAL_OPERATION\n" if name == "credential-original-identity" else b"QPC_CONFIGURATION_POLICY_CREDENTIAL_OPERATION\n"
        sdk.require(g[name + ".stdout"] == marker and not g[name + ".stderr"], "G process outcome")
    request = g["credential-request"]; records = _request(request, byteorder); previous = data["policy-request.bin"]
    target = int.from_bytes(data["target-version.bin"], "big").to_bytes(8, byteorder) + data["target-digest.bin"]
    identity = data["request.bin"][12:44] + data["genesis.bin"][4:36]
    sdk.require(request == g["credential-request-replayed"] and request[:32] == g["credential-operation.bin"]
        and request[32:96] == previous[32:96] and request[96:128] == previous[208:240]
        and request[128:168] == target and request[168:200] == data["policy-statement.bin"] == g["renewal-statement.bin"]
        and request[208:248] == request[248:288] == previous[160:200] and request[304:336] == owner
        and records == (g["grant-certificate.bin"], g["grant-roster.bin"]) * 2, "issuer request substituted original or current inputs")
    valid_from = int.from_bytes(data["intent.bin"][56:64], "big"); valid_until = int.from_bytes(data["intent.bin"][64:72], "big")
    sdk.require(request[288:304] == valid_from.to_bytes(8, byteorder) + valid_until.to_bytes(8, byteorder), "issuer predecessor validity")
    operation, statement = g["credential-operation.bin"], g["credential-statement.bin"]
    sdk.require(len(statement) == 32 and any(statement) and g["credential-original-identity"] == g["credential-renewed-identity"] == identity, "G original identity")
    pending = (1).to_bytes(4, byteorder) + operation + statement + bytes(52)
    cp = int.from_bytes(g["renewal-version.bin"], "big").to_bytes(8, byteorder) + g["renewal-digest.bin"]
    committed = (2).to_bytes(4, byteorder) + operation + statement + bytes(4) + cp + bytes(8)
    sdk.require(g["credential-absent"] == g["credential-after-refusal"] == bytes(120)
        and g["credential-refused"] == (102).to_bytes(4, byteorder) and g["credential-unknown"] == (218).to_bytes(4, byteorder)
        and g["credential-staged"] == g["credential-stage-replayed"] == pending
        and g["credential-recovered"] == g["credential-commit-replayed"] == g["credential-close-applied"] == committed, "G status/unknown outcome")
    proposal = g["credential-proposal"]
    sdk.require(len(proposal) == 329 and proposal[:8] == b"QPCRNP03" and proposal[136:200] == operation + statement
        and proposal[296] == 0 and proposal[297:] == request[168:200] and g["credential-proposal-replayed"] == proposal, "G retained P was replaced or relabeled T")
    next_request = g["credential-next-request"]; next_records = _request(next_request, byteorder)
    sdk.require(next_request[:32] == g["credential-next-operation.bin"] != operation and next_request[32:208] == request[32:208]
        and next_request[248:288] == request[248:288] and next_request[304:336] == owner and next_request[208:248] == cp
        and next_records[:2] == records[:2] and next_records[2:] == (g["renewed-certificate.bin"], g["renewed-roster.bin"]), "next issuer request predecessor")
    lost, reply = g["credential-lost-commit-request"], g["credential-lost-commit-reply"]
    sdk.require(len(lost) == 3674 and lost[204] == 5 and len(reply) == 3659 and reply[204] == 8, "actual lost Commit/Applied")
    history = g["credential-historical-transcript"]
    sdk.require(0 < len(history) <= 128 * 7334 and len(history) % 7334 == 0
        and all(history[i] == 1 and history[i + 205] not in (5, 7) for i in range(0, len(history), 7334)), "historical recovery dispatched new G Commit/Close")
    sdk.require(g["credential-peer.stdout"] == b"independent-peer-admitted\n" and not g["credential-peer.stderr"], "counterparty G admission")
    hashes = {str(p.relative_to(evidence)): hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.rglob('*') if p.is_file()}
    return dict(completed=True, release_claim_eligible=False, language=language, route=label, original_request_sha256=original_digest,
        policy_operation=policy_operation, credential_operation=operation.hex(), original_session=data["session.bin"].hex(),
        original_message=data["unknown.bin"][32:].hex(), business_effects=1, public_readbacks=hashes)


def qualify(outside, output, profile, runtime, helper, client, receiver, run, *, language: str, collector: str = "") -> dict:
    sdk.require(language in ("C", "Swift", "Kotlin"), "qualified P/G client language")
    if profile not in ("debug", "release"):
        raise ValueError("P/G build profile must be debug or release")
    sdk.require(output.is_dir() and not output.is_symlink(), "P/G output directory")
    output = output.resolve(strict=True)
    sdk.require(collector in ("Serial", "G1") if language == "Kotlin" else collector == "", "P/G collector differs")
    binaries = {str(path): sdk.snapshot(Path(path), maximum=256 * 1024**2).sha256 for path in (helper, client, receiver)}
    results = {}
    # Let libtest own concurrency. The bounded Python process runner
    # installs signal handlers and must remain on its main thread.
    groups = [tuple(TESTS)] if sys.platform == "darwin" else [(key,) for key in TESTS]
    for labels in groups:
        batch = len(labels) > 1
        label = "matrix" if batch else labels[0]
        evidence = Path(tempfile.mkdtemp(prefix="policy-credential-", dir=outside)).resolve()
        env = dict(runtime, QPC_CONFIGURATION_CLIENT=str(client), QPC_CONFIGURATION_LANGUAGE=language,
                   QPC_CONFIGURATION_RECEIVER=str(receiver), QPERIAPT_MANAGED_CONFIGURATION_EVIDENCE=str(evidence))
        env.pop("QPERIAPT_PUBLIC_SERVICE_EVIDENCE", None); env.pop("QPERIAPT_CONFIGURATION_EVIDENCE", None)
        name = "policy-credential-" + language.lower() + "-" + profile + ("-" + collector.lower() if collector else "") + "-" + label
        argv = [str(helper), "--exact", *(TESTS[key] for key in labels)]
        if batch:
            # libtest writes status fragments concurrently with uncaptured
            # println! output. Retain complete per-test output after joining.
            argv.extend(("--show-output", "--test-threads=4"))
        else:
            argv.append("--nocapture")
        stdout = run(argv, name, runtime=env)
        current = _verify_run(stdout, evidence, language, labels)
        exported = fresh_output_directory(output / (name + "-public"), within=output,
                                          label="P/G public export")
        exported.mkdir(mode=0o700)
        for route in current.values():
            for relative, digest in route["public_readbacks"].items():
                sdk.require(sdk.snapshot(evidence / relative).sha256 == digest, "P/G public input drift")
                sdk.copy(evidence / relative, exported / relative)
        sdk.require(_verify_run(stdout, exported, language, labels) == current, "P/G exported readback differs")
        results.update(current)
    sdk.require(all(sdk.snapshot(Path(path), maximum=256 * 1024**2).sha256 == digest for path, digest in binaries.items()), "P/G executable drift")
    return dict(completed=True, release_claim_eligible=False, language=language, collector=collector, routes=results, binaries=binaries)
