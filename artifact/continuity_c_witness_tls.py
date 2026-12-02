"""Installed C witness TLS workload; finite runtime evidence, not a security proof."""
from pathlib import Path
import re

import rust_sdk_profile as sdk
from continuity_c_witness import export_selected
from continuity_package import VERSION
from evidence_io import parse_strict_json_bytes

TEST = "tls::c_tls_witness_connects_and_revoked_cleanup_keeps_original_authority"
SCOPE = "installed C operational/recovery owners over native mutual TLS witness; same host"
# Native and independent TLS peers observed the same exchange classes with the
# same installed C caller. Five post-commit Queries change in message delivery.
OWNER_PHASES = ("preflight", "bootstrap", "next", "delivery", "cleanup")
OWNER_QUERIES = {"0.2.0": (3, 48, 5, 24, 43), "0.2.1": (3, 48, 5, 19, 43)}
OWNER_ADVANCES = (0, 16, 0, 5, 2)


def exchange_count(package_version: str) -> int:
    sdk.require(isinstance(package_version, str) and package_version in OWNER_QUERIES,
                "unqualified installed Witness owner version")
    return sum(OWNER_QUERIES[package_version]) + sum(OWNER_ADVANCES)


def owner_operations(read, package_version: str) -> dict:
    count = exchange_count(package_version)
    tags = read("owner-witness-operations", 4096 * 2)
    sdk.require(len(tags) == 2 * count, "Witness operation and response census differs")
    phases = read("owner-witness-phases", 256)
    report = {}
    start = 0
    expected_lines = []
    for name, queries, advances in zip(OWNER_PHASES, OWNER_QUERIES[package_version], OWNER_ADVANCES, strict=True):
        end = start + queries + advances
        expected_lines.append(f"{name} {end}\n".encode())
        operations = list(zip(tags[2*start:2*end:2], tags[2*start+1:2*end:2], strict=True))
        sdk.require(operations.count((1, 1)) == queries and operations.count((2, 2)) == advances,
                    f"Witness owner {name} operation or response differs")
        report[name] = {"queries": queries, "advances": advances}
        start = end
    sdk.require(phases == b"".join(expected_lines), "Witness owner phase boundaries differ")
    return report


def verify_execution(stdout: bytes, directory: Path, *, language: str = "C", package_version: str = VERSION) -> dict:
    required = exchange_count(package_version)
    sdk.require(language in {"C", "Swift", "Kotlin"}, "unsupported TLS witness language")
    text = stdout.decode()
    sdk.require(re.findall(r"^test ([a-z_:]+) \.\.\. ok$", text, re.MULTILINE) == [TEST]
                and re.search(r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 10 filtered out;", text, re.MULTILINE),
                "installed C TLS witness workload did not execute completely")
    public = {}

    def read(name, maximum=1048576):
        value = sdk.snapshot(directory / name, maximum=maximum)
        public[name] = value.sha256
        return value.data

    report = parse_strict_json_bytes(read("c-witness-tls-public-result.json"), label="C TLS witness result")
    sdk.require(set(report) == {"schema_version", "language", "completed", "carrier", "session", "message", "witness_exchanges",
                               "rejected_connections", "sdk_revoked_cleanup", "release_claim_eligible"},
                "C TLS witness result fields differ")
    sdk.require(type(report["schema_version"]) is int and report["schema_version"] == 2 and report["language"] == language
                and report["completed"] is True and report["sdk_revoked_cleanup"] is True
                and report["carrier"] == "q-periapt-anchor/1" and report["release_claim_eligible"] is False,
                "C TLS witness result scope differs: expected="
                + repr(dict(schema_version=2, language=language, completed=True,
                            sdk_revoked_cleanup=True, carrier="q-periapt-anchor/1",
                            release_claim_eligible=False))
                + " observed=" + repr({name: report[name] for name in
                    ("schema_version", "language", "completed", "sdk_revoked_cleanup",
                     "carrier", "release_claim_eligible")})[:512])
    sdk.require(type(report["witness_exchanges"]) is int and report["witness_exchanges"] == required
                and type(report["rejected_connections"]) is int and report["rejected_connections"] == 2,
                "C TLS witness exchange census differs: expected="
                + repr(dict(witness_exchanges=required, rejected_connections=2))
                + " observed=" + repr({name: report[name] for name in
                    ("witness_exchanges", "rejected_connections")})[:512])
    for name in ("session", "message"):
        sdk.require(type(report[name]) is str and re.fullmatch(r"[0-9a-f]{64}", report[name])
                    and report[name] != "0" * 64, "C TLS witness identity differs")
    session, message = report["session"], report["message"]
    expected = {
        "initiator/tls-missing-key": "rejected:500\n", "initiator/tls-wrong-name": "rejected:218\n",
        "initiator/tls-wrong-subject": "rejected:218\n", "initiator/tls-owner-kind": "operational-owner-not-recovery\n",
        "initiator/tls-bootstrap-client": session + "\n", "responder/tls-next": message + "\n",
        "responder/tls-send": "consumed\n", "responder/tls-revoked": "rejected:603\n",
        "responder/tls-cleanup-cancel": "cancelled-cleanup-not-frozen\n", "responder/tls-freeze": "",
        "responder/tls-ack": "", "responder/tls-retire": "original-report-closed-retired\n",
        "responder/tls-archive": "archive-closed-metadata-only\n",
    }
    servers = {"responder/tls-bootstrap-server": f"served:1:0:0:0\n{session}\n{'0' * 64}\n",
               "initiator/tls-message-server": f"served:2:0:1:1\n{session}\n{message}\n"}
    logs = verify_owner_readbacks(read, directory, session, message, expected, servers)
    if package_version != "0.2.0":
        report["witness_phases"] = owner_operations(read, package_version)
    return dict(report, scope=SCOPE.replace("installed C operational", "installed " + language + " operational"), public_readbacks=public, command_logs=logs,
                independent_implementation_qualified=False, full_tls_fault_matrix_qualified=False)


def verify_owner_readbacks(read, directory: Path, session: str, message: str, expected: dict, servers: dict) -> dict:
    effect = "initiator/application-" + message
    sdk.require(read(effect) == bytes.fromhex(session + message) + b"persisted before process exit"
                and len(list(directory.glob("*/application-*"))) == 1, "C TLS receiver effect differs")
    loss = read("responder/c-loss-report").decode()
    match = re.fullmatch(r"QPC-C-LOSS/1\nreport ([0-9a-f]{64})\nheader " + session +
                        r" ([0-9a-f]{64}) ([0-9a-f]{64}) ([0-9a-f]{32}) 2 1 0 0 0 0 0 0 1\n" +
                        r"epoch 0 0 1 1 0 0 0 0 0 " + "0" * 64 + r" 0 0 0\n", loss)
    sdk.require(match is not None and all(set(value) != {"0"} for value in match.groups()),
                "C TLS closure accounting differs")
    archive = read("responder/c-closure-archive")
    sdk.require(len(archive) == 362 and archive.startswith(b"QPCSCA01"), "C TLS closure archive differs")
    logs = {}
    for label in expected | servers:
        role, name = label.split("/")
        for suffix in ("stdout", "stderr"):
            leaf = f"{role}/witness-{name}.{suffix}"
            value = sdk.snapshot(directory / leaf, maximum=65536)
            logs[leaf] = value.sha256
            if suffix == "stderr":
                sdk.require(value.data == b"", "C TLS witness stderr is not empty")
            elif label in expected:
                sdk.require(value.data.decode() == expected[label], "C TLS witness command outcome differs")
            else:
                marker, tail = value.data.decode().split("\n", 1)
                port = re.fullmatch(r"listening:([1-9][0-9]{0,4})", marker)
                sdk.require(port is not None and int(port[1]) <= 65535 and tail == servers[label],
                            "C TLS witness server outcome differs")
    sdk.require({p.relative_to(directory).as_posix() for p in directory.glob("*/witness-*.std*")} == logs.keys(),
                "unexpected or missing C TLS witness command logs")
    return logs


def export_public(stdout: bytes, directory: Path, destination: Path, *, package_version: str = VERSION) -> dict:
    return export_selected(verify_execution(stdout, directory, package_version=package_version), directory, destination, SCOPE,
                           replay=lambda path: verify_execution(stdout, path, package_version=package_version))
