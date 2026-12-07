#!/usr/bin/env python3
"""Strict, reusable CBOM/SBOM verification for binary release packages."""

from __future__ import annotations

import pathlib
from enum import Enum
import re
import stat
import tomllib
from typing import Any
from urllib.parse import quote

from evidence_io import EvidenceIOError, load_json_object_snapshot, read_regular_snapshot, parse_strict_json_bytes


MAX_BOM_BYTES = 16 * 1024 * 1024
# Release packages are built with default features, so this is the default
# backend set: the SLH-DSA parameter sets live behind q-periapt-backends'
# off-by-default `slh-dsa` feature and are in no shipped package. What ties the
# CBOM to the implementation rather than to another copy of itself is that the
# CLI derives each row from the backend crates it links, checked by its own
# `the_cbom_lists_exactly_the_algorithms_the_shipped_backends_report` against
# the registries the backends crate's declaration macros generate. This list is
# held to that chain transitively: `verify()` compares it to the CBOM the CLI
# actually emitted into a release package, so a parameter set added to one of
# those macros without a CBOM row fails the Rust guard, and a stale list here
# fails at packaging.
EXPECTED_CRYPTO_ASSETS = frozenset(
    {
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "X25519",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SHA3-256",
        "SHAKE-256",
    }
)


class BomProfile(Enum):
    """Closed reviewed inventories; new native packages cannot reuse the old nine."""

    BACKENDS_V0_1_5 = "backends-v0.1.5"
    NATIVE_SDK_020 = "native-sdk-020"
    NATIVE_SDK_021 = "native-sdk-021"


def _native_sdk_algorithms() -> dict[str, tuple[str, frozenset[str], int | None]]:
    rows = {}
    for parameter, level in ((512, 1), (768, 3), (1024, 5)):
        rows[f"ML-KEM-{parameter}"] = ("kem", frozenset(("keygen", "encapsulate", "decapsulate")), level)
    for parameter, level in ((44, 2), (65, 3), (87, 5)):
        rows[f"ML-DSA-{parameter}"] = ("signature", frozenset(("keygen", "sign", "verify")), level)
    rows["X25519"] = ("key-agree", frozenset(("keygen", "keyderive")), 0)
    rows["X25519MLKEM768"] = ("combiner", frozenset(("keygen", "encapsulate", "decapsulate")), None)
    rows["Q-Periapt-ContextBound"] = ("combiner", frozenset(("keyderive",)), None)
    for name in ("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHAKE-256"):
        rows[name] = ("xof" if name == "SHAKE-256" else "hash", frozenset(("digest",)), None)
    for hash_name in ("SHA-256", "SHA-384"):
        rows[f"HMAC-{hash_name}"] = ("mac", frozenset(("tag",)), None)
        rows[f"HKDF-{hash_name}"] = ("kdf", frozenset(("keyderive",)), None)
    for name in ("AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"):
        rows[name] = ("ae", frozenset(("encrypt", "decrypt", "tag")), None)
    for curve, signing_hash in (("P256", 256), ("P384", 384), ("P521", 512)):
        for digest in (256, 384, 512):
            functions = ("sign", "verify") if digest == signing_hash else ("verify",)
            rows[f"ECDSA-{curve}-SHA-{digest}"] = ("signature", frozenset(functions), 0)
    rows["Ed25519"] = ("signature", frozenset(("sign", "verify")), 0)
    for digest in (256, 384, 512):
        rows[f"RSA-PSS-SHA-{digest}"] = ("signature", frozenset(("sign", "verify")), 0)
        rows[f"RSA-PKCS1v1.5-SHA-{digest}"] = ("signature", frozenset(("verify",)), 0)
    return rows


NATIVE_SDK_ALGORITHMS = _native_sdk_algorithms()
NATIVE_TLS_SNAPSHOT_SHA256 = "d7ba7c197ae2820495a63b230a007536351c0745dfee050897bd53d494ba0bed"
NATIVE_INVENTORY_SCOPE = (
    "product algorithms and backend catalogue; not a census of transitive provider internals or OS RNG; "
    "not a negotiated-session or security-validation claim"
)


class PackageBomError(ValueError):
    """A packaged CBOM or SBOM is incomplete, unsafe, or inconsistent."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PackageBomError(message)


def _load_json(path: pathlib.Path, label: str) -> tuple[dict[str, Any], str]:
    try:
        snapshot = load_json_object_snapshot(
            path, maximum=MAX_BOM_BYTES, label=label
        )
    except EvidenceIOError as exc:
        raise PackageBomError(str(exc)) from exc
    _require(
        snapshot.file.data == snapshot.file.data.rstrip() + b"\n",
        f"{label} must end with exactly one terminal LF",
    )
    return snapshot.value, snapshot.file.sha256


def _walk(value: Any, path: str) -> None:
    forbidden_keys = {"generated_at", "serialNumber", "timestamp"}
    forbidden_value = re.compile(
        r"(/Users/|/home/|/private/|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|"
        r"BEGIN .*PRIVATE KEY|AKIA[0-9A-Z]{16}|(?:api|auth|access|secret)[_-]?token\s*[:=]|"
        r"password\s*[:=])",
        re.IGNORECASE,
    )
    if isinstance(value, dict):
        for key, child in value.items():
            _require(key not in forbidden_keys, f"non-reproducible BOM key at {path}/{key}")
            if isinstance(child, str) and path.startswith("SBOM/components/"):
                # The Cargo version separator and Git's conventional SSH user
                # can resemble email addresses. Scan all remaining text.
                if key in {"bom-ref", "purl"}:
                    child = re.sub(r"^(pkg:cargo/[^@]+|cargo-(?:source|local):[^@]+)@(?=[0-9]+\.)",
                                   r"\1/", child, count=1)
                if key == "bom-ref" or (key == "value" and value.get("name") == "cargo:source"):
                    child = re.sub(r"(^|#)git\+ssh://git@", r"\1git+ssh://git/", child, count=1)
            _walk(child, f"{path}/{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _walk(child, f"{path}/{index}")
    elif isinstance(value, str):
        _require(
            forbidden_value.search(value) is None,
            f"sensitive or nonportable BOM value at {path}",
        )


def _components(document: dict[str, Any], label: str) -> list[dict[str, Any]]:
    _require(document.get("bomFormat") == "CycloneDX", f"{label} is not CycloneDX")
    _require(document.get("specVersion") == "1.6", f"{label} is not CycloneDX 1.6")
    _require(
        type(document.get("version")) is int and document["version"] > 0,
        f"{label} version is invalid",
    )
    metadata = document.get("metadata")
    _require(isinstance(metadata, dict), f"{label} metadata is missing")
    component = metadata.get("component")
    _require(
        isinstance(component, dict)
        and component.get("name") == "q-periapt-hybrid-suite"
        and (label != "SBOM" or component.get("type") == "application"),
        f"{label} component metadata differs",
    )
    components = document.get("components")
    _require(isinstance(components, list) and components, f"{label} components are missing")
    _require(all(isinstance(item, dict) for item in components), f"{label} component is malformed")
    references = [item.get("bom-ref") for item in components if "bom-ref" in item]
    _require(all(isinstance(ref, str) and ref for ref in references), f"{label} has an invalid bom-ref")
    _require(len(references) == len(set(references)), f"{label} has duplicate bom-ref values")
    _walk(document, label)
    return components


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

# Published SBOM digests and the source lockfiles used to build them. Those
# releases predate cargo:source. A modern build must bind each dependency
# to its actual locked source, even when name and version are unchanged.
HISTORICAL_CARGO_LOCKS = {
    # ABI 2 platform releases 0.1.5, 0.2.0, 0.2.1 respectively.
    "b10699dbfa595ded193a97e04c7eff5d384a28a1d7e1107962c1a02393b9ae56":
        "18fcdbc66d1090f12f23439fee4370e24a2f0d3b0de5274fa7346c91767dad5c",
    "8f46fca0b7c21b3be372bd99df03b39a5b085225e2efab9de0b90460b821545f":
        "360bfbb01fb373080c29450c6e3a7f623253d0d7dda9e698bd1162ccdd0a3528",
    "7d80012e01b2a839f8e8fa4786d2548f39403fe223e620a3676e76c170d0ee00":
        "76dea5730857d4d499e13e57e3dd630bb3380c38e48e1b97d1c62beb247ec8e5",
}


def _cargo_identifiers(name: str, version: str, source: str | None) -> tuple[str, str | None]:
    if source == CRATES_IO:
        purl = f"pkg:cargo/{quote(name, safe='')}@{quote(version, safe='')}"
        return purl, purl
    if source is None:
        return f"cargo-local:{name}@{version}", None
    return f"cargo-source:{name}@{version}#{source}", None


def _cargo_lock_components(cargo_lock: pathlib.Path) -> tuple[set[tuple[str, str, str | None]], str]:
    try:
        snapshot = read_regular_snapshot(
            cargo_lock, maximum=MAX_BOM_BYTES, label="Cargo.lock for release SBOM"
        )
        document = tomllib.loads(snapshot.data.decode("utf-8"))
    except (EvidenceIOError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PackageBomError(f"cannot parse Cargo.lock for release SBOM: {exc}") from exc
    format_version = document.get("version")
    _require(format_version is None or type(format_version) is int and 1 <= format_version <= 4,
             "unsupported Cargo.lock format version")
    packages = document.get("package", [])
    _require(isinstance(packages, list), "Cargo.lock package list is malformed")
    if "root" in document:
        packages = [document["root"], *packages]
    _require(bool(packages), "Cargo.lock package list is missing")
    expected: set[tuple[str, str, str | None]] = set()
    for package in packages:
        _require(isinstance(package, dict), "Cargo.lock package entry is malformed")
        name, version, source = package.get("name"), package.get("version"), package.get("source")
        _require(isinstance(name, str) and name.strip(), "Cargo.lock package name is missing")
        _require(isinstance(version, str) and version, f"Cargo.lock version is missing for {name}")
        _require(source is None or isinstance(source, str) and source.strip(), f"Cargo.lock source is invalid for {name}")
        identity = (name, version, source)
        _require(identity not in expected, f"Cargo.lock contains duplicate SBOM identity: {name} {version}")
        expected.add(identity)
    return expected, snapshot.sha256


def _verify_sbom(components: list[dict], digest: str, cargo_lock: pathlib.Path | None) -> None:
    expected = None
    historical_lock = HISTORICAL_CARGO_LOCKS.get(digest)
    if cargo_lock is not None:
        expected, lock_digest = _cargo_lock_components(cargo_lock)
        if historical_lock is not None:
            _require(lock_digest == historical_lock, "historical SBOM source Cargo.lock differs")

    actual: set[tuple[str, str, str | None]] = set()
    legacy_rows = 0
    for component in components:
        _require(component.get("type") == "library", "SBOM component is not a library")
        name, version = component.get("name"), component.get("version")
        _require(isinstance(name, str) and name.strip(), "SBOM component name is missing")
        _require(isinstance(version, str) and version, f"SBOM version is missing for {name}")
        properties = component.get("properties", [])
        _require(isinstance(properties, list), f"SBOM properties are invalid for {name}")
        sources = []
        for prop in properties:
            _require(isinstance(prop, dict) and isinstance(prop.get("name"), str)
                     and isinstance(prop.get("value"), str), f"SBOM property is invalid for {name}")
            if prop["name"] == "cargo:source":
                sources.append(prop["value"])
        _require(len(sources) <= 1 and all(value.strip() for value in sources), f"SBOM source is invalid for {name}")
        source = sources[0] if sources else None
        ref, purl = _cargo_identifiers(name, version, source)
        # Without a source lock the archive manifest pins the original file.
        # A legacy archive may come from a private build. No archive may mix
        # those bare references with the modern source-qualified rows.
        if source is None and (cargo_lock is None or historical_lock is not None):
            bare = f"pkg:cargo/{name}@{version}"
            if component.get("bom-ref") == bare:
                ref = purl = bare
                legacy_rows += 1
        _require(component.get("bom-ref") == ref, f"SBOM identity differs for {name}")
        _require(component.get("purl") == purl and (purl is not None or "purl" not in component),
                 f"SBOM purl differs for {name}")
        key = (name, version, source)
        _require(key not in actual, f"SBOM contains duplicate package identity: {name} {version}")
        actual.add(key)
    _require(legacy_rows in (0, len(components)), "SBOM mixes historical and current identities")
    if expected is not None:
        if legacy_rows:
            expected = {(name, version, None) for name, version, _ in expected}
        _require(actual == expected, "SBOM components do not match Cargo.lock package set")


def _verify_native_sdk_cbom(document: dict, components: list[dict], profile: BomProfile) -> None:
    metadata = document["metadata"]
    version = "0.2.1" if profile is BomProfile.NATIVE_SDK_021 else "0.2.0"
    _require(metadata["component"].get("version") == version, "SDK CBOM version differs")
    properties = metadata.get("properties")
    _require(isinstance(properties, list) and len(properties) == 3, "SDK CBOM profile metadata differs")
    facts = {}
    for item in properties:
        _require(isinstance(item, dict) and set(item) == {"name", "value"}, "SDK CBOM property differs")
        _require(isinstance(item["name"], str) and isinstance(item["value"], str), "invalid SDK CBOM property")
        _require(item["name"] not in facts, "duplicate SDK CBOM property")
        facts[item["name"]] = item["value"]
    _require(set(facts) == {"qperiapt:cbom-profile", "qperiapt:configured-tls-provider", "qperiapt:inventory-scope"}, "SDK CBOM property names differ")
    _require(facts["qperiapt:cbom-profile"] == profile.value, "SDK CBOM profile differs")
    _require(facts["qperiapt:inventory-scope"] == NATIVE_INVENTORY_SCOPE, "SDK CBOM scope differs")
    try:
        reference = read_regular_snapshot(pathlib.Path(__file__).parent / "fixtures/sdk-native-020-tls-inventory.json",
                                          maximum=65536, label="reviewed SDK TLS inventory")
        _require(reference.sha256 == NATIVE_TLS_SNAPSHOT_SHA256, "reviewed TLS inventory identity differs")
        expected = parse_strict_json_bytes(reference.data, label="reviewed SDK TLS inventory")
        actual = parse_strict_json_bytes(facts["qperiapt:configured-tls-provider"].encode(), label="SDK TLS inventory")
    except EvidenceIOError as exc:
        raise PackageBomError(str(exc)) from exc
    _require(actual == expected, "SDK configured TLS inventory differs")
    _require({c["name"] for c in components} == set(NATIVE_SDK_ALGORITHMS), "SDK cryptographic asset inventory differs")
    for component in components:
        name = component["name"]
        primitive, functions, level = NATIVE_SDK_ALGORITHMS[name]
        algorithm = component["cryptoProperties"]["algorithmProperties"]
        fields = {"primitive", "parameterSetIdentifier", "executionEnvironment", "implementationPlatform", "cryptoFunctions"}
        if level is not None:
            fields.add("nistQuantumSecurityLevel")
            _require(type(algorithm.get("nistQuantumSecurityLevel")) is int and algorithm["nistQuantumSecurityLevel"] == level,
                     f"SDK quantum category differs for {name}")
        _require(set(algorithm) == fields, f"SDK algorithm fields differ for {name}")
        _require(algorithm["primitive"] == primitive, f"SDK primitive differs for {name}")
        declared = algorithm["cryptoFunctions"]
        _require(all(isinstance(f, str) for f in declared) and len(declared) == len(functions) and set(declared) == functions,
                 f"SDK functions differ for {name}")
        _require(algorithm["executionEnvironment"] == "software-plain-ram" and algorithm["implementationPlatform"] == "generic",
                 f"SDK execution scope differs for {name}")
        _require(component.get("bom-ref") == "crypto/" + name.lower(), f"SDK asset reference differs for {name}")


def verify(package_root: pathlib.Path, *, cargo_lock: pathlib.Path | None,
           profile: BomProfile = BomProfile.BACKENDS_V0_1_5) -> dict[str, int]:
    """Verify exact crypto assets and, when supplied, the complete Cargo.lock SBOM."""

    _require(isinstance(profile, BomProfile), "unknown BOM verification profile")
    original = pathlib.Path(package_root)
    try:
        metadata = original.lstat()
        root = original.resolve(strict=True)
    except OSError as exc:
        raise PackageBomError(f"cannot inspect release package root {package_root}: {exc}") from exc
    _require(
        stat.S_ISDIR(metadata.st_mode) and not original.is_symlink(),
        "release package root must be a non-symlink directory",
    )
    cbom, _ = _load_json(root / "share/q-periapt/bom/cbom.cdx.json", "release CBOM")
    sbom, digest = _load_json(root / "share/q-periapt/bom/sbom.cdx.json", "release SBOM")
    cbom_components = _components(cbom, "CBOM")
    sbom_components = _components(sbom, "SBOM")

    seen_crypto: set[str] = set()
    for component in cbom_components:
        _require(component.get("type") == "cryptographic-asset", "CBOM component is not a cryptographic asset")
        name = component.get("name")
        _require(isinstance(name, str), "CBOM component name is missing")
        _require(name not in seen_crypto, f"CBOM contains duplicate crypto asset: {name}")
        seen_crypto.add(name)
        crypto = component.get("cryptoProperties")
        _require(isinstance(crypto, dict) and crypto.get("assetType") == "algorithm", f"CBOM cryptoProperties differ for {name}")
        algorithm = crypto.get("algorithmProperties")
        _require(isinstance(algorithm, dict), f"CBOM algorithmProperties are missing for {name}")
        _require(isinstance(algorithm.get("primitive"), str) and algorithm["primitive"], f"CBOM primitive is missing for {name}")
        _require(algorithm.get("parameterSetIdentifier") == name, f"CBOM parameter set differs for {name}")
        _require(isinstance(algorithm.get("cryptoFunctions"), list) and algorithm["cryptoFunctions"], f"CBOM functions are missing for {name}")
        if profile is BomProfile.BACKENDS_V0_1_5:
            _require(type(algorithm.get("nistQuantumSecurityLevel")) is int, f"CBOM NIST level is missing for {name}")
    if profile in (BomProfile.NATIVE_SDK_020, BomProfile.NATIVE_SDK_021):
        _verify_native_sdk_cbom(cbom, cbom_components, profile)
    else:
        _require(seen_crypto == EXPECTED_CRYPTO_ASSETS, "CBOM cryptographic asset inventory differs")

    _verify_sbom(sbom_components, digest, cargo_lock)
    return {"cbom_components": len(seen_crypto), "sbom_components": len(sbom_components)}
