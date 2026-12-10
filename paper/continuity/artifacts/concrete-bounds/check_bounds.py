#!/usr/bin/env python3
"""Independent arithmetic and symbolic native-language checks."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from dataclasses import replace
from decimal import Decimal, localcontext
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SPEC = importlib.util.spec_from_file_location(
    '_q_periapt_concrete_bounds', HERE / 'concrete_bounds.py')
if SPEC is None or SPEC.loader is None:
    raise ImportError('cannot load concrete-bounds arithmetic source')
c = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = c
SPEC.loader.exec_module(c)


def decimal(x):
    return Decimal(x.numerator) / Decimal(x.denominator)


def phi_ref(n, d, q):
    N = Decimal(2) ** n
    return min(Decimal(1), 4 * (Decimal(2 * d * d * q) / N).sqrt()
               + 4 * (Decimal(2 * q * q * d) / N).sqrt())


def decimal_reference(p):
    """Direct substitution of the displayed equations using Decimal, no fractions."""
    one = Decimal(1)
    two256 = Decimal(2) ** 256
    ph = lambda d, q: phi_ref(256, d, q)
    f = lambda t, q: min(one, t * ph(t, q + t))
    nm = lambda t, q, k: min(one, 2 * ph(t, q + k * t)
                              + (k - 1) * f(t, q + k * t)
                              + Decimal(k * t * t) / two256)
    row = lambda t, q, k: min(one, ph(2, q + (k + 1) * t) + nm(t, q, k))
    q, b, M, L = p.compression_queries, p.initialization_budget, p.traffic_entries, p.chain_limit
    init = min(one, ph(3, b + 8) + f(1, b + 7) + ph(2, b + 5) + nm(1, b + 2, 2))
    traffic = min(one, min(one, ph(4, q + 6 + 2 * p.successor_contributions)
                          + nm(p.successor_contributions, q + 6, 1) + f(2, q + 4))
                  + row(3 + 4 * M, q, 4) + row(4 * M, q, 4))
    prefix = min(one, traffic + L * (min(one, ph(3, q + 3) + f(1, q + 2))
                                    + row(2, q, 2)))
    record = min(one, p.seals_per_candidate * phi_ref(
        192, p.private_digests_per_seal, p.sha3_queries)
        + Decimal(p.seals_per_candidate * (p.seals_per_candidate - 1)) / (2 * Decimal(2) ** 192))
    sig = decimal(Fraction(p.signature_advantage))
    sig += Decimal(p.signing_pairs * (p.signing_pairs - 1)) / (2 * two256)
    sig += Decimal(2 * (p.remaining_xof_reservation + p.remaining_xof_ordinary)) / (Decimal(2) ** 128)
    attr = min(one, min(one, p.signing_families * sig)
               + min(one, Decimal(512 * (p.sha3_queries + 1) ** 3) / two256))
    component = min(one, decimal(Fraction(p.kem_advantage))
                    + min(one, Decimal(p.prechallenge_decap) / two256
                          + decimal(Fraction(p.message_recovery_failure))))
    delta = decimal(Fraction(p.shared_key_failure))
    cb = ph(p.contextbound_private, p.sha3_queries)
    bc = min(one, 2 * (cb + init + prefix + decimal(Fraction(p.aead_guessing_advantage))))
    oi = min(one, cb + init + prefix + decimal(Fraction(p.aead_integrity_probability)))
    return {
        "confidentiality": min(Decimal("0.5"), (attr + p.candidates * (
            2 * record + 2 * component + 2 * delta + bc)) / 2),
        "integrity": min(one, attr + p.candidates * min(one, record + component + delta + oi)),
        "prefix": prefix,
        "record": record,
    }


def pad_template(message):
    length = len(message)
    zeros = (55 - length) % 64
    return message + [128] + [0] * zeros + list((8 * (64 + length)).to_bytes(8, "big"))


def native_language_check():
    contract = REPO / "research/continuity-identity-candidate/src/contract.rs"
    data = contract.read_bytes()
    match = re.search(rb'REKEY_DOMAIN:.*?b"([^"\n]+)"', data)
    assert match
    D = match.group(1)
    assert len(D) == 40 and D[0] == ord("Q") and D[32] == ord("D")
    labels = [b"responder-confirmation", b"final-confirmation", b"receipt-confirmation"]
    messages = {x.decode(): list(D + x + bytes([1])) for x in labels}
    info = list(D + b"epoch-traffic/HKDF-SHA256/ChaCha20Poly1305/") + [None] * 72
    assert len(info) == 155
    messages["traffic-1"] = info + [1]
    for counter in (2, 3, 4):
        messages[f"traffic-{counter}"] = [None] * 32 + info + [counter]
    padded = {name: pad_template(message) for name, message in messages.items()}
    witnesses = []
    for a, x in padded.items():
        for b, y in padded.items():
            if len(x) >= len(y):
                continue
            mismatch = next((i for i in range(len(x))
                             if x[i] is not None and y[i] is not None and x[i] != y[i]), None)
            assert mismatch is not None, f"possible strict prefix: {a}, {b}"
            witnesses.append({"shorter": a, "longer": b,
                              "fixed_mismatch_at_byte": mismatch,
                              "shorter_byte": x[mismatch], "longer_byte": y[mismatch]})
    assert len(witnesses) == 15
    # Negative control: SHA length padding is injective but is not itself prefix-free.
    one = pad_template(list(b"a"))
    two = pad_template(one + list(b"b"))
    assert two[:len(one)] == one
    # Every actual chain message fits the same two-block padded width.
    for length in (57, 89, 98):
        assert len(pad_template([None] * length)) == 128
    assert len(pad_template([None] * 32)) == 64
    result = {
        "method": "symbolic wildcard templates; fixed-byte separation for every assignment",
        "source": str(contract.relative_to(REPO)),
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "domain_ascii": D.decode(),
        "message_lengths": {k: len(v) for k, v in messages.items()},
        "padded_block_lengths": {k: len(v) // 64 for k, v in padded.items()},
        "cross_length_pairs": witnesses,
        "general_padding_not_prefix_free_negative_control": "passed",
        "combined_zero_and_session_salt_class": "included in one union language",
    }
    (HERE / "prefix-free-check.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    checks = []
    # Exact hand-computable boundary: Phi_9(1,1) = 8*sqrt(1/256) = 1/2.
    assert c.phi(9, 1, 1) == Fraction(1, 2)
    assert c.phi(256, 0, 123) == 0 and c.phi(192, 7, 0) == 0
    assert c.phi(8, 100, 100) == 1
    checks.append("exact Phi values, zero query cases and probability cap")
    for x in (Fraction(0), Fraction(1, 256), Fraction(2, 3), Fraction(17, 19),
              Fraction(2**160 + 1, 2**256), Fraction(3, 2**511)):
        r = c.sqrt_upper(x)
        assert r * r >= x
        if r:
            assert (r - Fraction(1, 2**c.PRECISION_BITS)) ** 2 < x
    checks.append("integer certificate of upward and minimal dyadic square-root rounding")
    assert c.f1(0, 100) == 0 and c.nmac(0, 100, 4) == 0
    assert c.nmac(1, 5, 1) == 2 * c.phi(256, 1, 6) + c.invpow(256)
    assert c.birthday(3, 8) == Fraction(3, 256)
    assert c.collision(0) == Fraction(512, 2**256)
    checks.append("finite primitive boundary cases and exact collision/birthday factors")
    with localcontext() as ctx:
        ctx.prec = 160
        for p in c.profiles():
            result = c.evaluate(p)
            reference = decimal_reference(p)
            for name, value in reference.items():
                upper = decimal(result[name])
                # Decimal itself is rounded to 160 digits; allow only its tiny
                # last-place slack while checking the rational upper enclosure.
                assert upper + Decimal(2) ** -450 >= value, (p.name, name)
                assert upper - value < Decimal(2) ** -300, (p.name, name)
            assert result["confidentiality"] == (
                result["oracle_confidentiality_envelope"] + result["external_confidentiality_envelope"])
            assert result["integrity"] == (
                result["oracle_integrity_envelope"] + result["external_integrity_envelope"])
            for value in result.values():
                b = c.guaranteed_bits(value)
                if b is not None and b >= 0:
                    assert value <= c.invpow(b)
                    assert value > c.invpow(b + 1)
    checks.append("independent 160-digit Decimal evaluation of full theorem for A/B/C")
    checks.append("confidentiality half-factor and single attribution charge via exact envelope identity")
    base = c.profiles()[0]
    for mutation in ({"kem_advantage": "0"}, {"chain_limit": 0},
                     {"compression_queries": 1}, {"private_digests_per_seal": -1}):
        try:
            c.evaluate(replace(base, **mutation))
        except ValueError:
            pass
        else:
            raise AssertionError(f"invalid profile accepted: {mutation}")
    checks.append("explicit nonzero primitive caps and complete-computation headroom validation")
    initialization_edge = replace(
        base, initialization_budget=base.primitive_query_cap - 8)
    c.evaluate(initialization_edge)
    try:
        c.evaluate(replace(
            initialization_edge,
            initialization_budget=initialization_edge.initialization_budget + 1))
    except ValueError as exc:
        assert str(exc) == "primitive envelope omits root-initialization reduction work"
    else:
        raise AssertionError("initialization reduction exceeds its declared query envelope")
    checks.append("independent initialization budget B+8: exact boundary admitted, one-query excess rejected")
    language = native_language_check()
    checks.append("15 symbolic prefix exclusions over all traffic metadata and predecessor outputs")
    checks.append("negative control rejecting a blanket prefix-free SHA-padding claim")
    report = {"status": "passed", "checks": checks,
              "symbolic_cross_length_pairs": len(language["cross_length_pairs"]),
              "scope": "arithmetic and native input-language verification; not a machine-checked cryptographic proof"}
    (HERE / "checks.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
