#!/usr/bin/env python3
"""Reproduce the finite native selected-message bounds using exact rationals.

Square roots are rounded *up* to a dyadic grid of 384 fractional bits.
Every subsequent probability operation is exact. No asymptotic constant
or cryptographic advantage is supplied by a hidden default.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from dataclasses import asdict, dataclass, replace
from decimal import Decimal, localcontext
from fractions import Fraction as F
from math import isqrt
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PRECISION_BITS = 384
ONE = F(1)
HALF = F(1, 2)


def invpow(bits: int) -> F:
    return F(1, 1 << bits)


def sqrt_upper(x: F, bits: int = PRECISION_BITS) -> F:
    """Smallest r/2**bits with (r/2**bits)**2 >= x, proved by integers."""
    if x < 0:
        raise ValueError("negative radicand")
    scaled_numerator = x.numerator << (2 * bits)
    r = isqrt(scaled_numerator // x.denominator)
    if r * r * x.denominator < scaled_numerator:
        r += 1
    return F(r, 1 << bits)


def cap(x: F, maximum: F = ONE) -> F:
    return min(maximum, x)


def phi(n: int, d: int, q: int) -> F:
    if min(n, d, q) < 0:
        raise ValueError("negative input")
    return cap(4 * sqrt_upper(F(2 * d * d * q, 1 << n))
               + 4 * sqrt_upper(F(2 * q * q * d, 1 << n)))


def f1(c: int, q: int, n: int = 256) -> F:
    return cap(c * phi(n, c, q + c))


def nmac(t: int, q: int, k: int, n: int = 256) -> F:
    if k < 1 or t < 0 or q < 0:
        raise ValueError("invalid NMAC budget")
    return cap(2 * phi(n, t, q + k * t)
               + (k - 1) * f1(t, q + k * t, n)
               + F(k * t * t, 1 << n))


def collision(q: int, n: int = 256) -> F:
    return cap(F(512 * (q + 1) ** 3, 1 << n))


def birthday(count: int, n: int) -> F:
    return cap(F(count * (count - 1), 2 * (1 << n)))


def hrow(t: int, q: int, k: int) -> F:
    return cap(phi(256, 2, q + (k + 1) * t) + nmac(t, q, k))


def hcol(q: int) -> F:
    return cap(phi(256, 3, q + 3) + f1(1, q + 2))


def hjoint(c: int, t: int, q: int, k: int) -> F:
    return cap(phi(256, c + 2, q + 3 * c + (k + 1) * t)
               + nmac(t, q + 3 * c, k) + f1(c, q + 2 * c))


def initialization(b: int) -> F:
    return cap(phi(256, 3, b + 8) + f1(1, b + 7)
               + phi(256, 2, b + 5) + nmac(1, b + 2, 2))


@dataclass(frozen=True)
class Profile:
    name: str
    candidates: int
    signing_families: int
    seals_per_candidate: int
    private_digests_per_seal: int
    contextbound_private: int
    traffic_entries: int
    successor_contributions: int
    chain_limit: int
    sha3_queries: int
    compression_queries: int
    initialization_budget: int
    signing_pairs: int
    remaining_xof_reservation: int
    remaining_xof_ordinary: int
    prechallenge_decap: int
    total_kem_decapsulation_queries: int
    aead_decryption_queries: int
    aead_max_plaintext_bytes: int
    aead_max_aad_bytes: int
    primitive_query_cap: int
    primitive_operation_cap: int
    kem_advantage: str
    signature_advantage: str
    aead_guessing_advantage: str
    aead_integrity_probability: str
    shared_key_failure: str
    message_recovery_failure: str
    assumption_status: str

    def validate(self) -> None:
        for field, value in asdict(self).items():
            if isinstance(value, int) and value < 0:
                raise ValueError(f"negative {field}")
        if not 1 <= self.chain_limit <= (1 << 64) - 1:
            raise ValueError("chain limit outside native counter domain")
        if min(self.candidates, self.signing_families,
               self.traffic_entries, self.seals_per_candidate) < 1:
            raise ValueError("empty nontrivial profile")
        # Necessary headroom check, not an assertion that these are all calls.
        # A native chain step performs one 4-call Extract and two 5-call Expands.
        if self.compression_queries < 14 * self.chain_limit:
            raise ValueError("whole-comparison compression cap below chain work")
        if self.sha3_queries < self.private_digests_per_seal * self.seals_per_candidate:
            raise ValueError("whole SHA3 cap below the declared record workload")
        for field in ("kem_advantage", "signature_advantage",
                      "aead_guessing_advantage", "aead_integrity_probability",
                      "shared_key_failure", "message_recovery_failure"):
            if not 0 < F(getattr(self, field)) <= 1:
                raise ValueError(f"{field} must be an explicit nonzero cap")
        if F(self.aead_guessing_advantage) > HALF:
            raise ValueError("guessing advantage exceeds 1/2")
        if self.prechallenge_decap > self.total_kem_decapsulation_queries:
            raise ValueError("prechallenge requests exceed total decapsulation cap")
        if max(self.sha3_queries, self.compression_queries,
               self.initialization_budget, self.remaining_xof_reservation,
               self.remaining_xof_ordinary) > self.primitive_query_cap:
            raise ValueError("comparison cap exceeds primitive envelope")
        if self.primitive_query_cap > self.primitive_operation_cap:
            raise ValueError("query envelope exceeds total operation envelope")
        extra = max(5 * (3 + 4 * self.traffic_entries),
                    6 + 2 * self.successor_contributions, 8)
        if self.compression_queries + extra > self.primitive_query_cap:
            raise ValueError("primitive envelope omits reduction compression work")
        # Custom profiles may give initialization its own complete budget B.
        # Its largest nested ordinary-query budget is B+8, independently of
        # the q_R/q_0/q_1/q_s/q_M cap checked above.
        if self.initialization_budget + 8 > self.primitive_query_cap:
            raise ValueError("primitive envelope omits root-initialization reduction work")


def profiles() -> list[Profile]:
    def make(name: str, j: int, u: int, seals: int, dcb: int, m: int,
             t: int, chain: int, query: int, signing: int, pre: int) -> Profile:
        q = 1 << query
        return Profile(
            name=name, candidates=1 << j, signing_families=1 << u,
            seals_per_candidate=1 << seals, private_digests_per_seal=81,
            contextbound_private=1 << dcb, traffic_entries=1 << m,
            successor_contributions=1 << t, chain_limit=1 << chain,
            sha3_queries=q, compression_queries=q, initialization_budget=q,
            signing_pairs=1 << signing, remaining_xof_reservation=q,
            remaining_xof_ordinary=q, prechallenge_decap=1 << pre,
            total_kem_decapsulation_queries=1 << 20,
            aead_decryption_queries=1 << 20,
            aead_max_plaintext_bytes=1 << 14, aead_max_aad_bytes=1 << 12,
            # Covers the additive q+kT charges in the derived games.
            primitive_query_cap=2 * q, primitive_operation_cap=1 << 64,
            kem_advantage=str(invpow(64)), signature_advantage=str(invpow(64)),
            aead_guessing_advantage=str(invpow(64)),
            aead_integrity_probability=str(invpow(64)),
            shared_key_failure=str(invpow(128)),
            message_recovery_failure=str(invpow(128)),
            assumption_status=(
                "Declared nonzero caps for the complete ordinary primitive games; "
                "conditional inputs, not estimates or consequences of NIST categories."),
        )
    return [
        make("A", 0, 1, 8, 4, 5, 5, 12, 24, 12, 12),
        make("B", 8, 8, 12, 8, 8, 8, 20, 32, 16, 16),
        make("C", 16, 12, 16, 12, 12, 12, 24, 40, 20, 20),
    ]


def evaluate(p: Profile) -> dict[str, F]:
    p.validate()
    kem = F(p.kem_advantage)
    sig = F(p.signature_advantage)
    aead = F(p.aead_guessing_advantage)
    integrity = F(p.aead_integrity_probability)
    delta = F(p.shared_key_failure)
    mr = F(p.message_recovery_failure)
    record = cap(p.seals_per_candidate * phi(
        192, p.private_digests_per_seal, p.sha3_queries)
        + birthday(p.seals_per_candidate, 192))
    cb = phi(256, p.contextbound_private, p.sha3_queries)
    init = initialization(p.initialization_budget)
    joint = hjoint(2, p.successor_contributions, p.compression_queries, 1)
    row0 = hrow(3 + 4 * p.traffic_entries, p.compression_queries, 4)
    row1 = hrow(4 * p.traffic_entries, p.compression_queries, 4)
    traffic = cap(joint + row0 + row1)
    step = hcol(p.compression_queries) + hrow(2, p.compression_queries, 2)
    prefix = cap(traffic + p.chain_limit * step)
    continuation_conf = cap(2 * cb + 2 * init + 2 * prefix + 2 * aead)
    continuation_int = cap(cb + init + prefix + integrity)
    pre = cap(F(p.prechallenge_decap, 1 << 256) + mr)
    component = cap(kem + pre)
    sig_oracle = (birthday(p.signing_pairs, 256)
                  + cap(F(2 * p.remaining_xof_reservation, 1 << 128))
                  + cap(F(2 * p.remaining_xof_ordinary, 1 << 128)))
    signature = cap(p.signing_families * (sig + sig_oracle))
    chi = collision(p.sha3_queries)
    attribution = cap(signature + chi)
    conf = cap((attribution + p.candidates * (
        2 * record + 2 * component + 2 * delta + continuation_conf)) / 2, HALF)
    integ = cap(attribution + p.candidates * cap(
        record + component + delta + continuation_int))
    # This uncapped additive envelope exposes external-input sensitivity.
    # It is an upper bound even when an internal theorem cap is active.
    oracle_attr = p.signing_families * sig_oracle + chi
    oracle_candidate = (record + F(p.prechallenge_decap, 1 << 256)
                        + cb + init + prefix)
    oracle_conf = oracle_attr / 2 + p.candidates * oracle_candidate
    oracle_int = oracle_attr + p.candidates * oracle_candidate
    external_conf = (p.signing_families * sig / 2
                     + p.candidates * (kem + mr + delta + aead))
    external_int = (p.signing_families * sig
                    + p.candidates * (kem + mr + delta + integrity))
    return {
        "record": record, "contextbound": cb, "initialization": init,
        "joint_root": joint, "first_prk_row": row0, "second_prk_row": row1,
        "traffic": traffic, "one_step": step, "prefix": prefix,
        "prechallenge": pre, "component": component, "signature_oracle": sig_oracle,
        "signature": signature, "collision": chi, "attribution": attribution,
        "continuation_confidentiality": continuation_conf,
        "continuation_integrity": continuation_int,
        "oracle_confidentiality_envelope": oracle_conf,
        "oracle_integrity_envelope": oracle_int,
        "external_confidentiality_envelope": external_conf,
        "external_integrity_envelope": external_int,
        "confidentiality": conf, "integrity": integ,
    }


def guaranteed_bits(x: F) -> int | None:
    """Largest integer b for which x <= 2**(-b), without floating point."""
    if x == 0:
        return None
    b = x.denominator.bit_length() - x.numerator.bit_length()
    while x > (F(1, 1 << b) if b >= 0 else F(1 << (-b))):
        b -= 1
    while x <= (F(1, 1 << (b + 1)) if b + 1 >= 0 else F(1 << (-b - 1))):
        b += 1
    return b


def decimal_string(x: F, digits: int = 100) -> str:
    with localcontext() as ctx:
        ctx.prec = digits
        # Reporting only; all comparisons and certificate bits are rational.
        return str(Decimal(x.numerator) / Decimal(x.denominator))


def probability_record(x: F) -> dict[str, str | int | None]:
    return {"numerator": str(x.numerator), "denominator": str(x.denominator),
            "decimal": decimal_string(x), "guaranteed_bits": guaranteed_bits(x)}


def sweep(p: Profile) -> dict[str, int | None]:
    """Hold lifetime and nonzero primitive inputs fixed; vary full query caps."""
    feasible: list[tuple[int, dict[str, F]]] = []
    for exponent in range(0, 63):
        q = 1 << exponent
        trial = replace(p, sha3_queries=q, compression_queries=q,
                        initialization_budget=q, remaining_xof_reservation=q,
                        remaining_xof_ordinary=q, primitive_query_cap=2 * q)
        try:
            result = evaluate(trial)
        except ValueError:
            continue
        feasible.append((exponent, result))
    def last(predicate):
        xs = [e for e, r in feasible if predicate(r)]
        return max(xs) if xs else None
    return {
        "lowest_headroom_feasible_query_exponent": feasible[0][0],
        "largest_tested_query_exponent": feasible[-1][0],
        "largest_nontrivial_confidentiality_exponent": last(lambda r: r["confidentiality"] < HALF),
        "largest_nontrivial_integrity_exponent": last(lambda r: r["integrity"] < ONE),
        "largest_both_at_most_2^-32_exponent": last(
            lambda r: max(r["confidentiality"], r["integrity"]) <= invpow(32)),
    }


def write_outputs() -> None:
    instances = []
    csv_rows = []
    latex_rows = []
    for p in profiles():
        (ROOT / f"profile_{p.name}.json").write_text(json.dumps(asdict(p), indent=2) + "\n")
        r = evaluate(p)
        ranges = sweep(p)
        instances.append({"profile": asdict(p),
                          "terms": {k: probability_record(v) for k, v in r.items()},
                          "query_sweep": ranges})
        row = {"profile": p.name,
               "J": p.candidates, "U": p.signing_families,
               "seals": p.seals_per_candidate, "L": p.chain_limit,
               "Q": p.sha3_queries}
        for term in ("record", "prefix", "collision", "attribution",
                     "oracle_confidentiality_envelope", "oracle_integrity_envelope",
                     "external_confidentiality_envelope", "external_integrity_envelope",
                     "confidentiality", "integrity"):
            row[term] = decimal_string(r[term], 24)
            row[term + "_certified_bits"] = guaranteed_bits(r[term])
        row.update(ranges)
        csv_rows.append(row)
        latex_rows.append(
            f"{p.name} & "
            f"$2^{{-{guaranteed_bits(r['oracle_integrity_envelope'])}}}$ & "
            f"$2^{{-{guaranteed_bits(r['confidentiality'])}}}$ & "
            f"$2^{{-{guaranteed_bits(r['integrity'])}}}$ " + r"\\")
    data = {
        "schema": "q-periapt-concrete-bounds-v1",
        "arithmetic": {"type": "exact rational", "sqrt_rounding": "upward dyadic",
                       "fractional_bits": PRECISION_BITS},
        "theorem": "native-online-message",
        "primitive_specialization": "prefix-free private-classical NMAC; public compression QROM",
        "instances": instances,
    }
    (ROOT / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    with (ROOT / "results.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(csv_rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(csv_rows)
    (ROOT / "numerical-table.tex").write_text(
        "% Generated by concrete_bounds.py; every entry is an upward bound.\n"
        + "\\begin{tabular}{@{}lccc@{}}\n\\toprule\n"
        + "Profile & $K_I$ & Confidentiality advantage & Integrity probability\\\\\n"
        + "\\midrule\n" + "\n".join(latex_rows)
        + "\n\\bottomrule\n\\end{tabular}\n")
    for row in csv_rows:
        print(json.dumps({k: row[k] for k in (
            "profile", "confidentiality", "integrity",
            "confidentiality_certified_bits", "integrity_certified_bits",
            "largest_both_at_most_2^-32_exponent",
            "largest_nontrivial_integrity_exponent")}))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile-json", type=Path,
                        help="evaluate an explicitly specified Profile object")
    args = parser.parse_args()
    if args.profile_json:
        p = Profile(**json.loads(args.profile_json.read_text()))
        print(json.dumps({k: probability_record(v) for k, v in evaluate(p).items()}, indent=2))
    else:
        write_outputs()


if __name__ == "__main__":
    main()
