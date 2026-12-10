# Finite native selected-message bounds

This artifact completes finite, explicit-constant evaluation of the
ideal-oracle terms in the live-core native selected-message theorem.
It specializes the NMAC call language used by root initialization,
the joint root, confirmation/traffic expansion, and the finite chain.
Public compression queries remain quantum. All private calls remain
classical, as required by the manuscript's interfaces.

## Result and interpretation

The new finite bounds are

```
F_n(C,q) = min(1, C Phi_n(C,q+C))

N_n(T,q,k) = min(1,
  2 Phi_n(T,q+kT) + (k-1) F_n(T,q+kT) + k T^2 2^-n)

chi_H(q) <= min(1, 512 (q+1)^3 2^-256).
```

`N_n` applies to fixed prefix-free padded languages, with at most k inner
blocks and one injective outer block. The source-derived check proves this
property for the complete native message-language union, including when
the zero-salt and session-salt PRKs have the same class. It does not claim
that arbitrary SHA-256 padding is prefix-free.

The three profiles declare nonzero ordinary ML-KEM, ML-DSA and ordered
one-key AEAD advantage caps of `2^-64`; shared-key correctness and
message-recovery failure each have cap `2^-128`. These are **conditional
inputs**, not proven or measured security levels of the concrete primitives.
All resource caps, including total decapsulation/decryption calls and
application lengths, appear in each `profile_*.json`.
The AEAD plaintext cap is 16,384 bytes; decryption ciphertexts may include
the additional 16-byte authentication tag. The 4,096-byte associated-data
cap covers the complete AEAD input, including its native header and domain
encoding. In the pinned source that input is at most 1,166 bytes.

Under those inputs the evaluated bounds are:

| Profile | Confidentiality advantage | Integrity probability | Safe power-of-two upper bound for both |
|---|---:|---:|---:|
| A | `< 2.929e-18` | `< 2.983e-18` | `2^-58` |
| B | `< 2.895e-12` | `< 2.895e-12` | `2^-38` |
| C | `< 3.035e-6` | `< 3.035e-6` | `2^-18` |

The record replacement amplified by fresh-seal and candidate counts is
the dominant oracle term at these horizons. The results include every
internal cap in the theorem and also expose separate additive oracle and
external-input envelopes. The latter permit different ordinary primitive
caps to be substituted without conflating them with the proved oracle
costs.

Holding lifetime counts fixed, the same nonzero input caps yield both
results at most `2^-32` through common `Q=2^50` for A and `Q=2^38` for B.
The chain headroom for C requires `Q>=2^28`; none of its feasible tested
powers meets `2^-32`. C is still nontrivial for confidentiality through
`Q=2^57` and for integrity through `Q=2^58`. The next powers reach the
respective trivial caps. A and B remain nontrivial through the largest
tested `Q=2^62`. In this sweep the same *numerical* primitive caps are
required at each newly declared full resource envelope.

## Reproduction

From any working directory, run the two scripts by absolute path, or from
the repository root run:

```sh
python3 paper/continuity/artifacts/concrete-bounds/concrete_bounds.py
python3 paper/continuity/artifacts/concrete-bounds/check_bounds.py
```

To evaluate an explicit custom profile:

```sh
python3 paper/continuity/artifacts/concrete-bounds/concrete_bounds.py \
  --profile-json paper/continuity/artifacts/concrete-bounds/profile_A.json
```

The main calculation uses exact rational arithmetic. Every square root is
the smallest upward dyadic approximation with 384 fractional bits; an
integer-square comparison certifies its direction. The independent check
uses 160-digit decimal square roots and substitutes the main theorem
directly, with separate validation of the outer confidentiality factor
and the single attribution charge. No third-party Python library is needed.

The input validator requires every external advantage/failure cap to be
explicit and positive; it rejects zero-cap examples, missing chain/record
headroom and a primitive query envelope that omits the reduction work.
The headroom checks are necessary consistency checks. An admitted complete
execution must still fit every declared cap, including its other work.
For a custom profile, the initialization budget is checked separately:
its largest nested query budget is `B+8`, even when `B` differs from the
other compression budgets. The verification includes the exact admissible
boundary and rejects a one-query excess.

## Files

- `proof.md`: full finite-compression derivation and native-language proof.
- `../../concrete-bounds.tex`: manuscript appendix with proof, resources,
  numerical implications and useful ranges.
- `main-summary.tex`: short main-text summary and three-row result table.
- `concrete_bounds.py`: exact-rational evaluator and output generator.
- `check_bounds.py`: independent arithmetic and symbolic wildcard checks.
- `profile_A.json`, `profile_B.json`, `profile_C.json`: complete inputs.
- `results.json`, `results.csv`: all terms and resource-range results.
- `numerical-table.tex`: generated upward-rounded appendix table.
- `prefix-free-check.json`: 15 fixed-byte witnesses and source hash.
- `checks.json`: completed verification record.
- `references-additions.bib`: new primary collision-bound reference.
- `primary-sources.json`: source roles, locations and applicability.
- `independent-review.md`, `independent-review.json`: separate internal proof
  review and its exact scope; this is not external peer review.
- `verification-20261202.md`, `verification-20261202.json`: recovered-source
  proof/substitution review, actual reproduction results, and the corrected
  custom initialization-budget boundary.
- `layout-check.json`: independent rendered inspection of the appendix and
  the short main-text summary.
- `artifact-manifest.json`: SHA-256 identities for the calculation, proof,
  inputs and generated results.

The general report-row NMAC bound is outside this numerical instance.
The live-core record cost used here has no report-row term, and its charged
projection residual is zero under the theorem's stated interface. No
unrestricted NMAC theorem has been rewritten, and no existing theorem
hypothesis or source/candidate coefficient has been changed.
