# Finite-bound verification after source recovery

Reviewed baseline: `47d74f7f557d3302bc24eea75d3cd50d1624dc9a`, 2 December 2026.
This review independently checked the finite-bound argument, its substitution
in the native message theorem, and the arithmetic after recovering the pinned
source. Its machine-readable companion records the examined file identities,
executed commands, numerical results and corrected input-validation case.

## Conclusion

The finite native selected-message bound has explicit ideal-oracle constants
under its stated classical private-call and fixed prefix-free language
conditions. The F1 family comparison, private terminal-label coupling and
NMAC depth induction supply the displayed formulas. Their use in root
initialization, the joint root, both confirmation/traffic rows and the chain
prefix agrees with the main theorem's interfaces and coefficients.

Reproduction gives the following upper bounds before rounding to powers of
two. The shown decimal values are rounded upward.

| Profile | Confidentiality advantage | Integrity probability | Common upward power-of-two bound |
|---|---:|---:|---:|
| A | 2.929e-18 | 2.983e-18 | 2^-58 |
| B | 2.895e-12 | 2.895e-12 | 2^-38 |
| C | 3.035e-6 | 3.035e-6 | 2^-18 |

These are implications from the declared, nonzero ordinary-primitive caps:
2^-64 for the three KEM tests, single-user signature experiment and ordered
one-key AEAD terms; 2^-128 separately for shared-key and message-recovery
failure. Each cap applies at the specified complete resources. Establishing
those caps for the implemented primitives is a different claim and is not a
result of this calculation.

The explicit-bound derivation and these conditional numerical instances can
be closed in their stated scope. No additional experimental baseline is
needed to validate this arithmetic. The finite proof, theorem coefficients
and numerical values required no correction in this review.

## Proof and substitution checks

The F1 comparison installs the independent challenge at the selected family's
first use. It preserves repeats and counts other real families through the
same public oracle. Its hidden-input encoding meets both the point-probability
and all-secret freshness conditions in Don--Fehr--Huang, Theorem 2. That
theorem's displayed constants were checked directly in the primary paper:
<https://arxiv.org/pdf/2206.08132>.

For the terminal-label comparison, labels are unused in the ideal execution
except by the coupling, so adaptive classical W arguments remain independent
of them. The bound is an unconditional union bound in that ideal execution;
it does not assume independence after conditioning on earlier noncollisions.
Prefix-freeness separates terminal and continuing domains, allowing k such
comparisons and k-1 F1 depth changes. Public quantum access to h remains in
the full query budget throughout.

Chung--Fehr--Huang--Liao, full author version Theorem 5.29 on printed page 21,
gives the quoted collision expression at parallel width one. The elementary
coefficient estimate 441 < 512 is valid for every q >= 0. The source was
checked directly at <https://ir.cwi.nl/pub/31044/31044.pdf>.

The numerical substitutions were compared with `main-security-result.tex`,
`joint-primitive-bounds.tex`, `joint-continuation.tex`,
`chain-prefix-continuation.tex`, `live-core-instantiation.tex`, and
`reservation-signature-bridge.tex`. The outer confidentiality half-factor,
single attribution charge, candidate and signing-family factors, internal
probability caps, distinct prechallenge and correctness costs, and the
index-wise chain sum agree. Initialization uses ell=3, the root row ell=2,
confirmation/traffic ell=5, and chain rows ell=3; the finite NMAC argument uses
k=ell-1 in each case.

The pinned native source was also read at the actual derivation sites.
The 40-byte rekey domain, confirmation labels, 155-byte traffic information
string and 56-byte chain information string match the proof. The existing
symbolic wildcard check confirms all 15 cross-length exclusions, including
arbitrary traffic metadata and preceding output blocks. Its negative control
correctly rejects a blanket prefix-free claim for unrestricted SHA padding.

## Corrected custom-profile validation

The original validator checked `compression_queries + extra` against the
primitive query cap, but a custom profile can supply a different initialization
budget B. An A-derived input with B=33,554,432 and
`primitive_query_cap=33,554,432` was accepted although the initialization
comparison requires B+8=33,554,440 ordinary queries.

The validator now checks B+8 independently. The verification admits the exact
boundary B=cap-8 and rejects B=cap-7. This correction does not affect A, B or C,
whose original budgets already include this headroom. Re-running the evaluator
left `results.json`, `results.csv`, and `numerical-table.tex` byte-identical to
the recovered baseline.

## Clarified AEAD resource lengths

The appendix now explicitly distinguishes the 16,384-byte plaintext limit
from the 16,400-byte decryption-ciphertext limit, which includes the 16-byte
tag. Its 4,096-byte associated-data budget refers to the complete AEAD input.
The pinned native input has at most 1,024 application bytes plus 142 encoding
bytes: the 43-byte message domain, four-byte `aead` label, 93-byte header and
two-byte application-length field. Thus its 1,166-byte maximum fits the
declared complete associated-data budget. The arithmetic inputs are unchanged.

## Executed verification

From the repository root:

```sh
python3 paper/continuity/artifacts/concrete-bounds/concrete_bounds.py
python3 paper/continuity/artifacts/concrete-bounds/check_bounds.py
```

Both commands exited successfully. The independent checker uses 160-digit
Decimal arithmetic, checks the exact upward dyadic square-root enclosure,
and verifies the confidentiality/attribution envelope identities. The query
sweep reproduces the 2^-32 thresholds Q=2^50 for A and Q=2^38 for B. No feasible
tested C profile meets that threshold; C remains nontrivial through Q=2^57
for confidentiality and Q=2^58 for integrity. The result requires the same
numerical primitive caps at every newly declared resource envelope.

This is an internal mathematical and computational verification. The existing
proof is not a machine-checked cryptographic proof, and the review does not
claim external peer review or certify the assumed ordinary-primitive caps.
