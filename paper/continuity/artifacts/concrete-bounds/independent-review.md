# Internal independent review of the finite compression bounds

This is a separate internal model and proof review, not external peer review.
The reviewer worked on the symbolic-query completion and did not author the
finite-bound construction or its arithmetic evaluator.

## Result

No blocking defect was found in the finite F1 reduction, terminal-label
coupling, prefix-free NMAC induction, or application to the native joint
message languages. The formulas and budget substitutions in
`concrete-bounds.tex` agree with `proof.md` on the points examined below.
The conclusion retains the stated classical-private-interface restriction,
fixed prefix-free language, common public quantum oracle, and complete-query
accounting. It does not establish numerical advantage caps for ML-KEM,
ML-DSA, or AEAD; those remain the explicitly declared inputs in the numerical
implication.

## Checks

1. **DFH hypotheses for F1.** Selecting the j-th newly encountered `u` does
   not inspect the unused uniform challenge `x`. Installing that sample at
   first allocation therefore preserves its independence from the selection
   history. The encoding `(v,x)` has point probability at most `2^-n`, and
   distinct effective `v` values are different inputs for every `x`. Earlier
   replaced families are independent tables; other real families are computed
   through the same public `h`, with at most `C` additional ordinary queries.
   Accidental equality of independently sampled family values is retained in
   this simulation, not excluded by an uncharged bad event. These conditions
   match the DFH theorem interface stated in `primitive-inputs.tex`.

2. **Private W versus quantum h.** In the terminal-label ideal experiment,
   each terminal `x_s` is unused except by the coupling. The remaining public
   quantum computation and adaptive classical W arguments are consequently
   independent of those labels. Public quantum access to `h` does not provide
   quantum access to W or to a terminal label. The `T^2/N` union bound is taken
   in this ideal execution, covering arguments both before and after a
   terminal handle appears; it need not assert that a collision probability
   remains exactly `1/N` after conditioning on every preceding noncollision.
   Coupling failure is sufficient for disagreement. Counting some harmless
   equalities only makes this upper bound looser.

3. **Depth induction.** A fixed prefix-free padded language partitions
   `f_i`'s input domain into predetermined terminal and continuing prefixes.
   Its two restrictions are independent. A terminal label cannot later feed
   a continuing compression call, which is the necessary condition for
   removing it with the private-table coupling. Continuing states have the
   F1 form `h(v,f_i(p))`. Exact repeats preserve table consistency. The k
   terminal comparisons and k-1 depth changes give the displayed coefficient
   structure in `N_n`.

4. **The actual joint language.** The argument addresses the union of all
   confirmation roles and all first/later traffic inputs under one protected
   PRK class, including arbitrary traffic metadata and arbitrary 32-byte
   predecessor output. Confirmation versus first traffic differs at byte 40
   (`r`/`f` versus `e`). An input beginning with D versus a later input
   beginning with 32 arbitrary bytes followed by D differs at byte 32
   (`D[32]='D'` versus `D[0]='Q'`), regardless of those arbitrary bytes.
   Equal padded block lengths cannot have a strict prefix relation.
   Consequently the argument also covers coincident zero/session-salt PRK
   classes; it does not assume distinct numerical key values. The root,
   initialization and chain languages have fixed padded lengths and the
   displayed k values 1, 2 and 2.

5. **Query accounting.** The outer and first-inner replacements each fit
   `Phi_n(T,q+kT)`. At a depth replacement the ordinary suffix budget is
   bounded by `q+kT`, and `F_n` then adds the at-most-T other-family calls
   internally. Thus its effective Phi query budget is at most `q+(k+1)T`.
   No private W/table query is incorrectly counted as free public h work;
   those tables are independent ideal objects and require no h query.
   The native `ell=k+1` convention includes the outer block. The manuscript's
   headroom expressions cover the maximum nested additions: `5(3+4M)` for
   the k=4 joint row, `6+2t_+` for the root comparison, and 8 for the other
   displayed comparisons. These observations concern the symbolic budgets;
   this review did not rerun the separate arithmetic tests.

## Scope of the review

The review read `proof.md`, `concrete-bounds.tex`, the cited DFH interface in
`primitive-inputs.tex`, and the row/column and native-language definitions in
`joint-primitive-bounds.tex` and `joint-continuation.tex`. It checked the new
reduction and the manuscript's matching formulas and resource-envelope
interpretation. It did not independently reproduce the published DFH or CFHL
proofs, rerun the arithmetic evaluator, or certify the assumed ordinary
primitive advantages.

The author was asked to keep the complete preparation-and-continuation budget
condition explicit in the final lemma statement; the proof and numerical
profile prose already use that condition. No change to the finite formulas
or coefficients was requested.
