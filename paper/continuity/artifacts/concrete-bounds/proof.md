# A finite compression-QROM bound for the native NMAC calls

## Scope

This argument replaces the asymptotic `E_F1` and `E_NMAC` inputs only at
the classical private-call interfaces used in the native selected-message
theorem. Public compression queries remain quantum, use the same oracle in
every comparison, and include preparation and the entire continuation.
The unrestricted NMAC theorem and its published asymptotic bound remain
unchanged.

Write `N = 2^n` and let `Phi_n` be the explicit hidden-input replacement
bound of Don--Fehr--Huang, Theorem 2, already used by the manuscript. All
private functions below are accessed classically. Exact repeats retrieve
their original replies.

## 1. A finite F1 bound

For an independent private random function `f`, consider
`F1(u,v) = h(v,f(u))`. The domain of `u` may be any fixed set of public
prefix encodings; its bit length is irrelevant to the following argument.
With at most `C` classical F1 calls and `q` public h queries, define

`F_n(C,q) = min(1, C Phi_n(C,q+C))`.

Order the distinct `u` values by their first private use. In comparison
`j`, earlier families have already been replaced by independent private
tables, and later families retain locally sampled independent f values.
Presample the challenge's uniform hidden n-bit value and install it as
`f(u_j)` when the j-th new u is first used. That choice uses no value of
this unused sample. Before creation, the challenge is inactive.

The selected family is `v -> h(v,x)`. Its encodings `(v,x)` have point
probability `2^-n`; different effective v values give different points for
every x. It has at most C private calls. Every other still-real family can
be answered with one ordinary h query per call, giving at most q+C
ordinary queries in the complete reduction. DFH therefore bounds this
comparison by `Phi_n(C,q+C)`. The at most C comparisons give `F_n`.

This reduction does not test whether independently sampled f values happen
to coincide. Such a coincidence is represented by the same public h in a
real comparison and by the declared independent family table in its ideal
comparison; the other family's h calls are already ordinary queries.

## 2. Removing a private terminal label

Let a private random function W be accessed at most T times in total.
Some arguments are independent hidden labels `x_s`, indexed by classical
terminal handles s. Each x_s has no use except `W(x_s)`; a repeated s
retrieves the same label and reply. Other W arguments may be computed
adaptively using all replies and a public quantum oracle independent of
these labels. Replace the terminal replies by an independent private
table `G(s)`.

The event-probability change is at most `T^2/N`. To see this, run the ideal
experiment and leave each terminal label unused except in the coupling.
The remaining computation, including every public quantum query, is
independent of these labels. A label is fresh independent uniform when
its terminal handle first appears. Couple the real W table by assigning
`W(x_s)=G(s)` on that first use. A disagreement requires either two
terminal labels to coincide or another classical W argument to equal a
terminal label. There are at most T^2 relevant ordered pairs of calls,
each with probability at most 1/N in the ideal execution. Before the first
such equality the lazy-sampled tables and every returned value coincide.
This also covers W arguments evaluated before a terminal handle appears.

The classical restriction here concerns W, not the public oracle. There
is no quantum access to W or to a terminal label. Repeated other arguments
or labels only reduce the number of fresh comparisons.

## 3. Prefix-free NMAC

Let the allowed padded messages form a fixed prefix-free language of
nonempty sequences of b-bit blocks, each of length at most k blocks.
The padding is injective. Consider independent uniform n-bit inner and
outer NMAC keys A and D, with one outer compression block `B(z)` that
injectively encodes the n-bit inner result. For at most T private NMAC
calls and q ordinary public compression calls, put

`N_n(T,q,k) = min(1,
  2 Phi_n(T,q+kT)
  + (k-1) F_n(T,q+kT)
  + k T^2/N)`.

This is an event-probability distinguishing bound against a private
random function of the complete message.

**Outer call.** Replace `z -> h(B(z),D)` by a private random function
`W(z)`. The hidden-input encoding is injective in z and contains D
verbatim. There are at most T private calls and at most q+kT ordinary
queries, including all inner computations. The cost is
`Phi_n(T,q+kT)`.

**First inner block.** Replace `b_1 -> h(b_1,A)` by an independent
private random function `f_1(b_1)`. Its at most T calls and complete
ordinary budget are bounded by the same `T,q+kT`. The simulator knows
each returned inner state, so it computes the remaining real suffix and
the private W table. This gives the second Phi term.

**Induction on the block depth.** At depth i, the current state for a
prefix p of i blocks is `f_i(p)`, for an independent private random
function f_i. Prefix-freeness divides its allowed domain into two
disjoint, predetermined sets: terminal prefixes of exactly i blocks,
and prefixes that may be extended. The two restrictions of f_i are
independent.

For a terminal prefix p, the value `f_i(p)` has only the use
`W(f_i(p))`. It is not a continuing prefix and never feeds a compression
call. The preceding terminal-label comparison replaces these replies
with a private table of full terminal prefixes at cost at most `T^2/N`.
After this replacement those labels can be omitted altogether.

For a continuing prefix p and next block v, the next state is exactly
`h(v,f_i(p))`. The classical F1 comparison replaces it by a new private
function `f_{i+1}(p,v)`. At most T calls are needed. All remaining real
suffix work is bounded by kT ordinary queries, and the independent
terminal and W tables require none. Thus each of the k-1 depth changes
costs at most `F_n(T,q+kT)`.

At depth k every remaining prefix is terminal. The final terminal-label
comparison completes the replacement. Independent terminal tables at
different depths together form exactly one private random function on
the complete prefix-free padded language. Injectivity then identifies it
with a private random function on messages. Summing gives N_n.

The reduction never conditions on numerical inequality of different
inner states, PRKs or keys. All other real computations use the same h
and are counted in q. In particular, the argument does not assume that
two logically separate key handles have different byte values.

## 4. The native allowed languages

The consumed-key-pad SHA-256 offset changes the final encoded length,
but not the number `ceil((message_bytes+9)/64)` of remaining inner
blocks. The outer 32-byte digest always takes one block. Thus the
manuscript's `ell` is k+1.

* Root row: every successor contribution has 32 bytes, so k=1.
* Root initialization: its single Expand input has 98 bytes, so k=2.
* Chain row: the two inputs have 57 and 89 bytes; both pad to two blocks,
  so k=2. Constant-width index encoding preserves those lengths for all
  admitted indices.
* Combined confirmation/traffic row: confirmation inputs have 59, 61 or
  63 bytes and pad to two blocks. The first traffic input has 156 bytes
  and pads to three blocks. Each later traffic input has 188 bytes and
  pads to four blocks. Hence k=4.

For the last row the allowed language includes every complete traffic
information string, every preceding 32-byte output block, and all three
confirmation roles. It remains prefix-free, not merely in one measured
trace. With zero-based byte positions, the fixed 40-byte domain is
`D = Q-PERIAPT-CONTINUITY-REKEY-CANDIDATE/v1/`. Its bytes satisfy
`D[0]='Q'` and `D[32]='D'`.

* A confirmation and a first traffic message differ at byte 40: the
  confirmation label starts with `r` or `f`, and `epoch-traffic` with `e`.
* A confirmation or first traffic message begins with D. A later traffic
  message begins with an arbitrary 32-byte previous output followed by D.
  At byte 32 the former has `D` and the latter has `Q`, regardless of the
  previous output and traffic metadata.
* Equal padded block lengths admit no strict prefix relation.

These facts exclude every cross-length prefix pair. They hold even when
the zero-salt and session-salt classes coincide, so the *union* of all
confirmation and traffic messages under a selected PRK is covered.

## 5. Explicit SHA3 collision input

Chung--Fehr--Huang--Liao, EUROCRYPT 2021, full author version Theorem 5.29
(p.21), bounds success of a q-query collision finder for an M-element
random-oracle range by

`[2e(q+1) sqrt(10(q+1)/M) + sqrt(2/M)]^2`.

For M=2^256 this is at most `512(q+1)^3 2^-256`: use q+1>=1,
e<3, sqrt(10)<13/4 and sqrt(2)<3/2, so the coefficient is below
`(6*13/4+3/2)^2 = 441 < 512`. Cap the result at one. The query budget
is the complete collision finder, including its honest evaluations and
witness work, as in the manuscript.

## 6. What becomes numerical

Use F_256 for every F1 term and N_256(T,q,ell-1) for every native NMAC
term in root initialization, joint continuation and the finite-chain sum.
Together with the explicit collision bound this removes every hidden
asymptotic constant from the native theorem's ideal-oracle accounting.
Ordinary ML-KEM IND-CCA, ML-DSA EUF and ordered one-key AEAD advantages
remain ordinary computational-security inputs. Their values, and the
two separate correctness probabilities, are recorded explicitly in each
numerical profile; they are never inferred from a NIST category or set
to zero. A numerical implication from declared caps is distinguished from
an independently established cap for an implemented primitive.
