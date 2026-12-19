# Compact SDK arithmetic and checked release dataflow

Run from a clean checkout on Ubuntu x86-64 or AArch64 with Rust 1.98.1,
Cargo, a C compiler, binutils and Valgrind including its client headers.
Use a disposable checkout. The script temporarily extends the SDK module
and adds an example in order to call the private Compact implementation.

```sh
export RUNNER_TEMP="$(mktemp -d)"
export GITHUB_SHA="$(git rev-parse HEAD)"
bash research/mlkem-forward-ntt/peer-sdk/compact-dataflow/check-sdk.sh
```

The fixture marks all 32 bytes of each synthetic scalar undefined just
before the Compact call. It requires dataflow to the result before
releasing that output to the comparison against the Montgomery ladder.
The 1,024 comparisons cover 64 public points and 16 input patterns per point.
The negative control must exit 99 with exactly one client-check error.
The probe must exit zero with no suppressions and a clean Memcheck summary.
Inspect `$RUNNER_TEMP/compact` for the two logs, status, input hashes,
compiler identity and binary hash, including on a failed probe.

The SDK uses a private radix-51 kernel for Compact. It takes the validated
public point from dalek and recovers its coordinates by compressing two
points in a batch. Translation by the order-four point (r,0) exposes rx
in the second y-coordinate. The sign and curve equation are checked before
installing the table. During setup the right operand has projective Niels
coordinates Y-X, Y+X, 2Z and 2dT. The table temporarily stores X, Y
and 2Z alongside a separate 5,120-byte array of prefix products.
One batch inversion gives x/2 and y/2. Their difference and sum form
the first two fields, and 4d times their product gives dxy. Only the
first two fields may be loose. Their next arithmetic use is multiplication.
The neutral entry is (1/2, 1/2, 0). Each of the 64 signed digits requires
one full eight-entry scan and seven field multiplications. Negation swaps the
first two fields and negates the last. Dalek remains locked for the public
lift, Full and ordinary calls. No dependency override is used.

The source-bound width model checks the tight and loose limb bounds by
induction through each multiplication and square. It also checks the
canonical encoding bound, field constants and inversion exponent. It is
a hand-written arithmetic model. The compiled probe covers scalar flow
through multiplication and conversion to Montgomery u. The independent
integer ladder checks all shared results and ephemeral public keys.
The 128 zero-result rejections with unchanged outputs and 768 SDK round
trips are functional checks. Hardware timing, the complete SDK call and
a packaged application binary are outside the probe.

## Historical dalek controls

Use the original SDK checkout at c422bfb0 for the source checks below.
The earlier arithmetic model describes the old implementation only.

The source check takes a checkout and the exact curve25519-dalek 5.1.0
crate archive. It verifies the SDK file, Cargo checksum and five source
digests before using inclusive unsigned bounds. A changed input requires
review. For an arithmetic-only run use the explicit `--model-only` option.

```sh
p=research/mlkem-forward-ntt/peer-sdk/compact-dataflow
python3 -ISB "$p/bounds.py" . /path/to/curve25519-dalek-5.1.0.crate
python3 -ISB "$p/audit_sites.py" /path/to/artifacts
```

The second command expects 17115808579.zip and 17114548145.zip from
[the checked run](https://github.com/billlza/q-periapt/actions/runs/50051609388).
It reads the pinned ELF files and Memcheck logs with GNU binutils on
x86-64 Linux. For each reported site it follows the immediate panic
edge and decodes the Rust caller location using the load segments and
relative relocations. The 148 sites per build cover the same 40
(line, column, operation) tuples in the serial u64 field implementation.
This script deliberately checks those two historical reports only.
It is separate from the zero-error gate in run.sh.

The arithmetic model assumes nonnegative, weakly reduced limbs at the
public table boundary. With radix B = 2^51, reduction of an arbitrary
u64 limb yields at most B - 1 + 8191 * 19. Closure of point addition,
projective doubling and sign selection allows the same bound at every
row and column. A product or square has five nonnegative sums with
weights 77, 59, 41, 23 and 5. Checking the full sums bounds their
partial sums as well. The script includes carry narrowing, multiplication
by 19, subtraction after adding 16p, inversion and encoding. It rejects
an invalid multiplication input, an excessive subtrahend and both
integer-width overflows.

The mapping identifies the reported guards. The interval argument
concerns the modeled source operations and relies on the stated entry
invariant. It does not prove compiler equivalence, timing behavior,
or completeness of the observed traces. Neither check suppresses or
reclassifies a Memcheck error.

## Isolated experiment with explicit field widths

The [64-case comparison](https://github.com/billlza/q-periapt/actions/runs/50080517488)
kept the original probe, checked release profile and locked dependency
versions. A disposable Cargo path override selects a modified copy of
curve25519-dalek 5.1.0. Only the serial u64 field file changes. The
[expanded run](https://github.com/billlza/q-periapt/actions/runs/50081501822)
requires flow to each of 32 output bytes. On Linux x86-64 and AArch64,
both controls returned 99 and both probes returned zero with no reports
or suppressions. A separate Python integer ladder verified all 1,024
outputs on each host, covering 64 public inputs and 16 scalars per input.

On the modeled domain, addition fits a word and the biased differences
lie in [0, 2^64). Widening the arithmetic to u128, adding an extra 2^64
before subtraction and retaining the low word preserves these values.
The existing product precondition is x < 2^54. Making this explicit with
a mask leaves every admitted limb unchanged. The entry and arithmetic
models check this range for Compact. The patch affects the dependency
throughout the experiment. Its other consumers need separate review.

To repeat the expanded run, use a clean disposable checkout of
`8d6207968a64697bb52b4d2a38d04f03d1a5e9f0` with the tools listed above
and Python 3.12. This experimental commit contains the extra scripts.

```sh
export RUNNER_TEMP="$(mktemp -d)"
export GITHUB_SHA="$(git rev-parse HEAD)"
bash research/mlkem-forward-ntt/peer-sdk/compact-dataflow/expanded.sh
```

The field patch and source identities are under `$RUNNER_TEMP/bounded`.
These two reports apply to the historical dalek-based kernel.
The probe ends at the 32-byte result, before the final zero check.
