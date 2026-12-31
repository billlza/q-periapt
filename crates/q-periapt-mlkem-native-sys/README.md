<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# q-periapt-mlkem-native-sys

Install [q-periapt-mlkem-native-sys 0.2.1](https://crates.io/crates/q-periapt-mlkem-native-sys/0.2.1) from crates.io in your Cargo project.

```sh
cargo add 'q-periapt-mlkem-native-sys@=0.2.1'
```

This crate is the single native-code and `unsafe` boundary for Q-Periapt's
target-selected ML-KEM implementation. It vendors the `mlkem/` subtree from
`pq-code-package/mlkem-native` v2.1.0 and exposes only safe, allocation-free,
exact-array Rust operations for ML-KEM-512, ML-KEM-768, and ML-KEM-1024. The
public `IMPLEMENTATION_ID` reports the build configuration;
`active_implementation_id()` reports the implementation selected in the process.

Despite the `-sys` suffix, raw C declarations are private. Callers use
`MlKem512`, `MlKem768`, or `MlKem1024` and provide all output storage in place.
An error always leaves every output filled with zeroes.

## Experimental one-shot encapsulation in the 0.3 source tree

Enable `portable-one-shot` on the SDK, backend or sys crate to test ML-KEM-768
on `x86_64-unknown-linux-gnu` without SIMD dispatch or on
`aarch64-unknown-linux-musl`. Both use portable C. Use the existing
encapsulation API with an encoded key. No stored peer or new caller state
is required. The active ID for this configuration is
`mlkem-native-2.1.0/portable-c+qp-768-one-shot`. The feature is off by default.
On other targets and in AVX2 or AVX-512 dispatch builds, the original
implementation takes precedence. Verify the active ID before measuring.

On `aarch64-unknown-linux-gnu` and `aarch64-apple-darwin`, enable
`aarch64-one-shot` to keep native arithmetic and the platform FIPS 202
assembly. The native ID gains the suffix `+qp-768-one-shot`. This feature
is off by default. Android and iOS keep their existing implementations.

Both bridges unpack the public vector once and check all 768 coefficients
before using them. In portable C, bit 12 of x + 767 is set exactly when
the 12-bit coefficient x is at least 3329. The ARM code reads 48 groups
of 24 bytes, restores the even and odd coefficients in order and checks
that their maximum is below 3329. The last 32 bytes are the seed for the
transposed public matrix in both cases. The arithmetic, noise sampling,
encoding and workspace cleanup are shared with prepared encapsulation.
Key generation, decapsulation and the 512 and 1024 parameter sets keep
their upstream entry points. The candidate still needs binary timing
qualification and a cumulative stack bound before default enablement.

## Security boundary

- All upstream KEM entry points and parameter-dependent helpers have static
  linkage within each implementation's C translation unit. mlkem-native's remaining shared FIPS 202
  helpers use a unique versioned namespace and hidden visibility.
- Rust links only versioned `qpn_mlkem_bridge_v2_0_0_*` symbols. Those symbols
  have hidden visibility and deliberately do not use the product-reserved
  `q_periapt_` prefix.
- Public Rust signatures encode every C buffer length as an array type.
- Safe Rust makes mutable inputs and outputs disjoint. The crate also performs
  checked address-range comparisons for the two shared inputs accepted by
  encapsulation and decapsulation.
- Expanded decapsulation keys pass both checks required by the product import
  contract: the embedded public key is checked for canonical encoding, then
  upstream decapsulation verifies `H(EK)` before using the secret key.
- Malformed ciphertext is handled by FIPS 203 implicit rejection and is not
  reported as an API failure.

The build selects upstream AArch64 native arithmetic and a fixed per-target
FIPS 202 assembly profile only for these five little-endian targets:

- `aarch64-apple-darwin` (Armv8.4-A SHA3 profile)
- `aarch64-apple-ios` (Armv8-A scalar profile)
- `aarch64-apple-ios-sim` (Armv8.4-A SHA3 profile)
- `aarch64-unknown-linux-gnu` (Armv8-A scalar profile)
- `aarch64-linux-android` (Armv8-A scalar profile)

Those builds require GCC or Clang and compile the upstream assembly SCU exactly
once. The two Apple Silicon slices, whose entire install base guarantees
FEAT_SHA3 in hardware, force `-march=armv8.4-a+sha3` and use the upstream
Armv8.4-A SHA3 x1 plus two-way x2 Keccak implementations; the remaining three
targets force `-march=armv8-a+nosha3` and use the upstream scalar x1 plus
Armv8-A scalar/Neon x4 Keccak implementations. Each profile is fixed at build
time, so the resulting artifacts have no compiler-dependent backend selection
and no runtime CPU dispatch. By default every other target remains portable C,
including x86, Windows/MSVC, Wasm, and freestanding targets. The Linux x86-64
candidate below is an explicit opt-in. Freestanding targets select the integration's fixed-loop
memory/zeroization helpers and upstream's C value barrier, so their C object does
not depend on target C-library headers. Windows uses its normal C runtime
functions and upstream's `SecureZeroMemory` path. These helpers and the selected
assembly are part of this crate's integration TCB. The crate is `no_std` at the
Rust runtime boundary, but building it requires a supported C compiler.

mlkem-native v2.1.0 declares its randomized functions even when their
definitions are disabled, which conflicts with strict GCC diagnostics once the
upstream API has static linkage. The translation unit therefore retains those
functions as unreachable static-inline code and binds a private random-byte
provider that zeroes its requested buffer and returns failure. No randomized
function has a bridge or Rust declaration, and deterministic operations never
call this provider. It is neither a public API nor a runtime fallback.

The upstream project provides CBMC memory/type-safety evidence for C and
separate formal evidence for selected assembly routines. The allowlisted
AArch64 builds use upstream routines from that source tree, but this crate does
not reproduce the proofs or claim end-to-end functional correctness or
source-level constant-time verification for the integration. Portable targets
do not inherit assembly evidence.

ELF and Mach-O builds mark the bridge and remaining versioned helpers hidden.
COFF has no equivalent source-level visibility class; the bridge deliberately
has no `dllexport`, so a normal MSVC DLL does not export it. Final product
libraries must nevertheless retain an exact export allowlist gate, especially
for MinGW linkers that can be configured to export all symbols.

Hidden visibility is not an access-control boundary for a static archive. A
static `q-periapt-ffi` consumer can deliberately declare and link the versioned
`qpn_mlkem_bridge_*` symbols that the safe Rust layer itself needs. Those link
symbols are unsupported implementation details, absent from the public header,
and may change without ABI notice. The exact-nine claim therefore applies to all
named exports of the `cdylib`/DLL. For a `staticlib`, only the reserved public
`q_periapt_*` namespace is constrained to those nine names; the embedding process
is a trusted same-address-space boundary, not a sandbox. The nine-symbol count
above is the retained 0.1.5 contract; the 0.2.1 SDK extension remains ABI 2 with
its separate exact export allowlist.

## Linux x86-64 candidate

`--features linux-x86_64-avx2` is restricted to the exact
`x86_64-unknown-linux-gnu` target. Other targets reject that explicit feature;
their default implementation mapping is unchanged. Higher-level backends, SDK,
FFI and CT harness crates forward the same feature. It is not enabled by default
until native Linux qualification and performance/release gates are complete.

The candidate compiles the v2.1.0 portable implementation and the
upstream AVX2 arithmetic/four-way Keccak implementation into distinct hidden
namespaces. C code in both units uses `-march=x86-64 -mno-avx -mno-avx2`; only the
separate assembly unit contains AVX instructions. Rust CPU/feature overrides and
non-baseline target features are rejected. A `no_std` dispatcher admits the
fixed native unit only when CPUID reports SSSE3, SSE4.1, POPCNT, XSAVE, OSXSAVE,
AVX, AVX2 and BMI2, and XGETBV(0) confirms OS preservation of XMM and YMM state.
It never executes XGETBV before its prerequisites are established.

The non-AVX requirements are load-bearing: pinned rejection sampling includes
`pshufb`, `pblendw`, `pinsrd`/`pinsrq`, `popcntq` and `pextq`. Do not infer these
independent feature bits from an AVX2 bit or a CPU brand. The feature cache stores
only process-wide public CPU/OS capability, assumes uniform capabilities for the
process, and never contains key or policy material. Capability-based portable
selection preserves the exact ML-KEM algorithm, key/ciphertext encodings, key
checks and implicit rejection. There is no classical KEM fallback.

Build identity is `mlkem-native-2.1.0/x86_64-avx2+portable-dispatch`. Active identity
is either `mlkem-native-2.1.0/x86_64-native-arith+fips202-avx2` or the unchanged
portable identity. Capture the active identity inside instrumentation as well:
an AVX2 build running the portable path is not an AVX2 CT/performance result.
This new dispatcher and its assembly are integration TCB; upstream proofs do
not by themselves verify this integration.

See [candidate validation and open gates](https://github.com/billlza/q-periapt/blob/v0.2.0-verified-cohort/docs/SDK_X86_CANDIDATE.md).

## Linux x86-64 chained implementation

On `x86_64-unknown-linux-gnu`, build the SDK with
`cargo build --locked --release -p q-periapt-sdk --features linux-x86_64-avx512`.
The FFI and backend crates expose the same opt-in feature. This adds chained
NTT tiles, inverse NTT, cache and dot products, the 12-bit codec, register
Keccak permutations and a public matrix sampler to the existing dispatch.
The wire format and public ABI stay unchanged.

The dispatcher checks every AVX2 prerequisite above plus AVX-512F, DQ, BW,
VL, VBMI and VBMI2. The OS must preserve the XMM, YMM, opmask and ZMM
register state. With partial support the dispatcher uses the original AVX2
or portable implementation. Only public matrix XOF bytes enter the
variable-count sampler.

The build ID is `mlkem-native-2.1.0/x86_64-chained+avx2+portable-dispatch`.
Use `q_periapt_backends::ml_kem_active_implementation_id()` to identify the
path in the running process. The new tier reports
`mlkem-native-2.1.0/x86_64-chained-avx512`. The native qualification job
requires that tier, exercises all three bridges, checks the release archive
against the experimental machine code and records measurements by CPU.
Binary equivalence covers the listed operators. Separate constant-time
qualification of the active binary is required before default enablement.

## Vendored source

[`vendor/PROVENANCE.md`](https://github.com/billlza/q-periapt/blob/v0.2.1/crates/q-periapt-mlkem-native-sys/vendor/PROVENANCE.md) records the immutable commit and
archive hashes. [`vendor/INVENTORY.sha256`](https://github.com/billlza/q-periapt/blob/v0.2.1/crates/q-periapt-mlkem-native-sys/vendor/INVENTORY.sha256) covers all
125 files in the repository copy of the upstream `mlkem/` subtree. From a full
Q-Periapt repository checkout, run:

```text
python3 scripts/verify-vendor.py
```

The published `.crate` deliberately contains the pinned inventory, provenance,
licenses, and all 119 build-relevant upstream code files, but not the repository
maintenance scripts. Crates.io package readers verify its immutable contents via
the archive checksum and inventory; the commands in this section require a
repository checkout.

The repository retains the exact upstream subtree. The crates.io package
contains all 119 code files (`.c`, `.h`, `.inc`, and `.S`) but excludes the six
CC-BY-4.0 upstream README files because they do not participate in the build.
The packaged code is available under Apache-2.0 or MIT, matching this crate.

From a repository checkout, reproduce the pinned import from an already
downloaded archive:

```text
python3 scripts/update-vendor.py --archive /path/to/pinned-archive.tar.gz
```

Without `--archive`, the update script downloads the immutable commit archive,
verifies it before extraction, rejects unsafe paths and non-regular selected
members, and replaces the subtree only after complete staging.

## Historical portable stack reference

The following v1.2.0 figures are retained as historical context; they do not
establish v2.0.0 stack bounds. Fresh compiler/target measurements are required.

The upstream v1.2.0 headers report the following maximum cumulative C stack
allocations. The table applies directly to portable builds; allowlisted AArch64
builds additionally enter bounded assembly frames and require separate
source-bound stack verification:

| Parameter set | Key generation | Encapsulation | Decapsulation |
| --- | ---: | ---: | ---: |
| ML-KEM-512 | 5,824 bytes | 8,384 bytes | 9,152 bytes |
| ML-KEM-768 | 10,176 bytes | 13,248 bytes | 14,336 bytes |
| ML-KEM-1024 | 15,552 bytes | 19,136 bytes | 20,704 bytes |

These bounds do not include caller, Rust, or native assembly stack use.

## Release and evidence

- [0.2.1 Rust API](https://docs.rs/q-periapt-mlkem-native-sys/0.2.1/q_periapt_mlkem_native_sys/)
- [0.2.1 package and qualification record](https://github.com/billlza/q-periapt/tree/v0.2.1-verified-cohort/release/0.2.1)
- [Proofs, performance results and reproduction entry points](https://github.com/billlza/q-periapt/blob/main/docs/EVIDENCE_INDEX.md)
- [Changelog](https://github.com/billlza/q-periapt/blob/main/CHANGELOG.md)
