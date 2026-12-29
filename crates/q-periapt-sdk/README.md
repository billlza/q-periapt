# Q-Periapt owned SDK 0.2.1

Install [q-periapt-sdk 0.2.1](https://crates.io/crates/q-periapt-sdk/0.2.1) from crates.io in your Cargo project.

```sh
cargo add 'q-periapt-sdk@=0.2.1'
```

Create `Runtime::from_signed_policy(policy, signature, pinned_root,
last_trusted_state, Limits::default())`, atomically persist its `trusted_state()`,
then use `generate_key()`, `encapsulate(public_key, context)` and
`key.decapsulate(ciphertext, context)`. Keys carry their paired public key and
verified runtime; there is no raw decision constructor or default private-key
getter. Check `is_enabled()` before starting protocol work: a valid revocation
policy retains its trusted state while denying cryptographic operations.

The returned `SharedSecret` is a non-cloneable owner. `export_for_protocol()` is
an explicit copy into a zeroizing Rust buffer for a separately reviewed
protocol. `derive_key` implements the specified [purpose-key schedule](https://github.com/billlza/q-periapt/blob/v0.2.1/docs/SDK_KEY_DERIVATION.md)
without exporting the combined secret. Authentication, confirmation and a
long-lived session protocol still belong to the integrating protocol.

Professional plaintext key transfer is isolated in [`expert`](https://github.com/billlza/q-periapt/blob/v0.2.1/docs/SDK_KEY_TRANSFER.md).
The optional `sealed-operations` feature adds
[exact KEM operation recovery](https://github.com/billlza/q-periapt/blob/v0.2.1/docs/SDK_SEALED_OPERATIONS.md). Platform-generated
coins are sealed to the policy, operation ID and complete inputs; a trusted durable
service can replay the same operation after a crash. It is not a journal or permission
to reuse ephemeral material for another connection. Default generation remains fresh.
[`prepare_policy_update`](https://github.com/billlza/q-periapt/blob/v0.2.1/docs/SDK_POLICY_UPDATES.md) verifies a future policy;
the host atomically persists its state pair before activating it. Activation
revokes old owners and returns an independent, possibly disabled runtime.

Persistence implementations retain a `PolicyOwner` and lend operational runtime
aliases. An alias rejects manual update preparation with `UpdateOwnerRequired`,
including after activation and reopening. Only the owner prepares and activates
its successor after the host's durable commit. `PolicyOwner` performs no I/O;
use `q-periapt-host-store::PolicyStore` for the supplied macOS/Linux store.
Standalone `Runtime` retains the explicit host-managed persistence contract.

`close()` revokes new runtime operations; admitted synchronous calls can finish.
Key storage is erased on key close/drop. Close of a key takes `&mut self`, which
cannot coexist with an active shared borrow in safe Rust. Closing/dropping a
runtime revokes every bound key but does not immediately erase retained key
objects. Retain the runtime for as long as its keys should remain usable.
Preparing storage does not authorize reuse of a protocol's ephemeral key across
connections. Freshness, key confirmation and allowed lifetime remain explicit
requirements of the integrating protocol.

The host pins roots and persists monotonic state. Handles do not isolate hostile
same-process code. Quotas bound live keys and in-flight KEM work, not process OOM,
number of runtimes, host inputs or externally retained results. Policy parsing
and initial owner allocations still use Rust's ordinary allocator.

This crate belongs to the twelve-package 0.2.1 Rust release. The [verified release record](https://github.com/billlza/q-periapt/tree/v0.2.1-verified-cohort/release/0.2.1)
identifies the published package bytes and their qualification evidence.

## Release and evidence

- [0.2.1 Rust API](https://docs.rs/q-periapt-sdk/0.2.1/q_periapt_sdk/)
- [0.2.1 package and qualification record](https://github.com/billlza/q-periapt/tree/v0.2.1-verified-cohort/release/0.2.1)
- [Proofs, performance results and reproduction entry points](https://github.com/billlza/q-periapt/blob/main/docs/EVIDENCE_INDEX.md)
- [Changelog](https://github.com/billlza/q-periapt/blob/main/CHANGELOG.md)

## One-time recipients in the 0.3 development checkout

For a fresh recipient, call `runtime.encapsulate(&key, context)` with a
`PublicKey`. If you receive public bytes, use `PublicKey::from_bytes` first.
The following optional features let you test a single ML-KEM public-key
decode with the same API. Select the feature on the local SDK dependency.

| Target | Feature | Implementation |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` without SIMD dispatch | `portable-one-shot` | Portable C |
| `aarch64-unknown-linux-musl` | `portable-one-shot` | Portable C |
| `aarch64-unknown-linux-gnu` | `aarch64-one-shot` | Native ARMv8-A |
| `aarch64-apple-darwin` | `aarch64-one-shot` | Native Apple Silicon |

On ARM64 Linux with musl, use `portable-one-shot`. On ARM64 Linux with glibc
or on Apple Silicon, run the following from the workspace root.

```sh
cargo test --locked --release -p q-periapt-sdk --features aarch64-one-shot
```

Both features are off by default. They validate all 768 ML-KEM public
coefficients before encryption. Invalid encodings remain errors.
The ARM option leaves Android and iOS on their existing implementations.
Enabling x86 SIMD dispatch takes precedence over portable C on x86.
Check `q_periapt_backends::ml_kem_active_implementation_id()` for the
`+qp-768-one-shot` suffix when measuring a build.

For a key the application is allowed to use repeatedly, see the setup
and lifetime tradeoffs below.

## Optional prepared peers in the 0.3 development checkout

Prepare a recipient only if the protocol already permits reuse of its public
key. Keep `runtime.encapsulate(&key, context)` for ephemeral handshake keys.

### Enable the feature and send twice

For an application next to a checkout named `q-periapt`, replace the
registry dependency above with this entry in the application's `Cargo.toml`.
Adjust the relative path to your checkout.

```toml
[dependencies]
q-periapt-sdk = { path = "../q-periapt/crates/q-periapt-sdk", features = ["prepared-peer"] }
```

Start with an enabled runtime whose trusted state the host has persisted.
Authenticate the recipient's 1,216 public bytes in your protocol.
`PublicKey::from_bytes` checks framing, `prepare_peer` validates and expands
ML-KEM, and encapsulation checks the X25519 contribution.

```rust
use q_periapt_sdk::{
    Encapsulation, Error, PreparedPeer, PublicKey, Runtime, X25519Precomputation,
};

fn prepare_recipient<'a>(
    rt: &'a Runtime,
    key: &'a PublicKey,
    table: Option<X25519Precomputation>,
) -> Result<PreparedPeer<'a>, Error> {
    let mut peer = rt.prepare_peer(key)?;
    if let Some(choice) = table {
        // Accept ordinary X25519 on Ok(false) and propagate errors.
        peer.precompute_x25519_with(choice)?;
    }
    Ok(peer)
}

fn send_twice(rt: &Runtime, authenticated_key: &[u8]) -> Result<[Encapsulation; 2], Error> {
    let key = PublicKey::from_bytes(authenticated_key)?;
    let peer = prepare_recipient(rt, &key, None)?;
    Ok([
        peer.encapsulate(b"app/first")?,
        peer.encapsulate(b"app/second")?,
    ])
}
```

For reuse across batches, keep the key and runtime alive and call
`prepare_recipient` once outside the loop. Each encapsulation checks admission
and operation limits and draws fresh platform randomness. Send the public
`ciphertext.to_bytes()` for each result. The recipient decapsulates with
the same context bytes. Keep each `secret` local.

A peer borrows one runtime and one public key. After a key change, prepare
the new authenticated key. Closing the runtime or activating a policy
update makes new operations on the old peer return `Error::Closed`. Prepare
again under the enabled successor, even if the public bytes are unchanged.

### Choose a table and account for setup

Start with `None` to prepare only ML-KEM. All three choices retain 6,176
bytes of ML-KEM expansion data per peer. The table sizes below are additional
storage on the measured 64-bit builds. Budget separately for the peer object,
provider reference and allocator overhead. Bound your own cache of prepared
peers because `Limits::max_live_keys` counts private key owners.

| Argument | X25519 operation | Additional table storage |
| --- | --- | ---: |
| `None` | Ordinary X25519 | 0 bytes |
| `Some(X25519Precomputation::Compact)` | Normalized Niels points, eight entries scanned per row | 15,360 bytes |
| `Some(X25519Precomputation::Full)` | Dalek fixed-base table, also selected by `peer.precompute_x25519()?` | 30,720 bytes |

Compact setup uses an additional 10,240 bytes of temporary public data
and a single batch inversion to normalize the table. The scratch space
is released before returning the prepared table.

For `precompute_x25519_with`, `Ok(true)` means the requested table is
installed. `Ok(false)` means the coordinate has no Edwards lift and
ordinary X25519 remains active. A small-order lift returns
`Error::InvalidKeyShare`. Check `peer.x25519_precomputation()` for the actual
table. Repeating a choice reuses it. Switching builds the replacement
before releasing the previous table.

Measure the complete batch on the same host and build. For `n` permitted
uses, compare `n × direct` with `prepare + table setup + n × prepared call`.
For `None`, table setup costs zero. When deciding whether to add a table
to an existing peer, compare its setup cost with the time saved over the
remaining calls. Warm timings alone omit setup. Keep the protocol's key
lifetime unchanged.

### Plan a finite batch on the experimental split profile

With both `linux-x86_64-split` and `prepared-peer`, call
`runtime.batch_sender(peer, expected_uses)?` for one fixed recipient.
A zero count returns `Error::InvalidLength`. One send uses Direct.
Two sends share ML-KEM preparation and retain ordinary X25519.
At three or more, setup requests Compact. Handle `None` explicitly when
the table cannot be installed. On `Some(sender)`, inspect
`sender.uses_prepared_peer()` and `sender.uses_compact()` to identify
the route. Call `sender.encapsulate(context)?` for
each message. Drop the sender after the batch. Every call still checks
runtime admission and draws fresh randomness. The count is a hint and
never extends the protocol's permitted key lifetime.

[Run 52183444885](https://github.com/billlza/q-periapt/actions/runs/52183444885)
found consistent Compact savings starting at three sends on Xeon 8573C
and EPYC 9V74. In [run 52192251618](https://github.com/billlza/q-periapt/actions/runs/52192251618),
two sends with Compact were slower than Direct on Xeon 8573C and faster
on EPYC 9V45. ML-KEM-only preparation beat Direct on both with both C
compilers. Check the crossover on your own hardware. The existing Direct
and explicit table APIs are unchanged.

### Check your build

Run the SDK tests from the checkout root.

```sh
cargo test --locked --release -p q-periapt-sdk --features prepared-peer
```

Use `peer.ml_kem_implementation_id()` to identify the bound ML-KEM provider
locally. The prepared object has no export or import API. The earlier
[Linux SDK measurements](https://github.com/billlza/q-periapt/actions/runs/49770279440)
used a different Compact kernel. The
[Compact checks](https://github.com/billlza/q-periapt/blob/8dfba430f1764665d17c33887bbc1506c6d8289c/research/mlkem-forward-ntt/peer-sdk/compact-dataflow/README.md)
cover the selected scalar kernel in instrumented Linux release builds.
Hardware timing depends on the target.

On x86-64 Linux GNU without the AVX dispatch features, `portable-one-shot`
selects the bridge's incremental SHA3-256 for both direct encapsulation and
decapsulation. The bridge checks BMI1 at runtime. The SDK does not require a
recipient cache or the `prepared-peer` feature to use this path.

The experimental `linux-x86_64-split` profile on x86-64 Linux GNU pairs this
sender and digest with the existing AVX2 key generation and decapsulation
when the runtime admits AVX2. ML-KEM-768 prepared keys, if requested, use
the same portable public expansion and encryption as the one-shot sender.
That implementation can use AVX-512VL for public work on capable CPUs.
On machines without the native tier, the runtime reports portable one-shot.
The AVX-512 dispatch feature takes precedence over split. Combining the old
AVX2 and one-shot flags without the split flag retains the old behavior.

On Linux x86-64, `prepared-peer` alone selects the incremental digest for
direct encapsulation. Other decapsulation configurations retain RustCrypto
SHA3-256. The default build, transcript fields, policy binding, entropy source,
wire encoding and key lifetime stay unchanged.

### Optional Linux x86-64 GNU deployment profile

For a dedicated Linux GNU x86-64 application, measure the following combination
against your usual release build. In a multi-target application, put the
additional feature requests under the GNU target only.

```toml
[target.x86_64-unknown-linux-gnu.dependencies]
q-periapt-sdk = { path = "crates/q-periapt-sdk", features = ["linux-x86_64-split", "aws-lc-policy", "aws-lc-x25519"] }
```

Adjust the path relative to the application manifest. These features require
this development source. The published 0.2.1 package predates them. The policy
verifier checks every signature. Ordinary X25519 operations use aws-lc-rs.
This combination adds a native dependency. For a smaller executable, compare
`AWS_LC_SYS_SMALL=1 cargo build --locked --release` to the same application
with `AWS_LC_SYS_SMALL=0`. Apply this setting in the application build.
It affects other users of the same aws-lc-sys library in that build, so also
measure any unrelated TLS or bulk encryption workloads before adopting it.
The SDK does not set this variable or enable these features by default.

### Signed runtimes and owned key generation

For repeated runtime construction under the same independently pinned root,
parse it once with `PreparedPolicyRoot::new(root)?` and call
`pin.verify_policy(policy, signature, last_trusted, limits)?` for each
new runtime. This call verifies every signature over the original bytes,
parses the authenticated policy and applies the supplied rollback floor and
limits. The host must still atomically persist each accepted state. The pin
owns the decoded public key and SHA-256 identity. It does not remember any
policy, prior success, version or runtime resource. For a single construction
use the existing `Runtime::from_signed_policy` and measure that path separately.

The optional `aws-lc-sdk` feature enables both `aws-lc-policy` and
`aws-lc-x25519`. Each can still be selected independently. The feature does
not select any experimental ML-KEM profile. Compare the added native code
size and full exchange cost on each deployment target. The default remains
fips204 and x25519-dalek. A provider error is returned without retry.

Generation reserves the key and operation quotas before requesting 96 fresh
bytes from the platform CSPRNG. The first 64 are the ML-KEM seed and the last
32 are the X25519 input. The temporary buffer is wiped on exit, including
errors. There is no random-byte pool or key pre-generation. The sealed replay
format retains the same two disjoint segments.

## Opt-in Arm SHA3 for policy verification

**Development source only.** The published `0.2.1` release predates this feature.

Build `q-periapt-sdk` or `q-periapt-ffi` with `--features arm-sha3-policy`
to request upstream SHA3 assembly support for the default `fips204` ML-DSA
verifier. This feature is off by default and restricted to
`aarch64-apple-darwin`. It is inert on all Linux targets and everywhere
else. Provider selection and CPU admission remain unchanged.

The restriction reflects a measured counterexample to the M1 Max gains:
on a SHA3-capable Neoverse N2 running Linux, enabling this path slowed
verification by 26.12% and signed exchange by 11.07%. CPU instruction
support alone does not establish a performance benefit.

Upstream `keccak` checks CPU support at runtime and retains its portable
fallback. When enabled, `aws-lc-policy` still takes precedence for SDK
verification. On supported targets, Cargo unifies the `asm` feature of
`sha3` 0.10.9 across consumers, including ordinary `fips204` users such
as legacy FFI verification.

Neither hardware-path use nor a speedup is guaranteed.
Qualify each native target with policy signature and differential tests
and matched full SDK timings with identical provider identities.
