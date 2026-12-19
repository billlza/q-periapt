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
decode with the same API. Use the development checkout for these features.
For an application next to a checkout named `q-periapt`, replace the registry
dependency in the application's `Cargo.toml` and select the feature for your target.

```toml
[dependencies]
q-periapt-sdk = { path = "../q-periapt/crates/q-periapt-sdk", features = ["portable-one-shot"] }
```

| Target | Feature | Implementation |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` without SIMD dispatch | `portable-one-shot` | Portable C |
| `aarch64-unknown-linux-musl` | `portable-one-shot` | Portable C |
| `aarch64-unknown-linux-gnu` | `aarch64-one-shot` | Native ARMv8-A |
| `aarch64-apple-darwin` | `aarch64-one-shot` | Native Apple Silicon |

Given an enabled runtime whose trusted state the host has persisted, send
to a recipient whose public key the application has authenticated.

```rust
use q_periapt_sdk::{Encapsulation, Error, PublicKey, Runtime};

fn send_once(rt: &Runtime, peer: &[u8], context: &[u8]) -> Result<Encapsulation, Error> {
    rt.encapsulate(&PublicKey::from_bytes(peer)?, context)
}
```

Both features are off by default. They validate all 768 ML-KEM public
coefficients before encryption. Invalid encodings remain errors.
The ARM option leaves Android and iOS on their existing implementations.
On x86-64 Linux GNU, `linux-x86_64-avx2` and `linux-x86_64-avx512` take
precedence over `portable-one-shot`, even when another dependency enables
dispatch. Check the resolved features in your application with
`cargo tree -e features -i q-periapt-mlkem-native-sys`.

## Optional prepared peers in the 0.3 development checkout

Prepare a recipient only if the protocol already permits reuse of its public
key. Keep `runtime.encapsulate(&key, context)` for ephemeral handshake keys.

### Enable the feature and send twice

Enable `prepared-peer` on the SDK to expose `Runtime::prepare_peer` and
`PreparedPeer`. The one-shot features alone leave this API disabled.
Use `prepared-peer` on its own as shown below or combine it with the
one-shot feature for your target in the same dependency entry, for example
`features = ["prepared-peer", "portable-one-shot"]`.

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
| `Some(X25519Precomputation::Compact)` | Projective Niels points, eight entries scanned per row | 20,480 bytes |
| `Some(X25519Precomputation::Full)` | Dalek fixed-base table, also selected by `peer.precompute_x25519()?` | 30,720 bytes |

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

### Check your build

From the checkout root, use a signed test policy to run 48 round trips
with the Compact and Full tables. On ARM64 Linux GNU and Apple Silicon,
replace `portable-one-shot` with `aarch64-one-shot`.

```sh
cargo test --locked --release -p q-periapt-sdk --lib \
  --features prepared-peer,portable-one-shot \
  tests::prepared_peer::compact_release_roundtrip_identifies_bound_provider -- --exact --nocapture
```

Look for one passing test and a `QP_BOUND` line. Its second field identifies
the bound ML-KEM provider. A `+qp-768-one-shot` suffix confirms the one-shot
build. The portable ID stays the same when the CPU selects AVX2 or
AVX-512VL inside the implementation.

In your own process, call `peer.ml_kem_implementation_id()` on a prepared
peer. For a direct-only application, add `q-periapt-backends` as a direct
dependency from the same checkout and call
`q_periapt_backends::ml_kem_active_implementation_id()`.

The prepared object has no export or import API. The earlier
[Linux SDK measurements](https://github.com/billlza/q-periapt/actions/runs/49770279440)
used a different Compact kernel. The
[Compact checks](https://github.com/billlza/q-periapt/blob/8dfba430f1764665d17c33887bbc1506c6d8289c/research/mlkem-forward-ntt/peer-sdk/compact-dataflow/README.md)
cover the selected scalar kernel in instrumented Linux release builds.
Hardware timing depends on the target.

On Linux x86-64, enabling `prepared-peer` also selects the incremental
peer SHA3-256 implementation for direct encapsulation. Decapsulation
continues to use RustCrypto SHA3-256. With both `prepared-peer` and
`portable-one-shot` on x86-64 Linux GNU, the portable build checks BMI1
at runtime before using a separately compiled scalar Keccak permutation.
This specialization requires no AVX or BMI2. Enabling the AVX dispatch
features keeps their existing build selection. The transcript, policy
binding, wire format and public API are unchanged.
