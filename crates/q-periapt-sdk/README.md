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

The existing `runtime.encapsulate(peer, context)` call accepts an encoded
recipient without retaining a prepared peer. If your application uses
a fresh recipient for each message, you can test a single public-key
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

On Linux x86-64, enabling `prepared-peer` also selects the incremental
peer SHA3-256 implementation for direct encapsulation. Decapsulation
continues to use RustCrypto SHA3-256. With both `prepared-peer` and
`portable-one-shot` on x86-64 Linux GNU, the portable build checks BMI1
at runtime before using a separately compiled scalar Keccak permutation.
This specialization requires no AVX or BMI2. Enabling the AVX dispatch
features keeps their existing build selection. The transcript, policy
binding, wire format and public API are unchanged.

Enable the `prepared-peer` Cargo feature on the local SDK dependency. Keep the ordinary `runtime.encapsulate(peer, context)` call for one-time recipients. A prepared peer borrows both the runtime and the exact encoded public key. Use it only where the application protocol already permits repeated use of that recipient key. Use a fresh peer object after a key change.

```rust
use q_periapt_sdk::{Encapsulation, Error, PublicKey, Runtime};

fn send_twice(rt: &Runtime, pk: &PublicKey) -> Result<[Encapsulation; 2], Error> {
    let peer = rt.prepare_peer(pk)?;
    Ok([peer.encapsulate(b"app/first")?, peer.encapsulate(b"app/second")?])
}
```

For repeated calls, choose a table only when its setup cost is appropriate for the recipient's expected lifetime.

```rust
use q_periapt_sdk::{Encapsulation, Error, PublicKey, Runtime, X25519Precomputation};

fn send_batch(rt: &Runtime, pk: &PublicKey, contexts: &[&[u8]]) -> Result<Vec<Encapsulation>, Error> {
    let mut peer = rt.prepare_peer(pk)?;
    let _installed = peer.precompute_x25519_with(X25519Precomputation::Compact)?;
    contexts.iter().map(|ctx| peer.encapsulate(ctx)).collect()
}
```

- `Compact` retains 20,480 bytes of projective Niels points. It uses fixed-width arithmetic and scans all eight entries in each row.
- `Full` uses Dalek's 30,720-byte fixed-base table. The existing `peer.precompute_x25519()?` selects this mode. Use it for high reuse after measuring the break-even point on your platform.
- Omitting both calls keeps ordinary X25519 and prepares only ML-KEM. This saves table storage and construction.

Measure setup and encapsulation together on the target host. The earlier
[Linux SDK measurements](https://github.com/billlza/q-periapt/actions/runs/49770279440)
used a different Compact kernel. Do not extend a key's lifetime to reach
a faster batch size.

Both calls return true when the requested table is installed. A false result indicates that the Montgomery coordinate has no Edwards lift. The peer then uses its ordinary X25519 operation. An invalid small-order lift returns an error. Repeating a choice reuses the allocation. Changing the choice replaces it. The [Compact checks](https://github.com/billlza/q-periapt/blob/8dfba430f1764665d17c33887bbc1506c6d8289c/research/mlkem-forward-ntt/peer-sdk/compact-dataflow/README.md) cover the selected scalar kernel in instrumented Linux release builds. Hardware timing depends on the target.

Use `peer.ml_kem_implementation_id()` for the ML-KEM implementation bound to this key. Check `peer.x25519_precomputation()` for the table actually installed. A value of `None` means this peer uses ordinary X25519. These values are local diagnostics and do not change the wire format or authenticated policy.

The prepared object has no export or import API. Every call obtains fresh platform randomness and checks runtime admission and operation limits. Construction validates ML-KEM. X25519 also enforces contributory behaviour at use. The caller must still authenticate the peer and handle policy persistence exactly as for ordinary encapsulation.
