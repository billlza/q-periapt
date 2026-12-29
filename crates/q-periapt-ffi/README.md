# q-periapt-ffi

C ABI 2 for Q-Periapt's signed-policy runtime, owned keys, protocol-key
derivation, connections and supported host-policy persistence.

The 0.2.1 SDK has 51 C exports. Its new-integration entry points are the
`q_periapt_sdk_*` runtime/owner functions; the four serialized-decision
operations are deprecated for new integrations. Continuity's `qpc-owner/1`
interface is distributed separately.

## Install or build

Start with the [language and platform installation guide](https://github.com/billlza/q-periapt/blob/main/docs/SDK_GETTING_STARTED.md)
for prebuilt native/Apple packages and the matching headers. For Rust-hosted
embedding builds:

```sh
cargo add 'q-periapt-ffi@=0.2.1'
```

- [0.2.1 Rust declarations](https://docs.rs/q-periapt-ffi/0.2.1/q_periapt_ffi_abi2/)
- [SDK C header](https://github.com/billlza/q-periapt/blob/v0.2.1/crates/q-periapt-ffi/include/q_periapt.h)
- [Machine-readable ABI contract](https://github.com/billlza/q-periapt/blob/v0.2.1/crates/q-periapt-ffi/abi/q-periapt-c-abi-v2-sdk-021.json)
- [Host-policy storage API and platform scope](https://github.com/billlza/q-periapt/blob/main/docs/SDK_HOST_STORE.md)

Callers retain valid allocations for every pointer/length pair and release
owned handles through the matching API. Input ranges and lengths are checked;
an arbitrary inaccessible pointer cannot be made safe by a C ABI length check.
The runtime requires independently pinned policy trust and the documented
persist-before-use sequence.

## Release and evidence

- [0.2.1 package and qualification record](https://github.com/billlza/q-periapt/tree/v0.2.1-verified-cohort/release/0.2.1)
- [Proofs, performance results and reproduction entry points](https://github.com/billlza/q-periapt/blob/main/docs/EVIDENCE_INDEX.md)
- [Changelog](https://github.com/billlza/q-periapt/blob/main/CHANGELOG.md)

## Optional owned SDK providers on the 0.3 development branch

Build with `cargo build --locked --release -p q-periapt-ffi --features aws-lc-sdk`
to select AWS-LC for signed SDK policy verification and X25519. Select
`aws-lc-policy` or `aws-lc-x25519` for just one of these providers. The
features forward to the owned Rust SDK and add a native dependency. ABI 2
handles, headers, serialized formats and the separate legacy decision and
keypair functions retain their contracts. Default builds keep the existing
providers. Verify binary size and application timings on your target.

## Optional repeated recipients in a development build

Choose one of these native builds when the application authenticates the
recipient and its protocol already permits reuse of that public key.

```sh
cargo build --release --locked -p q-periapt-ffi --features repeated-peer
cargo build --release --locked -p q-periapt-ffi --features repeated-peer-compact
```

Link the C consumer or the JNI adapter against the resulting ABI 2 library.
Continue calling `q_periapt_sdk_encapsulate` or the Java runtime's existing
encapsulation method with the complete recipient key and current context
on every send. Keep the sending runtime open across messages. There is no
additional handle, Java object, or borrowed input to keep alive.

The first choice prepares ML-KEM. The second also requests a Compact
X25519 table. A valid twist keeps ordinary X25519. Preparation errors are
returned to the caller. Each runtime holds at most one cached recipient,
matched by all 1,216 public bytes. A different successful recipient can
replace it. Concurrent calls may temporarily retain previous entries or
prepare independently. Each send uses fresh randomness and rechecks
admission and policy. Closing the runtime prevents new operations.

On measured 64-bit builds the ML-KEM expansion uses 6,176 bytes, plus the
public key and ownership overhead. Compact adds 15,360 bytes of table
storage and one-time scratch space. Compact setup can cost more than it
saves on short batches. Leave both features off for single sends, frequent
key rotation, or when a build must avoid retaining public recipient data.
Default builds and existing prebuilt packages do not enable either option.
