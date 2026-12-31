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
