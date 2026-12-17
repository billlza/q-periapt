# Compact release dataflow experiment

Run from a clean checkout on Ubuntu x86-64 or AArch64 with Rust 1.98.1,
Cargo, a C compiler, binutils and Valgrind including its client headers.
Use a disposable checkout. The script temporarily extends the SDK module
and adds an example in order to call the private Compact implementation.

```sh
export RUNNER_TEMP="$(mktemp -d)"
export GITHUB_SHA="$(git rev-parse HEAD)"
bash research/mlkem-forward-ntt/peer-sdk/compact-dataflow/run.sh
```

The fixture marks all 32 bytes of each synthetic scalar undefined just
before the Compact call. It requires dataflow to the result before
releasing that output to the comparison against the Montgomery ladder.
The 64 comparisons cover eight public points and eight input patterns.
The negative control must exit 99 with exactly one client-check error.
The probe must exit zero with no suppressions and a clean Memcheck summary.
Inspect `$RUNNER_TEMP/compact` for the two logs, status, input hashes,
compiler identity and binary hash, including on a failed probe.

An output match checks correctness only. The checked release experiments
on both Linux architectures report dataflow diagnostics. Keep Compact
experimental until resolved. The harness neither changes workspace
overflow settings nor qualifies a distributed library, the complete
PreparedPeer path, final all-zero handling, or hardware timing.
