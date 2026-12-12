# Public SPQR trace replay on Linux

Seven fixed SPQR delivery schedules were replayed with the historical dependency
lock and with the four AArch64 selector instruction changes from [upstream
PR 1461](https://github.com/celabshq/libcrux/pull/1461). The historical driver
pins libcrux-ml-kem 0.0.8 and libcrux-traits 0.0.6, which both require
libcrux-secrets exactly 0.0.5. The paired build therefore applies the production
change to that version. Every other crate keeps its pinned source and the two
drivers use identical code. The experiment isolates the mitigation described
in [RUSTSEC-2026-0212](https://rustsec.org/advisories/RUSTSEC-2026-0212.html).

Each build ran natively on x86-64 Linux and as an AArch64 Linux-musl executable
under QEMU user mode 10.0.13. For each schedule the four complete public traces
match each other byte for byte and match the SHA-256 in TRACE_CORPUS.json.
The driver compares each delivered key with its sender's key before writing
the receive event. Timing samples and snapshot analysis are outside this
comparison. The AArch64 execution used emulation rather than physical Apple
hardware. Receipt.json records the fixed inputs, build settings and observed
hashes for each schedule.

## Reproduction

Use the 0.2.1 source tree, Rust 1.98.1, a working C compiler and protoc.
Download [libcrux-secrets 0.0.5](https://static.crates.io/crates/libcrux-secrets/libcrux-secrets-0.0.5.crate).
The script checks its SHA-256, prepares both variants in a fresh directory and
compares each trace with the repository corpus. The unmodified repository is
used only as input.

```sh
python3 replay.py /path/to/q-periapt /path/to/libcrux-secrets-0.0.5.crate /tmp/spqr-pair
```

Run on native x86-64 or AArch64 Linux. To cross-compile and emulate, configure the
target linker, C compiler and Cargo runner for aarch64-unknown-linux-musl,
then append `--target aarch64-unknown-linux-musl`. The captured run used Rust's
bundled LLD, Zig 0.14.1 as the cross assembler with the SHA2 instructions
enabled, and QEMU's default AArch64 user-mode CPU. Only functional results
are compared across these environments.
