# Recovery stack retention

Three recovery owners now finish construction on the heap before nested parent
and journal validation. Their temporary construction frames return before the
next signature verification. The successful path uses the same existing owner
allocations, and keeps the same storage leases, admission checks and error drops.

## Measured result

These are compiler-reserved function frames for Rust 1.98.1 on
`x86_64-unknown-linux-gnu`, using the repository's debug profile. The main
Continuity crate is unoptimized; its dependencies retain the existing
`opt-level = 3`, debug assertions and overflow checks.

| Retained function | Before, bytes | After, bytes | Reduction, bytes |
| --- | ---: | ---: | ---: |
| Managed `resume_transition` | 54,376 | 27,576 | 26,800 |
| Enrollment `resume_transition_state` | 24,120 | 4,712 | 19,408 |
| Journal `resume_parent` | 18,600 | 2,472 | 16,128 |
| Selected nested frames | **97,096** | **34,760** | **62,336** |

The selected nested frames decrease by **64.2%**. This sum covers these three
simultaneously retained frames; it is not a measurement of whole-thread peak
usage or execution time.

The new construction helpers reserve 24,680, 14,488 and 11,688 bytes respectively.
Each helper returns before its owner's nested validation begins. Even while a
helper is active, its frame plus its caller's frame is smaller than that caller's
previous frame: 52,256 versus 54,376 bytes; 19,200 versus 24,120 bytes; and 14,160
versus 18,600 bytes.

## Original macOS observation

The retained Swift debug artifact from run `48644797552`, job `150347982965`,
reports `ContinuityClient transition-retry` terminated by signal 10 after 121 ms,
with empty stdout and stderr. This was the bound-transition variant. Its thread
stack-capacity marker is 536,576 bytes and its default-thread marker is 524,288
bytes. These markers report capacity, not observed consumption.

The exact retained arm64 debug dylib has entry frames of 30,816, 18,976 and
20,160 bytes for the three recovery functions, plus 104,752 bytes in ML-DSA's
`verify_internal`. These are original-binary observations; they are not an
arm64 before/after measurement and are not combined with the x86-64 delta.

The signal is confirmed. The fault instruction and native backtrace are
unavailable, and the process report records no matching system crash report.
Stack exhaustion remains an unconfirmed explanation of that signal. This
change establishes lower retained stack reservations; resolving the original
macOS failure still requires the unchanged installed Swift debug qualification.

## Validation

The existing managed-transition suite passes all six tests, including bound and
unbound transitions and process loss at each original commit boundary. The
existing parent-transition suite passes all six tests, covering restored child
backups, current successor admission, incompatible local heads, sync failures and
parent/child commit ordering. No test deadline or stack setting changed.

The changed Rust files pass Rust 1.98.1 formatting, `git diff --check`, and
Clippy with `--locked --all-features --lib -- -D warnings`. Full logs are retained
beside this file. This packet records local native validation; it does not claim
that the macOS Swift qualification has passed.

## Measurement method

`measure_frames.py` locates the selected function's relocation in
`.rela.eh_frame`, decodes its CIE/FDE and reads the compiler's CFA rules. After
LLVM's page-probing prologue, it takes the maximum CFA offset relative to RSP and
subtracts the eight-byte return address. R11-relative rules during probing are
retained in the output but do not supply the final frame size. Unsupported CFA
registers or expressions cause the script to stop.

`linux-before.json` and `linux-after.json` contain the input archive hash, object
hashes, complete selected CFA rows, raw CIE/FDE bytes and entry-instruction
excerpts. `manifest.json` records source commits and file hashes, exact compiler
details, feature/profile settings and commands. The original macOS artifact and
dylib hashes, public process report, stack markers and prologue excerpts are
retained separately. Large binaries are identified by hash and are not committed.

## Reproduction

The public source commit `c2d71a1c85b5d7d6f4d64bd187d4d07003f81460` has the exact measured source tree
`a66dc76670207fe5ca28d6b8d4d598d7f82df0ca`. The raw manifest retains the local measurement checkout identity;
`published-source.json` records their correspondence.

Run from the repository with the official Rust 1.98.1 toolchain available. A
standalone installation of that exact compiler can replace `cargo +1.98.1`.
Python dependencies are `pyelftools==0.32` and `capstone==5.0.7`; GNU `c++filt`
must be on `PATH`.

```sh
evidence="$PWD/research/continuity-identity-candidate/evidence/20261212-recovery-stack"
lab="$(mktemp -d)"
git worktree add --detach "$lab/before" ba09aa8ab4e2bc70263ba76b43dab71725be5fba
git worktree add --detach "$lab/after" c2d71a1c85b5d7d6f4d64bd187d4d07003f81460
python3 -m venv "$lab/python"
"$lab/python/bin/python" -m pip install pyelftools==0.32 capstone==5.0.7

for version in before after; do
    CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$lab/target-$version" \
        cargo +1.98.1 rustc \
        --manifest-path "$lab/$version/research/continuity-identity-candidate/Cargo.toml" \
        --locked --lib --features connection-tls,control-tls,anchor-tls \
        -- -C llvm-args=--stack-size-section
    "$lab/python/bin/python" "$evidence/measure_frames.py" \
        "$lab/target-$version/debug/libq_periapt_continuity_identity_candidate.rlib" \
        "$lab/$version-frames.json"
done
```

The build flag above is retained exactly from the measured builds. The recorded
sizes are derived from `.eh_frame`, independently of `.stack_sizes` emission.
Archive hashes identify the retained inputs; different workspace paths can
change debug sections without changing these frame reservations.

The existing correctness suites can be run from the `after` worktree with:

```sh
manifest="$lab/after/research/continuity-identity-candidate/Cargo.toml"
for suite in enrollment::account_root::tests::managed::transition \
             enrollment::account_root::tests::transition; do
    CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$lab/target-after" \
        cargo +1.98.1 test --manifest-path "$manifest" --locked --all-features \
        --lib "$suite" -- --test-threads=1
done
cargo +1.98.1 clippy --manifest-path "$manifest" --locked --all-features --lib \
    -- -D warnings
```
