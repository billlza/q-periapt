# Concurrent process wait fixtures

The [macOS integration job](https://github.com/billlza/q-periapt/actions/runs/49629041010/job/152844976151) ran 1,461 library tests successfully and then reported `AlreadyExists` on the completed-child case. The other wait fixture held its own directory for 25 seconds. No public vector directory was produced after the failure.

The original naming rule used only the process ID and a system clock reading. [The same-tick reproducer](reproducer.rs.txt) injects the same time into two live fixtures while retaining this rule. Its second creation returns the same OS error deterministically. [The repaired source](https://github.com/billlza/q-periapt/blob/4a951b5bcf50cd10e2131e6d1f7c8a76d8f7d4c4/research/continuity-identity-candidate/tests/process_wait.rs) adds an atomic process-local sequence without weakening exclusive creation, waits or exit-code assertions.

## Local verification

On macOS arm64 both Cargo test harnesses passed all three cases, including the real 25-second cleanup. Clippy passed with warnings denied on 1.90.0 and 1.98.1. The standalone test also passed with the explicitly bound executable. A separate stress case created 1,024 simultaneously live directories across 16 threads with one clock value, verified each distinct path and checked removal after drop. Logs refer to the small harness below. The full repository suite runs separately in Actions.

## Replay

From this directory, copy the fixed test and its sibling implementation from the linked revision to a fresh working directory, preserving the relative path `owned_connection/process_wait.rs`. Copy the other files used below to the same working directory. Cargo requires only the standard library.

```sh
set -eu
cp Cargo.toml.txt Cargo.toml
cp reproducer.rs.txt before.rs
cat process_wait.rs same-tick-stress.rs.txt > stress.rs
rustfmt +1.98.1 --edition 2021 --check process_wait.rs
for v in before process_wait; do
  QPC_WAIT_CONTRACT_EXE="$PWD/$v" rustc +1.98.1 --edition 2021 --test "$v.rs" -D warnings -o "$PWD/$v"
done
if ./before --exact completed_children_keep_exit_status_and_skip_diagnostic_reads > before.log 2>&1; then exit 1; fi
grep 'AlreadyExists' before.log
./process_wait --test-threads=3 > after.log 2>&1; cat after.log
QPC_WAIT_CONTRACT_EXE="$PWD/stress" rustc +1.98.1 --edition 2021 --test stress.rs -D warnings -o ./stress
./stress concurrent_log_roots > stress.log; cat stress.log
cargo +1.98.1 generate-lockfile --offline
for version in 1.90.0 1.98.1; do
 cargo +"$version" clippy --locked --offline --test process_wait -- -D warnings > "$version-clippy.log" 2>&1 || { cat "$version-clippy.log"; exit 1; }
 cargo +"$version" test --test process_wait --locked --offline -- --test-threads=3 > "$version-test.log" 2>&1 || { cat "$version-test.log"; exit 1; }
 tail -6 "$version-test.log"
done
```
