# Main integration validation

The candidate integrates the qualified Android SDK log-output fix with main commit `64512185129f566ad81101b4a3ece18686e76fec`, which merges getrandom 0.4.4 and r-efi 7.2.0.

Measured local commit: `51005eeb618395b7e2e136beb56fa48654b48028`.
Measured source tree: `b2741420558a38adfa9710e89bce3dcc52557962`.

The only source-tree difference from the prior fully scanned main candidate is `Cargo.lock`. All 1,045 tracked Python inputs retain exactly the same path, mode and Git blob; `python-source-equivalence.json` binds that inventory to the original CodeQL source receipt and SARIF. The original scan receipts remain unchanged.

The exact independent validation harness was rerun on this integrated tree with warnings treated as errors, a real `.git` directory, Cargo 1.98.1 and javac 25.0.5.1. All 151 selected tests pass with no failures, errors or skips. The raw log is retained byte-for-byte as `main-tests.log.gz`; `main-tests.json` contains the full test list and source identity.

`source.bundle` retains the measured local commits and requires the existing remote commits `c3ee37bfed36190e171bcf9d57a420e120d626ce` and `64512185129f566ad81101b4a3ece18686e76fec`.

The Python equivalence statement does not extend prior hosted Rust or platform results to the updated lockfile. Current hosted CI must validate that integrated dependency tree.
