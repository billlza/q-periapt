# Process-wait command admission validation

Patch commit: `d665e523fa4affd123b644b616ac52ad42dd64b7`. Base: PR #240 head `9587efd330f57f9c85158bd7a03e5f2560850d40`. The two pre-repair source blobs are identical on the checked #235 and #228 heads recorded in `VALIDATION.json`.

The CodeQL `rust/command-line-injection` finding originates in the standalone process-wait test fixture's direct `Command::new(std::env::current_exe()?)` call. The repair binds the standalone executable to the collector's compile-time absolute output path; automatic Cargo integration tests are bound to Cargo's compile-time output root and this test's canonical hashed name under a `deps` directory. Runtime environment changes cannot choose the command. The admitted path is compared with the running executable before launch. This changes the test harness, with no changes to the 25-second wait, 40-second fallback, 5-millisecond polling, diagnostic capture bounds, original three tests, or native qualification gates.

`VALIDATION.json` preserves exact commands, outcomes, stream hashes, compiler version, and source hashes. Actual Rust source was compiled with `-D warnings`, both directly with rustc and as a dependency-free Cargo integration target referring to the same repository source file. The original three tests passed in 25.022 seconds. Cargo's normal and custom profiles passed their completion/exit-status contract, with a target directory containing a space. Negative checks retained here demonstrate refusal of an unbound executable, a relocated standalone copy, and a Cargo copy outside its compile-time build tree; each expected failure returned status 101. A runtime override of the standalone compile-time binding did not affect successful execution.

The Rust 1.98.1 toolchain's official manifest and each downloaded archive were SHA-256 verified; compact provenance is in `TOOLCHAIN.json`. The same source also passed a Windows GNU cross-target metadata-only typecheck using a compile-time Windows path containing a space. A standalone compile and completion contract also passed from a path containing Unicode and spaces on Linux, and the Windows metadata-only compile passed with the same path characteristics. This validates Windows compilation, not Windows execution. Neither local testing nor the known CodeQL guard model substitutes for the next CodeQL scan or Windows CI run.

All 34 existing `test_continuity_windows_*.py` Python contracts also passed on the patched source. Original stdout and stderr streams are retained byte-for-byte. Empty stderr files are intentional.

## Lossless stream storage

Eight original stdout streams have significant trailing empty lines. They are retained as deterministic gzip files with `mtime=0`; decompressing each file reproduces the complete original bytes. No original stream has been trimmed. `LOSSLESS_COMPRESSION.json` records each original path, byte count, SHA-256, compressed path, compressed byte count, and compressed SHA-256. Empty diagnostic files remain empty regular files.

`ORIGINAL_SHA256SUMS` remains byte-for-byte unchanged. `ORIGINAL_README.md` and `PRECOMPRESSION_SHA256SUMS` preserve the imported README and manifest before this storage-only update. The current `SHA256SUMS` covers the stored files. Historical source identities, commands, outcomes, and stream hashes in `VALIDATION.json` remain unchanged.
