# Windows qualification evidence, 14 December 2026

The current heads of PRs #240, #235, and #220 each completed all eight jobs in their original Windows workflow attempt: the SDK producer, preparation, Windows 2022/2025 × debug/release native qualification, and both public lifecycle readbacks. No retry was initiated for this verification. All 24 jobs report success.

| PR | Source head | Run | Selected native original streams | Original C owner tests | Original Rust lifecycle tests |
| --- | --- | --- | --- | --- | --- |
| 240 | `9587efd330f57f9c85158bd7a03e5f2560850d40` | 49152664022 | Windows 2025 debug, artifact 16699148214 | 10 passed, 119.41 s | 3 passed, 67.80 s |
| 235 | `4a6794d2e65b87d3b94b58fb2e4ddbd31e95ecba` | 49151060035 | Windows 2025 debug, artifact 16695205931 | 10 passed, 122.57 s | 3 passed, 64.58 s |
| 220 | `28ebec18e8d3f7a1faaf27f3ad58671548381095` | 49153160836 | Windows 2025 release, artifact 16700267748 | 10 passed, 131.76 s | 3 passed, 73.23 s |

`WORKFLOWS.json.gz` records original workflow and job states, job URLs, exact heads, run attempt 1, and independently fetched merge-commit parents. The merge checkout hashes differ from PR heads because GitHub tested merge commits; each second parent is exactly the reported PR head and each first parent is main `64512185129f566ad81101b4a3ece18686e76fec`.

`ARTIFACTS.json` records GitHub artifact IDs, metadata URLs, verified ZIP SHA-256 and size, and SHA-256 and size for every retained original member. These member files are byte-for-byte copies. The nine complete ZIP downloads matched GitHub metadata; the large ZIPs and temporary signed download URLs are intentionally not part of this compact source evidence packet.

All six original `NETWORK_REVIEW.json` files cover debug and release, seven C owner public contracts, four root replacement routes, and six registration carrier/trust cases. Each binds the appropriate native result hashes and producer input. The selected native `RESULT.json` hash is present in its corresponding public readback. The selected original streams contain no `PUBLIC_SERVICE_PEER_FAILURE`, `QPC_WAIT_FAILURE`, or `Error:` diagnostic. PRs #240 and #235 also retain the original three passing process-wait diagnostics tests; their pre-repair source SHA-256 is `79ae7b702e92009b9aa38e7260f2a0665f1e90748f01c303cf984afdb3656d7a`.

This establishes the existing installed Windows qualification and public readback results at the recorded heads. It does not identify the underlying cause of the earlier timeouts, and it does not qualify the subsequent command-admission repair. That repair requires its own CI and CodeQL result.

## Lossless repository retention

Large original JSON members are stored as deterministic gzip files. `LOSSLESS_COMPRESSION.json` binds their original and retained filenames, sizes and SHA-256 values; decompression reproduces the exact reviewed bytes. `ORIGINAL_SHA256SUMS` retains the pre-compression packet manifest. The current `SHA256SUMS` covers the committed representation.

Raw command outputs that end with blank lines are retained as deterministic gzip files. `LOSSLESS_COMPRESSION.json` binds each original byte stream to its retained representation; decompression is byte-exact. The original output has not been trimmed to satisfy source whitespace checks.
