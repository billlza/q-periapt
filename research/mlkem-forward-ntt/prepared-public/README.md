# Reusing an ML-KEM public key

This standalone experiment keeps the validated public vector, transposed matrix and key hash behind a process-local owner. It accepts only public test fixtures. Every real encapsulation would need independent fresh randomness. No deployment API or backend default changes here.

For the [full policy-bound hybrid path](evidence/20261216-apple-hybrid), two uses of a recipient key reduced latency by 3.88–4.55% on Apple Silicon. A previously prepared key saved 7.47–8.44% across two builds. All 40,960 timed pairs matched on both ciphertexts and the combined secret. [Hybrid CI](https://github.com/billlza/q-periapt/actions/runs/49740539663) uses the branch lock.

For ML-KEM-768 on the measured Apple Silicon host, a prepared key occupies 6,208 bytes. Two encapsulations sharing one preparation took about 34% less time per call than two one-shot encapsulations. Four saved 51%. One use gave little benefit. This comparison holds the C backend fixed.

Read the [four-profile comparison](evidence/20261216-apple-profiles) before using any ratio against RustCrypto. With both keys prepared, CPU tuning enabled for Rust and release overflow checks off in the benchmark, the native Arm path delivered 1.68–1.70× throughput on ML-KEM-768. The portable C path took about 45% longer than RustCrypto under those settings. The production profile retains overflow checks.

- [One-shot comparison including preparation costs, vector results and original data](evidence/20261216-apple)
- [Rust CPU and overflow sensitivity, all raw timings and replay](evidence/20261216-apple-profiles)
- [C validation and timing CI](https://github.com/billlza/q-periapt/actions/runs/49737634358)
- [Four-profile Rust interop CI](https://github.com/billlza/q-periapt/actions/runs/49739490689)

Run `python3 -I -S -B run.py /path/to/checkout /new/output` for the C comparison or `python3 -I -S -B compare.py /path/to/checkout /another/new/output` for the locked Rust comparison. Use the workflow settings for each Rust profile. The scripts check the pinned source and vector identities, then build only in temporary or newly created directories.
