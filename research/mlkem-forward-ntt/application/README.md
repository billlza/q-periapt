# Linux service comparison of the forward NTT

The two measured service executables use the same 0.3.0 workspace, Cargo lockfile, P-256 features, application workload, Rust compiler and storage implementation. One uses the original portable ML-KEM bridge. The other selects the two-layer SSE2 forward NTT in a private copy of that bridge. No installed SDK setting is needed.

The observer capsule contains the 21 hash-identified inputs from the original delivery experiment, including the registered Linux timed source. The build script compiles the Mach memory sampler only where its platform API is available. The concurrent Linux workload has no dependency on this sampler. A separate diagnostic executable counts calls in the bridge from both peers using an atomic counter. It runs the one-pair workload once per profile and reads back all 48 effects. Counting is omitted from both timing builds.

The original eight balanced blocks per workload measure offered 1 KiB epoch-one latency and four-pair throughput with a mid-stream rekey, under both local and Witness profiles. The reader independently opens all 3,840 recipient effects and applies the original schedule and gate calculations. Here the control is the portable bridge on the same development source. The public 0.2.1 release comparison is recorded separately.

The workflow retains source hashes, binary hashes, the local filesystem and CPU identity, proof counts, measured archives and recipient readback reports. On native Linux x86-64 with Rust 1.98.1, run `sh artifact/python-run.sh research/mlkem-forward-ntt/application/compare.py --prior /path/to/STUDY.zip --output target/ntt-service-results` from the repository root. The prior reader archive and product Git trees are pinned in `inputs.json`.
