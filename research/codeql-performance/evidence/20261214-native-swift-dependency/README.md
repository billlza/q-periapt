# Native Rust dependency build for Swift analysis

Base: `cbd9a1593302378f09815933f763c035d0080ae0`; tree: `f844fad22f7c597701b8fcd7393578d32d074171`.

The Swift CodeQL step previously compiled its Rust static-library dependency after tracing was initialized. The candidate builds that dependency in the native arm64 process before initialization and verifies its architecture. Swift compilation remains inside the tracer and the same freshly built Swift test products run natively. The four Rust analysis targets retain their own complete source and query coverage.

`validation.json` binds both changed files to their original and candidate Git blob identities. `tests.log` preserves all 24 passing checks under CPython 3.14.7 with warnings treated as errors. The shell syntax, patch applicability and workflow structure were also checked. Native macOS execution and performance measurements are pending.
