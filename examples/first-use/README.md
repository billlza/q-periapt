# First use with Q-Periapt 0.2.0

Copy this directory anywhere on macOS or Linux. Its examples consume the
published SDK or the hash-checked Continuity source distribution. Run them
from this directory with Python 3.12+.

| Task | Command | Success looks like |
| --- | --- | --- |
| Encapsulate and derive a key, with Node 24+ | `python3 run.py kem` | Two independent runtime owners derive the same 32-byte application key. |
| Authenticate two TLS peers, with Rust 1.90+ and a C compiler and CMake | `python3 run.py tls` | Both endpoints verify the other's certificate and exchange ping/pong over TLS 1.3 with X25519MLKEM768. |
| Recover one durable delivery, with the same Rust tools | `python3 run.py continuity` | The packaged external consumer stops the responder after the application commits, reopens the original state, and verifies the original delivery on both peers. |

The KEM example uses the release's public signed demo policy. The TLS example
generates fresh identities in memory and provisions each endpoint with the
other endpoint's certificate. The Continuity example provisions temporary
identities and journals and runs the release's named two-process recovery
scenario. Production integrations must supply their own authenticated roots
and protected durable state. The real recovery path keys the host effect and
deduplication record by the original operation ID.

Cargo's first build downloads and compiles dependencies. The runner propagates
build, network, identity and checksum failures. For offline operation, cache the
locked Cargo dependencies and pass `--assets DIRECTORY` to KEM or Continuity.
The directory holds the files named in `run.py` for that scenario. Start with
[kem.mjs](kem.mjs) or [tls.rs](tls.rs) to adapt the working call sequence.
