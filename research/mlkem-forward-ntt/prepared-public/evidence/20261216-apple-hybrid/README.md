# Policy-bound hybrid encapsulation on Apple Silicon

Using a previously prepared ML-KEM-768 public key reduced median paired latency by **7.47–8.44%** across two builds and two input seeds of ML-KEM-768 + X25519 + ContextBound. All 128 warm-key blocks favoured the owner. Including allocation, validation and destruction, the first consistent saving appeared at two uses. Keep the one-shot path for single-use peers.

| Calls per preparation | Latency reduction | Faster blocks / 128 |
|---|---:|---:|
| 1 | −0.17 to +0.40% | 74 |
| 2 | 3.88–4.55% | 122 |
| 4 | 5.94–6.23% | 125 |
| 8 | 6.24–7.61% | 125 |
| Already prepared | 7.47–8.44% | 128 |

Each interval spans four medians of paired block differences relative to the one-shot arm. These observations are repeated timings of one host. Both builds used the same two sets of deterministic public inputs. The 40,960 timed pairs match on both ciphertexts and the final combined secret. Warm-up pairs are excluded. The driver also checks rejection of a mismatched public key, wrong randomness length and noncanonical encoding. Per-call randomness is deterministic test material. No real keys or traffic are used.

## What the measurement covers

Both paths execute the workspace's `HybridKem::new_policy_bound` and `encapsulate`, including X25519, the application context, a fixed policy digest and the streaming combiner. The control uses the workspace MlKem768 backend. The experimental side calls a separately linked C owner and compares the supplied public key with the bound key. This includes the overhead of the private test adapter. No SDK lifecycle, policy signature verification, OS entropy generation, transport or decapsulation is timed. A public-key owner helps only where the protocol already allows reuse of that recipient key.

The initial build used the already compiled Arm objects of the prepared-key comparison. The second used a fresh Cargo directory and rebuilt both sides with the standalone script. Both Rust builds use 1.98.1, thin LTO and checked arithmetic. The local offline snapshot has fips204 0.5.0 and redb 4.3.0. Neither signing nor storage runs in this experiment. The KEM, core, sys library and streaming combiner source hashes agree with the local integration snapshot. The backends library differs in a documentation comment. Local source digests and the lock identity are retained. [Hosted reproduction](https://github.com/billlza/q-periapt/actions/runs/49740539663) uses the [research revision](https://github.com/billlza/q-periapt/tree/de71c502f2158d5ffc6dd46b5bde7280629117e6/research/mlkem-forward-ntt/prepared-public/hybrid) with the repository lock at that revision.

## Verify and reproduce

From this directory run `shasum -a 256 -c SHA256SUMS`, then `python3 -I -S -B ../../hybrid/hybrid.py replay initial` and repeat with `rebuild`. The printed columns are file, reuse count (0 for warm), one-shot and candidate microseconds, paired latency reduction in percent, its control-first and owner-first splits and blocks won. Each group uses 32 blocks of 64 calls with 16 blocks per order. For an independent build on Apple Silicon, run `python3 -I -S -B research/mlkem-forward-ntt/prepared-public/hybrid/build.py . /new/output` from the checkout root.
