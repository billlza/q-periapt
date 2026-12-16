# Compact X25519 column updates

Both patches target the SDK in 347702886ffc8633699fdd9defa27b2b63c63ecf. The committed SDK is unchanged. The reference computes 16P by four self-additions. The update patch uses dalek's multiplication by eight and one self-addition. The reuse patch also resets one guarded scratch point to the identity before each digit. It changes explicit zeroization from per digit to end of multiplication. This variant remains experimental. These tests check arithmetic and latency only.

Each executable contains the baseline and one candidate, using the same table builder. It checks 3,072 table entries by repeated addition and 12,288 scalar products against dalek on 24 points including all eight torsion offsets. Seeds 107 and 223 each contribute 64 paired blocks with balanced execution order. Hot measures one multiplication on a prebuilt table. The other rows include one table construction followed by two or eight multiplications. These are point operations, excluding the rest of hybrid encapsulation.

| macOS arm64, Rust 1.98.1 | Hot | Build + 2 | Build + 8 |
| --- | ---: | ---: | ---: |
| Update | 1.8730% | 1.1092% | 1.6857% |
| Update with scratch reuse | 3.9445% | 1.7857% | 3.1707% |

Each cell is the median of 128 paired elapsed-time reductions. Each patch has its own baseline measurements. The two rows must not be subtracted to infer a separate scratch-only effect. Pilot logs used the recorded pilot driver before the fixed-chunk lint correction. The table uses the final driver.

From this directory run `shasum -a 256 -c SHA256SUMS`, then `python3 -I -S -B replay.py apple/update.log` and `python3 -I -S -B replay.py apple/reuse.log`. The CI workflow records the compiler and CPU, verifies the input hashes, checks the optional release SDK with each patch applied, then restores and compares the exact original bytes.
