# Single-decode canonical public keys in portable ML-KEM-768

[Code](https://github.com/billlza/q-periapt/tree/e285361b5c55a095c859df09c7d67de429a90dd5/research/mlkem-forward-ntt/peer-sdk/public-decode) · [Linux jobs](https://github.com/billlza/q-periapt/actions/runs/49929877819)

The control is the opt-in implementation in PR 261 before the decode experiment. The scan variant keeps the existing portable unpacker and visits all 768 coefficients. For a 12-bit value x, bit 12 of x + 767 is set exactly when x ≥ 3329. The fused variant decodes and tests the value in the same loop. Both skip the 32-byte public matrix seed when applying the modulus test.

| Host and compiler | Scan reduction | Faster blocks | Fused reduction | Faster blocks |
| --- | ---: | ---: | ---: | ---: |
| Linux x86-64 GCC | 7.6692% | 126/128 | 7.6496% | 128/128 |
| Linux x86-64 Clang | 7.3630% | 127/128 | 8.0481% | 126/128 |
| Linux arm64 GCC | 5.2257% | 128/128 | 4.1792% | 128/128 |
| Linux arm64 Clang | 5.2287% | 128/128 | 4.5437% | 128/128 |
| Local Apple arm64 Clang | 6.9964% | 127/128 | 6.3521% | 126/128 |

These are paired medians for the entire portable ML-KEM encapsulation. The driver uses fixed inputs, two source orders, both call orders and fresh recipient keys for the timed blocks. The Apple and Linux ARM measurements force portable code. The scan variant retains the upstream unpacker and performed well across all five configurations. The separate [release SDK study](https://github.com/billlza/q-periapt/actions/runs/49931520140) uses that choice.

Each build checks every value at each position with the remaining coefficients zero. It compares a subset against the upstream implementation, then checks 25 ACVP cases, 12,800 three-way matches and 25 malformed keys. These checks run under UBSan and again with optimization. For any subfolder D, run `python3 -ISB replay.py D/AB.log D/BA.log` and compare the output with D/summary.txt. The columns give the comparison, source order, median times in microseconds, paired percentage reduction, the two order-specific reductions, faster blocks and total blocks. The relative rows compare fused to scan.
