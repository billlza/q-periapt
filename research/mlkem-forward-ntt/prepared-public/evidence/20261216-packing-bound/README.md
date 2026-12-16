# Why one multiply is enough for signed ciphertext compression

This derivation applies to the [four encoders](https://github.com/billlza/q-periapt/blob/3b2b068abbc7dc9315c0d480e43d721ff8458bb2/research/mlkem-forward-ntt/prepared-public/portable/direct.h) and the [two optional SDK encoders](https://github.com/billlza/q-periapt/blob/17fa80c1c4a9e9d390bbc0b63022b239748ee655/crates/q-periapt-mlkem-native-sys/src/peer_pack.h).

Let $q=3329$, $d$ be the output width and $x$ any signed 16-bit input. Replacing $x$ by its canonical residue changes $2^d x/q$ by a multiple of $2^d$. Rounding commutes with that translation. It therefore suffices to round directly on signed inputs and keep the low $d$ bits.

Since $q$ is odd, the distance between $2^d x/q$ and any half-integer is at least $1/(2q)$. Indeed, after multiplication by $2q$ their difference is an even integer minus an odd integer. Write $e=aq-2^s$. Replacing $2^d x/q$ with $ax/2^{s-d}$ perturbs it by at most $32768 |e| 2^d/(q 2^s)$. This is strictly less than $1/(2q)$ if $2 \cdot 32768 |e| 2^d < 2^s$. Thus the replacement cannot change the rounded integer.

| Width | s | a | e | Left hand side | Right hand side |
|---|---:|---:|---:|---:|---:|
| 4 | 29 | 161271 | 247 | 258998272 | 536870912 |
| 5 | 29 | 161271 | 247 | 517996544 | 536870912 |
| 10 | 37 | 41285357 | −19 | 1275068416 | 137438953472 |
| 11 | 37 | 41285357 | −19 | 2550136832 | 137438953472 |

Finally, the program adds $2^{s-d-1}$ before an unsigned right shift by $s-d$. Reducing the numerator modulo $2^w$ changes the shifted integer by a multiple of $2^{w-s+d}$, which disappears under the final $d$-bit mask since $w \ge s$. The two word widths are 32 for $d$ in {4,5} and 64 for $d$ in {10,11}. In particular, the arithmetic requires no assumption about the signed right shift of a negative input.

Run `python3 -I -S -B check.py` to verify the inequalities and all 262,144 width/input combinations independently. The [C test](https://github.com/billlza/q-periapt/blob/3b2b068abbc7dc9315c0d480e43d721ff8458bb2/research/mlkem-forward-ntt/prepared-public/portable/exhaustive.c) additionally checks byte layout at every packing position. This argument concerns the compression map. It assumes the input is representable as an int16_t and does not establish bounds for earlier arithmetic or timing properties of a particular binary.
