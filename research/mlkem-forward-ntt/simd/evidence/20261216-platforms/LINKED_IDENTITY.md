# Linked operator identity

All 108 comparisons passed in [run 49714684519](https://github.com/billlza/q-periapt/actions/runs/49714684519). Each of three hosts retained a Rust dispatch executable and a timed C bridge for each of the two archives. The image and archive hashes matched the receipts for both seeds.

| Archive | Images | Operators per image | Function bytes per image | Reviewed eight |
| --- | ---: | ---: | ---: | ---: |
| Cargo | 6 | 9 | 9,731 | 8,775 |
| Standalone | 6 | 9 | 9,800 | 8,836 |

Each image has 97 PC-relative references to 5,600 distinct constant bytes. The verifier resolves each displacement, checks the targeted bytes against the archive and verifies that each nonmergeable table keeps one base address. It then restores the four relocation bytes per reference to their original zero values and compares every function byte. The two Keccak functions also match across compilers. The other seven match their respective archive builds.

This ties the [compiled schedule review](https://github.com/billlza/q-periapt/blob/04f41045f757ee3fd8522c3ae3c190f14f7b62fa/research/mlkem-forward-ntt/simd/evidence/20261216-chained-dispatch/SCHEDULE.md) to the eight arithmetic, codec and permutation bodies in the retained images. The ninth operator samples the public matrix. The check concerns linked code and constants. It does not test timing or cover the surrounding decapsulation path.

After extracting the paired x86 archive, reproduce the [receipt](linked_identity.json) without executing any artifact.

```sh
python3 -IB linked_identity.py.txt host5 | cmp - linked_identity.json
```
