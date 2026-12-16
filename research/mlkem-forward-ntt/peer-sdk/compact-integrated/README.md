# Compact column update inside SDK encapsulation

The two checked SDK revisions differ only in the way the Compact table advances between columns. The isolated benchmark from run 49891106004 excludes the rest of the SDK. This follow-up compares the two revisions inside the same release test executable, then builds it again with their enum slots and function placement reversed. The extra slot and the instrumentation exist only in the temporary runner checkout.

Each layout uses two fixed seeds, each with 32 balanced pairs per workload. Warm measures batches of 64 encapsulations with the table ready. The other batches include creation and release of the peer object and Compact table. Each pair uses equal public inputs. After timing, direct encapsulation checks every ciphertext and shared secret. The timer includes the existing test generator's byte copies and excludes system entropy acquisition. Source and executable hashes are checked on both sides of the experiment.

Summary columns give workload, layout, seed, old and new per-call microseconds, median paired percentage reduction, old-first reduction, new-first reduction, positive blocks and total blocks. Positive values favor the new code. The verifier admits both layouts together. Use `python3 -I -S -B verify.py <artifact-directory>` to replay the results.
