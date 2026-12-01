# Group commit for already consumed messages

The research overlay accepts two to 32 authenticated acknowledgements for
distinct sessions on one local journal. The ordinary caller and the batch
share the same MAC, epoch and outbox retirement logic. The owner checks each
context before committing, applies the staged changes in one journal revision
and rechecks authority before releasing the resulting floors. A malformed
member or repeated session fails the batch before persistence. Existing
floors can be read again after an uncertain return. Required-Witness owners
continue to use their established single-operation path.

The archive-backed regression establishes actual pairwise sessions and commits
consumption at all recipients. It checks that a bad last member leaves the
prior digest intact, that valid members advance one revision, and that
retrying after reopening preserves the digest and every acknowledged message
ID. Run it using the [migration workload](../upgrade/run.py). The submission
window, queue wait, cancellation and concurrent application service throughput
of a production batch scheduler have yet to be measured.

Two concurrent callers submitted authenticated ACKs to the same owner after
the original receivers had durably consumed their messages. Eight paired
windows per variant followed one warm-up pair, with order alternated. From
synchronized admission through both replies, unary retirement reached 26.72
ACKs/s and grouped retirement reached 52.61 ACKs/s. The median for the pair
changed from 73.72 ms to 36.91 ms. Revisions were two and one, respectively.
The observed 1.97× ratio applies to this ACK-only local stage. No production
queue, Witness group, connection traffic or service-level gain is inferred.
A preliminary run hit its four-message rekey requirement. The measured
fixture selected the documented budget of 32 for all 18 windows and both
variants. The source and both window timings are in
[the executable experiment](measure.py) and the [observations](evidence/RESULTS.json).

```sh
python3 research/continuity-persistence-030/group/measure.py target/upgrade-build target/group-measurements
```
