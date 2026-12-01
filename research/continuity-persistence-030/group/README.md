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
