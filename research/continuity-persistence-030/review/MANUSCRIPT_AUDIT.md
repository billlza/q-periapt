# Manuscript numbers and their scope

The paper branch and its distributed PDF were checked at
`2d360085c7265ef549992c9b856c53bdfc37ea23`. The PDF has 133 pages and
SHA-256 `503f06bd6f0971b9ae274107d044cf3bbd09e408da84398a5911a6090b7da375`.
The latency, matched, reference and retry-readiness analysis programs all
regenerated their recorded results. The checks also reconstructed the common
request sets from the original report. [Machine-readable audit](evidence/manuscript-service-audit.json)

The desktop review copy has SHA-256
`cd86232619e0d2ed81395eade4e21de72482966555b90e5ad2d81754ad4f79aa`
and includes an attachment named `Content Credentials`. Extracting all 133
pages with Poppler's layout mode produced identical text from both copies
(SHA-256 `0fbc33bbd2d79d1c2b1d0dc19cd1de0646f6a9737514e58b8d5513757fd0c433`).
Rendering pages 99 and 104 at the same dimensions also produced identical
images. The archive contains the paper branch's PDF.

## Two artifact descriptions to reconcile

Line 11 of the latency artifact README refers to 42 matched-service traces.
The paper's current experiment contains seven profiles on seven schedules,
giving 49 rows and 98 separate endpoint captures. Use 49 if that sentence
refers to the current comparison. If it refers to an earlier six-profile run,
identify its revision and explain the missing profile. The retry comparison
has its own 28 executions, comprising 14 paired cases. The earlier component
comparison has 35 profile–schedule combinations and 420 snapshots. All three
inventories reproduced. [Latency README](https://github.com/billlza/q-periapt/blob/2d360085c7265ef549992c9b856c53bdfc37ea23/paper/continuity/artifacts/latency/README.md#L9-L11)

Line 93 of the same README quotes the `stat -f` label `ext2/ext3`. The
environment record also contains `findmnt -T` for the measured journal path,
which identifies the `/workspace` mount as ext4. Name ext4 as the mounted
filesystem and retain both probe outputs for reproduction.
[Recorded mount and filesystem probes](https://github.com/billlza/q-periapt/blob/2d360085c7265ef549992c9b856c53bdfc37ea23/paper/continuity/artifacts/latency/results/358b/delivery-environment.json)

## Where the latency timer stops

Table 18 on page 104 agrees with all 256 raw rows from 16 session pairs.
Wall time averages 24.531 ms with a median of 17.007 ms and an empirical P99
of 200.311 ms. The nearest-rank P99 is observation 254 of 256. Each row's
sender and receiver times sum exactly in nanoseconds. These are repeated
messages within sessions. The sample P99 describes this run and supplies
no deployment tail-latency guarantee.

The run used native source `358b921a`, a virtualized Linux host pinned
to one logical CPU and two file journals. It timed ID allocation through the
return of committed receiver plaintext. Application consumption, ACK, network
transport and rekey lie outside it. The accompanying syscall trace was denied
by the host. Its recorded dynamic sync count is null. A concise table caption
could name the endpoint explicitly as “ID allocation to committed receiver
plaintext.” Table 17's six timing rows are means from 1,600 warmed primitive
calls per operation. The historical provider versions belong with those data.
The paper used mlkem-native 2.0.0 and fips204 0.4.6. The measured 0.3.0
candidate uses mlkem-native 2.1.0 and fips204 0.5.0, with its own released
control, sender-confirmation timer and hardware. Keep the provider versions
that produced each table with the table. [Manuscript measurement method](https://github.com/billlza/q-periapt/blob/2d360085c7265ef549992c9b856c53bdfc37ea23/paper/continuity/latency.tex)
· [Service dependency audit](../service/dependencies/versions.json)

For a 0.3.0 performance statement, report the pooled result and the number
of paired blocks reaching the target for the same candidate and profile.
The independent replication unit is the paired block. A pooled median mixes
the individual messages, so it can cross a threshold that most paired block
medians miss. Selecting the fastest row from each of several treatments
would describe a combination that no released-control comparison tested.

## Which requests are counted

Table 13 on page 99 fixes 2,048 offered requests and directed opportunities.
For the alternating schedule the two native budgets admitted 687 and 717
requests after capture, while the reference profiles admitted 2,047. The
columns with 63/687, 127/717 and 172/2,047 describe their own exposure and
service histories. If comparing exposure on identical admitted request IDs,
use the 687 IDs that all seven profiles admitted on that schedule. Across all
seven profiles the one-way schedule has only 31 such IDs. Admission and
capture interfaces still differ, and FIFO favors earlier requests. Keep the
per-profile delivery and backlog beside any common-ID comparison.
[Per-schedule intersections and predictor counts](COMMON_REQUESTS.json)

Page 100 reports 30 fewer deliveries when the native budget falls from 64
to 32 on the alternating schedule. The stated 4.18% is the relative change
from 718 to 688 deliveries. As a fraction of the 2,048 opportunities the
delivery yield falls from 35.06% to 33.59%, a difference of 1.46 percentage
points before rounding. Naming the denominator would make the sentence
unambiguous. Table 14's 14,219 and 14,579 calls count the journal backend's
`sync_data` calls across both endpoints. Table 16's retry experiment raises
them to 20,015 and 20,255 with more deliveries. Describe these as backend
calls whenever discussing drive-level flush counts or comparing operating
systems. [Execution records and accounting](https://github.com/billlza/q-periapt/blob/2d360085c7265ef549992c9b856c53bdfc37ea23/paper/continuity/artifacts/retry-readiness/analysis.json)

## What the proofs and experiments establish

The main symbolic secrecy lemma and its 24 reused dependencies verified.
The inventory has 27 verified and 13 incomplete queries, including eleven
execution witnesses. The computational claim concerns one designated send
and its stated acquisition, reservation and disclosure conditions. Retaining
the original signing inputs, pins and image bytes supports implementation
correspondence. The service measurements alone establish no new secrecy
theorem. [Symbolic inventory](evidence/symbolic-replay.json)

When presenting the storage experiment, map the paper's first durable save
to the recoverable record of the original journal. An ordering call can
complete while its writes are still volatile. A completed full sync certifies
durability under the storage contract, and an interrupted final sync can
already have installed the target. The service's signed Witness traffic,
application callbacks and physical timing have their own observer. They
need their own correspondence argument if the paper's observer is extended
to reveal those events. In particular the same-device experiment gives all
members of a failed flush the same error, and each caller can measure its
own delay. Host timing is expressly outside the original private-computation
interface. An isolation claim about tenants observing one another's disk
activity would require its own leakage specification and analysis.
[Manuscript security model](https://github.com/billlza/q-periapt/blob/2d360085c7265ef549992c9b856c53bdfc37ea23/paper/continuity/security-model.tex#L276)
