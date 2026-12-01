# Full-service experiment

The reference uses the released 0.2.0 lock and ten verified source archives.
The treatment applies only the selected implementation changes to those inputs.
Both build the same public-owner observer, real TLS, application effect writer
and signed TCP Witness with Rust 1.98.1, release optimization, and warnings
denied. The historical compact-intent format is a diagnostic treatment. The
candidate writes the original full-length encrypted journal and intent format.
Fresh fixtures and equal work are required in each arm.
The machine-readable registry specifies each workload, block count, lane
count and application store. [Registered designs](designs.json)

## Measurements fixed before the qualification run

* The low-load latency is the elapsed time of a confirmed 1,024-byte epoch-one
  send with 32 bytes of associated data. The release workload has eight such
  observations per cohort, ordinary deliveries across two epochs, and explicit
  restart, unknown result, and cancellation controls. The start and end are the
  same as the earlier serial comparison. ID allocation and the additional
  status probe are outside this particular latency stratum.
* Primary concurrent load is four continuously active enrolled sender/receiver
  pairs on one host and volume. Every witnessed pair uses the same signed TCP
  Witness server and database. Each lane submits 24 real requests. The timed
  window starts before admitting work and ends with the last durable sender
  status and delivered peer receipt. The workload includes ID allocation, TLS,
  one mid-stream rekey per lane, the durable host effect and both owners'
  acknowledgements. Provisioning and post-run reopening/readback are separate.
  There is one outstanding request per lane. This measures equal closed-loop
  concurrency in both arms. A single owner's serial admission and an open-loop
  queue have different service models.
* Run eight paired blocks in each protection profile. Reverse arm order on
  alternate blocks and reverse the order for the other profile. Run only one
  measured process at a time. Eight-lane results use four further paired blocks
  as a sensitivity check. Preserve faults, timeouts and incomplete submissions.
* Report pooled serial median and pooled confirmed deliveries divided by the sum
  of wall intervals per arm. Report ratios and each paired block. To accept
  either target require its pooled point estimate and at least seven of the
  eight paired blocks to meet the threshold in each profile (one-sided sign
  probability 9/256 under independent blocks with target median). The thresholds
  are candidate/control latency at most 0.70 and throughput at least 2.00.
  These are host- and workload-specific. No p99 estimate was specified.
* Independent readback verifies every individual effect, original ID, epoch and
  canonical payload against the receiver's persisted bytes and the reopened
  sender. The historical validator independently checks the full serial cohorts.
  Witness queries, signed advances, and both immediate two-phase journal
  transactions remain part of every measured delivery.

## Attribution and application sensitivity

After the primary experiment and before collecting any one-lane runs, we added
a serial comparison timed from the application offer. It uses the exact
concurrent executable with one lane and eight counterbalanced pairs per
profile. The four 1,024-byte epoch-one observations in each 24-message window
start before payload preparation and ID allocation, and end after the peer
receipt and the durable sender status check. Use the same 0.70 limit and
seven-of-eight rule. This additional measurement has its own control and
does not replace either primary outcome.

After the component screen, the dependency-updated treatment uses the
prepared signer alone and the selected new dependency graph. Its matched
release control remains the same 0.2.0 binary. Before collecting this
treatment we scheduled eight new paired blocks per profile for each of the
primary, application-offer and shared-owner comparisons. The deployment
comparison includes the dependency changes in the treatment. Attributing a
change to any individual upgraded crate would require a separate contrast.
The thresholds, application payloads, queueing and recovery boundaries are
the same as above.

After checking the new redb header behavior and cross-compiling the platform
adapters, we registered another eight paired blocks per profile in each of
the three workloads at product revision `7705db47f31df65b2b856a00b9d88a2849eea331`.
The released executable, dependency lock, workload, effect readback and
thresholds are the same. The earlier measurements are retained separately.

The primary four-lane local regression motivated a separate four-arm screen,
registered before collecting its samples. The release, prepared signer alone,
public roster verification memo alone and combined candidate run in a
four-period balanced crossover on the local profile at serial and four lanes.
Each arm occupies each order position once per concurrency level. This screen
can identify whether either component warrants another qualification run.

An additional topology, specified before its first measurement, uses four
concurrent application callers sharing one installed sender, one receiver and
one session. Each submits six distinct 1 KiB messages with 32 B associated
data to a bounded four-slot FIFO and waits for its own authenticated delivery
ID before its next submission. All four first offers are admitted before the
owner starts. The owner uses the ordinary unary TLS service, commits the real
effect and verifies sender status before replying. The window includes caller
admission, all replies, and rekey halfway through 24 sends. Eight paired blocks
per profile use the same 2× and seven-of-eight throughput target. This tests a
shared owner with concurrent demand as a separate workload from four owner
pairs.

A further six diagnostic blocks compare the full image, shadow compaction, and
compact storage. Shadow executes the full splice including entropy and AEAD
and discards the result, persisting the same full wire as the control. Each of
the six orders is executed in both profiles. Timers on a scope include their
children and must not be added together. This ablation distinguishes encoding
work from changing the durable bytes. The original four-block discrepancy can
also contain system variability.

The separate mailbox comparison uses four paired blocks at serial and C4.
Both arms compile the exact native reference-application Mailbox source, with
its original-journal binding, bounded inbox, conflict checks and immediate
two-phase database commit even on replay. The physical store is reopened and
its rows read back outside the timed interval. Comparisons between the two
file-backed arms are primary. Mailbox results assess a deployed application
choice and must keep their own control. Counts from different application
stores must not be used as an engine speedup.

A macOS-only I/O pilot changes the file-data cache hint for the protected
redb descriptor and otherwise uses the identical candidate, filesystem effects,
full syncs and two-phase commits. Two opposite-order pairs in each profile
screen both serial and C4. This pilot cannot establish either target. The
ordinary build keeps the operating system's cache policy. Apple documents
the descriptor hint separately from forced durable synchronization. [Apple
fcntl(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fcntl.2.html)
