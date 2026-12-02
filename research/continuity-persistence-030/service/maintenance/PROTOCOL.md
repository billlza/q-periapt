# 0.2.1 and 0.3.0 full-service comparison

The release control is the installed, digest-checked 0.2.0 distribution. The maintenance arm runs the default 0.2.1 implementation. The 0.3.0 treatment changes when a contended file registers for a shared flush. Compare it both with 0.2.0 and with a fresh run of the same maintenance binaries. The higher research targets against 0.2.1 are a further 30% reduction in offered latency and twice its confirmed throughput. Each target has its own decision in each storage profile.

Use the previously registered workload and acceptance thresholds. Eight alternating paired blocks per profile compare a 1 KiB application offer through durable confirmation at one pair, and 96 confirmed messages including four rekeys across four independent pairs. The Witness profile uses a shared signed TCP service. A target requires both the pooled result and at least seven paired blocks. Record the actual wall interval, every original ID and the reopened recipient effects. The earlier serial timer and the four-caller single-session topology have separate denominators. [Workload definitions](../PROTOCOL.md)

## Shared-flush treatment

0.2.1 admits a contended file after its own kernel push completes. A push still in progress at the snapshot misses that round. The candidate admits it earlier, then freezes a bounded set and waits for every registered push to finish before starting the full flush. Each caller observes its own push outcome. Admission after the snapshot belongs to the next full flush. An unwinding caller signals a failed push. An unwinding driver wakes its round with an error. A full queue keeps the independent per-file operation. This experiment keeps the exact journal contents, redb transaction boundaries, Witness requests and five signed Advances of the maintenance arm.

A file can be acknowledged only when its push succeeded and the subsequent full flush of its verified device succeeded. A separate, uncontended full flush establishes completion for its own file directly. The experiment can lose time waiting for a slow member. The timing runs test whether the additional overlap helps on the measured volume.

The storage selector requires macOS local APFS with a verified, internal single Apple SSD. Keep real device selection enabled in every arm. The captures distinguish redb operations from same-device ordering barriers, owned-commit full completions, eligible full requests and executed full flushes. The latter are OS operations. [Maintenance workload input digests](observer-inputs.json) · [Research patch](../preenrolled-drains.patch)


## Replaying a comparison

Use the input manifest from the same experiment and its registered SHA-256. Run the following commands from this directory with the input files from a comparison bundle.

    python3 compare.py verify inputs.json --pin "$INPUTS_SHA256" offered.zip
    python3 compare.py verify inputs.json --pin "$INPUTS_SHA256" throughput.zip

The verifier reports the durable application effects, individual paired ratios, pooled ratio and gate decision for each protection profile. Replaying a public archive uses Python 3.12 or newer. Repeating the timings also requires the named Mac storage topology and the original real service binaries.

## Separate experiment with the final redb flush

The terminal-full treatment starts again from the 0.2.1 scheduler. A normal owned two-phase write first orders the inactive slot, then selects it and calls a full-device sync inside redb. On return, the owner accepts that full sync only if the same file has had no subsequent data or length mutation. A per-file mutex spans each write, resize and qualifying full sync, including failed writes. A mutation invalidates the earlier completion. If a file changed, the owner waits for another successful full sync before returning. Initial conversion, growth and shrink operations retain conservative synchronization. The public journal intent, both redb commits, application effect and signed Witness exchanges retain their original boundaries.

Compare this isolated treatment with fresh 0.2.0 and 0.2.1 controls using the same one-pair and four-pair workload, eight counterbalanced blocks and the same decision thresholds. The predicted change for the normal two-sync owned transaction is one ordering barrier and one full completion, down from two ordering barriers and one full completion. Measure the actual OS operations and the end-to-end effect independently. Keep this comparison separate from early enrolment. Its source pins, process cuts and concurrent failed-write test identify the specific implementation being evaluated. [Pinned inputs](terminal-inputs.json) · [Storage change](../terminal-full.patch)

After collecting all five paired comparisons, run `python3 results.py BUNDLE_ROOT` to replay the ten archives, the altered-record controls and the final CSV-independent metrics. The reader compares every regenerated result with its stored receipt.

The mobile check starts from a completed host mixed-version proof and the original release workload's Android executable. `android_upgrade.py --help` lists the source-qualified workload, NDK r29, Cargo cache and selected physical device inputs. The device generates its own enrollment material, acknowledges its original application record on reopening and removes the temporary USB forward and device fixture. Its output records the digest of both installed ARM64 programs and the candidate revision.
