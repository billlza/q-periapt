# Ordered shutdown in the standalone Witness

The macOS `q-periapt-continuity-witness serve` command reopens its host configuration and anchor database for every signed frame. Overlapping the original shutdowns brought CLI rekey time from 11.294 to 9.557 seconds in the first pair and from 11.271 to 9.635 seconds in the reverse-order pair. Both native rekeys and both reverse deliveries also completed sooner. The control was `e30340ed6edcd78f43b9e57e278ce1227af5ce44` and the tested change was `36ee5051d385468b5f527f2008de6027de0d839e`. The registered operation deadline was 30 seconds. [Original clock records, executable identities, public receiver files and source bundle](evidence/20261204-formal-witness-close/normal-entrypoint.zip)

## Where the time went

Two diagnostic builds ran the same native command and independent application peer on the Mac16,5 on AC power. Each run killed the first Witness process, reopened the same files with the original keys, completed the rekeys and read back all three application files. Each observation covers the gracefully stopped replacement process and all of its 449 successful requests. Its elapsed time per frame averaged 44.584 ms in the first build. The two intervals at the ends of the host and anchor scopes together contained 58.47% of that time.

The second build timed both Rust destructors directly at those scope exits. It measured 44.272 ms per frame, including 12.970 ms closing the anchor database and 12.398 ms closing the host database. Together the two closes occupied 57.30% of elapsed handler time. Opening the host database took 7.324 ms, opening the anchor store took 8.932 ms, and the already-open anchor's signed command took 1.771 ms. The two fresh host configuration checks took 0.046 and 0.019 ms. These averages describe the original signed frame mix in this exchange. [Data inventory](evidence/20261204-formal-witness-close/INVENTORY.json)

## Change and observed outcome

The candidate starts an additional scoped worker after a valid request has produced its response. That worker drops the anchor owner. The caller runs the host database's original shutdown and waits at its existing file unlock until the anchor shutdown completes. On this standalone entry point both owners finished before the request handler returned the reply. Its callback returns response bytes and releases its read transactions before leaving the callback. The normal per-request file admission, host identity, signer and persisted image checks run at their original boundaries. The original durable updates and both database shutdowns still call their storage backends.

An independent process tried the host database after shutdown had reached the lock release. It observed exclusive ownership until the preceding close was released, then reopened the committed marker. Separate tests exercised a disconnected completion signal, an operation error and a non-resource worker creation error. Injected resource refusals exercised both permitted serial fallbacks using two real database owners. The candidate passed all 89 host-store library tests and the 15 focused Witness tests. Both affected crates passed formatting and strict Clippy checks. [Product, source checks and original transcripts](evidence/20261204-formal-witness-close/normal-entrypoint.zip)

| Execution order | CLI rekey, s | Native rekey, s | Reverse delivery, s |
| --- | ---: | ---: | ---: |
| Control A | 11.294 | 10.488 | 5.986 |
| Candidate A | 9.557 | 9.075 | 5.239 |
| Candidate B | 9.635 | 9.091 | 5.347 |
| Control B | 11.271 | 10.486 | 6.064 |

All four runs preserved the original keys through the process kill, reached epoch two, reopened the three expected receiver files, and returned 449 responses to 449 accepted frames in the replacement process. The native clients and independent peer were common to both arms. Relative to its paired control, the candidate reduced CLI rekey time by 15.38% and 14.51%, native rekey time by 13.47% and 13.30%, and reverse delivery time by 12.47% and 11.82%. These two paired observations apply to the standalone macOS exchange. The one-pair service median and four-pair throughput use a different workload. [Registered service results](QUALIFIED_SOURCE.md)

A later regression test held an original host write transaction across the callback boundary of the new generic helper. At `36ee5051` the helper returned success while that transaction still held the file lock. The standalone command measured above does not retain such a transaction. The follow-up source `83fea9ef4c5524d5740cbbb2a8b8ed22eed1d81a` restricts the host callback to read transactions and checks the storage backend’s actual unlock result before returning a reply.

## Replacing the Witness on an existing installation

Two further executions tested the qualified 0.2.1 source `189463d2` and the candidate on the same on-disk state. In each direction, the first executable provisioned the host, enrolled the devices and served the original session. After losing an actual acknowledgement, the operator killed that process and selected the other executable for the existing pin check, restarted service and original enrollment retry. The native clients stayed on 0.2.1. The kernel-reported executable paths, file digests and two process identities were checked for each run. [Replacement design, original operators and transcripts](evidence/20261204-formal-witness-close/replacement.zip)

Both directions preserved the two protected key-file digests, recovered the original pending delivery, reached epoch two and reopened the three expected application files. Each replacement process returned 449 responses to 449 accepted requests with zero operation errors. All six timed operations completed within 30 seconds. The two replacements exercised compatibility while native regression tests were running. The paired timings above came from their separate registered windows. [Evidence inventory](evidence/20261204-formal-witness-close/REPLACEMENT.json)

## Native regression on the measured commit

The candidate was rebuilt on macOS arm64 and in an Ubuntu 24.04 arm64 guest with Rust 1.98.1. Both package suites used their original checked-in locks and completed with zero failed, ignored or filtered cases. The Linux reference build used the pinned OpenSSL 3.5.9 source. The shutdown scheduling change is enabled on macOS. The Linux runs exercise the shared admission and request code on the original serial path. [Original native build and test records](evidence/20261204-formal-witness-close/native-coverage.zip) · [Independent name-by-name replay](formal_close_coverage.py)

| Target | macOS | Ubuntu arm64 |
| --- | ---: | ---: |
| Engine library | 1,471 | 1,471 |
| Reference application, all targets | 183 | 183 |
| Host-store library | 89 | 73 |

Run `python3 -I -S -B formal_close_replay.py` in this directory for the recorded measurements. Supply `--product-repo PATH` with a checkout containing the candidate commit for the additional Git source and bundle check. [Reader](formal_close_replay.py)

The corrected source and its fresh validation are available in the [host unlock study](WITNESS_CLOSE_CONFIRMATION.md).
