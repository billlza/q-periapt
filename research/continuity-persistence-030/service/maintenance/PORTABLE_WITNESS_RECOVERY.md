# Portable Witness request recovery

The standalone Witness at `8d7d2317e206fbc763de7a20044077e84c11ac09` reads its host configuration under the original exclusive file lock on each supported platform. All frames enter the same request handler. It verifies the configured identity twice, opens the original anchor, and completes the existing signed operation and storage barriers. A clean host database supplies a read-only view. An interrupted two-phase writer recovers on the same admitted file. A successful reply requires the host close and unlock to finish. [Source changes, recorded data and replay](evidence/20261205-portable-witness/STUDY.zip)

## Normal service

A current signed query against the earlier Linux service at `b0fe0fec` changed the bytes and modification time of the clean host file. The same regression verified the signature from the new real server, read the original inode and bytes, and observed the original modification time. On macOS and Linux the storage tests also forced an actual writable recovery and failed the first host shutdown sync both before and after the native call. Both cases withheld the result and a separate process reopened the original committed value of 17.

The original 30-second exchange continued through a killed Witness and a lost acknowledgement. On each platform the two original protected keys survived, the session reached epoch two, the restarted server returned all 449 replies, and three receiver files matched the original payloads. The Linux run used four native clients freshly built from the published 0.2.1 source and its original redb 4.3.0 lock. Both runs used the installed independent reference and cryptography 51.0.1. [Exchange and native test results](evidence/20261205-portable-witness/RESULT.json)

| Host | CLI rekey, s | Native rekey, s | Reverse confirmed delivery, s | Host-store tests | Reference application tests |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS arm64 / APFS | 6.119 | 5.186 | 3.063 | 97 | 183 |
| Ubuntu arm64 / ext4 | 1.076 | 0.878 | 0.485 | 86 | 183 |

The initial Linux test driver reused Cargo output directories across two separate source trees. Its test list contained the old observation case. The retained run used separate, initially empty output directories, verified all 86 actual host registrations and 183 reference tests, and repeated the signed TCP comparison. The macOS host run included a nested one-case subprocess. Its top-level binary registered and completed 97 distinct cases. The Windows x86-64 test executable compiled and linked as PE32+ and contains the recovery regressions. The BILL workstation was offline during this qualification. Its prior 0.2.1 NTFS acceptance has its own release evidence.

The previous four-cell performance study and the volume interval measurements remain the measurements of their respective source revisions. The new timings qualify the request lifecycle under the original individual deadlines. [Registered service workload](READ_ONLY_WITNESS_RECOVERY.md) · [Native volume timing](VOLUME_COMPLETION_TIME.md)

The archive SHA-256 is `a98636a244ea4125b1af9e89e95e1f59ab8a590969d8316b85ac7d53c968e652`. Extract it and run `python3 -I -S -B verify.py`. Use `--git-checkout` with a checkout containing the selected commit to verify the original readers and product blobs.
