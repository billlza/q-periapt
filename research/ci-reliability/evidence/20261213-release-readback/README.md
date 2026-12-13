# Release readback — 13 December 2026

This evidence-only packet retains the original Windows public readbacks, dependency integration observations and superseded-run cancellation readback. It is based on local commit `9b8ddfcc65983befd019b985392ea25492fead75` and its published identical tree `a6f03e8ca10eb19a0abb9d99905366c4e117872c` (tree `085c262c3bbb96341f5fe50db28b0025b2e2b8e9`). The active maintenance and 0.3 qualification heads remain `a0a5c2edd2880be4b41ba4457cda24ebe02a0f16` and `a6f03e8ca10eb19a0abb9d99905366c4e117872c`. No source, workflow or qualification condition is changed by this packet.

## Windows public readback

`windows-public-readback.tar.gz` preserves all eight original files under the `windows-public-readback/` prefix. Both original GitHub ZIP archives match their published digests and pass ZIP CRC checks. The extracted JSON bytes are unchanged. All four Debug/Release receipt digests match the original native results already retained in the hosted-platform packet.

The original run is [49028217533](https://github.com/billlza/q-periapt/actions/runs/49028217533). Windows 2022 and Windows 2025 readback artifacts are [16650148360](https://github.com/billlza/q-periapt/actions/runs/49028217533/artifacts/16650148360) and [16650471865](https://github.com/billlza/q-periapt/actions/runs/49028217533/artifacts/16650471865). Their source is `9f2b3db04106f9795f7d8fd5911065e962c3f83d`, tree `8eadda4cd2157f95c4cf08f43e6402a4231387c3`, identical to workflow head `c3ee37bfed36190e171bcf9d57a420e120d626ce`. These completed readbacks qualify those original receipts. They are not measurements of the later maintenance head or the 0.3 runtime. Every original `release_claim_eligible: false` field is preserved.

## Dependency integrations and queue observations

The original merge/readback records confirm [PR #233](https://github.com/billlza/q-periapt/pull/233) merged at `64512185129f566ad81101b4a3ece18686e76fec`. The independent main integrations for [#231](https://github.com/billlza/q-periapt/pull/231), [#232](https://github.com/billlza/q-periapt/pull/232) and [#235](https://github.com/billlza/q-periapt/pull/235) preserve their selected dependency changes and match their published Git trees. Their fresh CI snapshots are retained with the original observation times. The recorded offline metadata attempts stopped because the local index lacked Serde; no local metadata pass is claimed.

The cancellation readback confirms superseded source run [49028214001](https://github.com/billlza/q-periapt/actions/runs/49028214001) completed as cancelled and retained six unexpired artifacts. It also records the new #240/#228 heads and their checks as observed on 13 December 2026. These are point-in-time snapshots; queued or running checks are not successful checks.

## Reference lifecycle duration and artifact volume

The original successful root-continuation job [150805709166](https://github.com/billlza/q-periapt/actions/runs/49028214001/job/150805709166) completed its build/cohort step in 13m57s and its upload in 2m56s. The upload log reports 176,668 files and 697,376,538 bytes. The full job took 18m28s. The original log is retained losslessly as gzip.

The separate #221 job [150799159762](https://github.com/billlza/q-periapt/actions/runs/49026197162/job/150799159762) has an authenticated-UI observation of the explicit one-hour execution-limit annotation. Its upload reported 146,917 files and reached 134,217,728 bytes before termination. The two file counts are observations from different executions. Without an archive census, they do not establish a subset relation, common file membership or a per-directory breakdown. The successful 697 MB archive could not be downloaded through the available connector/browser path; this packet contains no invented archive census.

The source review confirms both Cargo build caches are outside the uploaded path. The unchanged continuation dispatcher expands into 200 lifecycle profiles. Every counterpart call retains input/output, and each completed ordinary Witness RPC additionally retains request/reply. This identifies a plausible source of substantial transcript fanout; it does not measure its exact share. The source differences do not support attributing the root-cohort duration to the session CLI verification cache, whose scope is not entered by this lifecycle driver. No timeout increase, omitted scenario, transcript deletion or unmeasured speedup is proposed as an established fix.

## Remaining 0.3 release identity work

At the recorded 0.3 source, `Cargo.toml` still selects version `0.2.1`. The Apple producer (`artifact/apple_sdk_profile.py`) selects `sdk-021`, version `0.2.1` and its matching archive name; the Rust maintenance producer (`artifact/rust_sdk_maintenance.py`) also selects `0.2.1`. `artifact/continuity_release_manifest.py` admits only `0.2.0` and `0.2.1`. A 0.3 release therefore needs its coordinated package identities, specification/package graph and release profile, followed by the existing source-bound package qualification and publication/readback transaction. Passing development CI alone does not change those package identities.

The self-developed NTT and Keccak implementations remain explicit Linux research profiles in #228; the product build selection is unchanged. [PR #224](https://github.com/billlza/q-periapt/pull/224) is the ordered database-sync research candidate, whose recorded adoption conditions were not met. It remains separate from the selected release scope. This packet adds no external-review prerequisite or new research gate, and changes no manuscript.

## Integrity

`MANIFEST.json` records every original-to-retained mapping, all eight tar members and their original hashes, the uncompressed tar hash, source identities and retained-file hashes. Gzip timestamps and tar metadata are fixed for reproducible compression. All eight member contents were independently reopened from the generated archive and compared byte-for-byte to their originals. `SHA256SUMS` covers every retained file except itself.
