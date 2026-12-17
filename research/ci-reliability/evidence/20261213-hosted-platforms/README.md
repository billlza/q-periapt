# Hosted platform qualifications, 13 December 2026

## Windows native lifecycle

All four native profiles in [run 49028217533](https://github.com/billlza/q-periapt/actions/runs/49028217533) succeeded: Windows 2022 and Windows 2025, each in debug and release. The original `owned_connection` suite passes 3/3 and the original C-owner suite passes 10/10 in every profile. Their unmodified command receipts return zero. The selected original stdout/stderr and `RESULT.json` records are retained here.

These Windows records bind head `c3ee37bfed36190e171bcf9d57a420e120d626ce` (#240), actual checkout `9f2b3db04106f9795f7d8fd5911065e962c3f83d`, and tree `8eadda4cd2157f95c4cf08f43e6402a4231387c3`. They qualify that main-branch combination. The separate public lifecycle readback jobs remain outstanding at this snapshot. The original result scope does not grant release admission.

## Android API 35 with 16 KiB pages

The original full and minimal SDK profiles both pass on the API 35 x86_64 emulator with an observed page size of 16,384 bytes. The full profile passes all three owner/purpose-key, cancellation/input-snapshot, and signed-policy/revocation/recovery tests. The minimal profile passes its runtime-version test. Original instrumentation output, nonce-bound result JSON, proof records and stage/system-image reports are preserved.

These Android records bind head `86b0282f0a6cdd93d2b4f01152d4ba8fe4524a3b` (#228), actual checkout `2997e3ee4a3ea5e613fda12a64a995e24c37e6e1`, and tree `7e0826f17125077d79c59471b31b1e4b08465cd0`. The SDK source differs from the Windows combination above; the records are kept separate. The original stage report retains `release_claim_eligible: false`, and the subsequent independent API 35/16 KiB replay remains separately observable.

## Integrity and scope

All five complete platform ZIPs were verified against GitHub's artifact sizes and SHA-256 digests; every member passed CRC. This packet preserves selected original members in deterministic gzip with an explicit member map and decoded-byte hashes. Large SDK archives and binaries are identified by their original artifact metadata and are not duplicated in Git.

`SOURCE.json` names each job, artifact, source identity and exact qualification scope. `checkout-identities.json` retains GitHub's source-tree mappings. The API snapshots record their capture point; later job transitions are not silently substituted. `SHA256SUMS` covers every other file in this packet. This evidence update changes neither runtime code nor manuscript text.
