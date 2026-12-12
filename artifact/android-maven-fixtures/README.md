# Retained Maven Central rate-limit diagnostic

`classpath-429.stdout.gz` and `classpath-429.stderr` retain the original `full`
streams from the Android SDK preparation in PR #229, head
`afff2e65029001ebef0e976660c038f4379ceac5`:

- Workflow run: https://github.com/billlza/q-periapt/actions/runs/49009028101
- Job: https://github.com/billlza/q-periapt/actions/runs/49009028101/job/150752276425
- Artifact: `16634451022`, 6,455,241 bytes.
- Artifact SHA-256: `3c8fcc0d19fb960f875190ba3239ae19d0e06d42cbef9a194a230c34024214d6`.
- Stdout SHA-256: `16480c1d82a4a25eb5f9d909c8a151e5edf39f31ab70c1f9c39301d0f58b2aa9`.
- Stdout gzip SHA-256: `f5346a419682d6a3de981e0df645d087665fcbaab4583cadff3770755444c96f`.
- Stderr SHA-256: `67b4fc6652009af83b250c9c59e553b291c4bfdaec6d7f0730b92e1a1cf77501`.

The 281-byte stdout is stored as a 209-byte deterministic gzip stream with
an empty filename and `mtime=0`. Decompression preserves its original bytes,
including the trailing space emitted by Gradle. The test checks both hashes.

Gradle fails while configuring the root classpath. Every reported transport
failure is HTTP 429 from the original Maven Central origin. No product task
has started. The fixture tests admission of this specific download failure
and rejection of mixed build, warning, verification, origin and HTTP errors.
It is a failure diagnostic, not successful package or runtime evidence.
