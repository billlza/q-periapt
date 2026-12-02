<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# mlkem-native provenance

- Upstream: `https://github.com/pq-code-package/mlkem-native`
- Release: `v2.1.0`, published 2026-11-26
- Commit: `4d69d6b0358e678e3a694ea1bb8404a41770f68e`
- Tag status: unsigned lightweight tag
- Immutable archive URL:
  `https://github.com/pq-code-package/mlkem-native/archive/4d69d6b0358e678e3a694ea1bb8404a41770f68e.tar.gz`
- Immutable archive SHA-256:
  `679a75ea434f5fde5bbb5ff6e08a17bda13d7bfbb0b89220c0a721b6832b70b7`
- Upstream `LICENSE` SHA-256:
  `1c730e3c2cd4f70e058519ef3e910d8bdd4ed822ae2ce689f3c63d32fc52314b`
- `git archive --format=tar HEAD mlkem` SHA-256:
  `c26e6378cf8423b59a7025b0298d07514579fb40af883ffd41dc01bcff0e55c8`
- Vendored subtree: upstream `mlkem/`, 145 regular files, no symlinks

The Git tag and commit have no cryptographic signature. The full commit ID and
archive hash above are therefore the trust anchors for this import. The
per-file inventory in `INVENTORY.sha256` is generated from the verified
archive and is checked independently by `scripts/verify-vendor.py`.

The vendored subtree is byte-for-byte upstream source. Q-Periapt integration
code lives only under this crate's `src/` directory; upstream files are not
patched. Updating the pinned revision requires changing the constants in the
update and verification scripts, reviewing the upstream diff and assurance
boundary, regenerating this document, and rerunning the complete release
verification.
