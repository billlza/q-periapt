# Research NTT qualification on current main

The current-main integration retains all eight research blobs from PR #221.
The original three-profile AVX2/UBSan qualification passes with 8,323,072
signed twiddle products, 324 polynomials and 180 ACVP cases per backend.
Every parameter set and KEM operation calls the candidate NTT. The retained
compiler and runtime stderr is empty. No benchmark was run in this qualification.

The actual local source is 4b9eac96b74d5fb1b2d7697e80c5c70d03aed5fd.
Its published counterpart is [c2680d10](https://github.com/billlza/q-periapt/commit/c2680d10ab2f5883af80518035613a4a867f56c6); both complete trees are
dc1a1dd87b372d49295ea6da61a97f76674adcdc. The original source identifiers
and raw records are retained. This packet is an evidence-only descendant.
