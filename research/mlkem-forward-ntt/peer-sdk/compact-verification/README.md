# Compact release code comparison and existing CT scope

## Apple arm64

The control and candidate are the #255 and #256 SDK sources respectively. The same Apple arm64 machine and Rust 1.98.1 built separate release executables with ThinLTO, one codegen unit and overflow checks enabled. Each uses an isolated copy of the SDK Compact code. Both checked 1,536 public products on 24 input points. Run `bash rebuild.sh` in this directory on a macOS arm64 checkout containing both commits with Xcode command line tools and the Rust toolchain installed. The script leaves its printed temporary build directory available for review.

The two object files contain identical 3,020-byte method bodies for CompactTable::mul_base_clamped with matching 27 relocation records. External references use the linker symbol. Anonymous constant references use a digest of the referenced literal span, since the compiler assigns different local numbers. The two linked method bodies differ at 34 bytes, all within the 4-byte words referenced by these relocations. identity.txt records the first build and repeat.txt records a separate clean build. Full-file digests and linked addresses vary across rebuilds. The object method and relocation digests stayed the same. This checks code generation for this method in this harness. It does not cover transitively called code or establish a side-channel property of the complete SDK.

The msrv directory contains the Rust 1.90.0 run of the same paired benchmark as ../compact-pairs. Regenerate results with `python3 -I -S -B ../compact-pairs/replay.py msrv/raw.log`. Setup, setup + 2 and setup + 8 have median elapsed reductions of 32.3494%, 18.9123% and 8.9316%. rowtests.txt records release unit tests and Clippy with warnings denied for the extracted SDK method and test in Rust 1.98.1, then 1.90.0. The build directory is redacted. These are single-host measurements.

## Linux conformance reports

The pr-253 directory preserves selected lines of three completed GitHub job logs, with timestamps removed, for the shared test merge 575aad5214a48ccd305ffb415faf1663ddb16475. The x86-64 and arm64 jobs ran ct_verify followed by control and probe pairs for 512, 768 and 1024. On both targets, the observed error counts in order are 0, 1, 0, 1, 0, 1, 0. Each nonzero count belongs to a deliberate control. The original jobs retained no runtime provider string in the public summaries. The independent AVX2 gate reported all three passes and retained an artifact digest.

This evidence concerns the composition primitives and expanded-key decapsulation on #253. It excludes the new prepared encapsulation path. The proposed retention changes in #257 apply to future runs. No missing provider logs, binary digests or measurements have been inferred.
