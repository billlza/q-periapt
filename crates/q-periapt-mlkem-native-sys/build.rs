// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Compiles the pinned target-selected mlkem-native implementation with strict
//! diagnostics and hidden bridge visibility.

#[path = "src/build_support.rs"]
mod build_support;

use std::env;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

const WASM32_UNKNOWN_UNKNOWN: &str = "wasm32-unknown-unknown";
const WASM_CC_ENV: &str = "CC_wasm32_unknown_unknown";
const VENDORED_ROOT: &str = "vendor/mlkem-native";
const NATIVE_ASSEMBLY_WRAPPER: &str = "src/mlkem_bridge_asm.S";
const NATIVE_C_WRAPPER: &str = "src/mlkem_bridge_native.c";
const PORTABLE_C_WRAPPER: &str = "src/mlkem_bridge_portable.c";
const X86_C_WRAPPER: &str = "src/mlkem_bridge_x86_64.c";
const X86_ASSEMBLY_WRAPPER: &str = "src/mlkem_bridge_x86_64_asm.S";

fn apple_deployment_target(
    target: &str,
    target_os: &str,
    target_vendor: &str,
) -> Result<Option<(&'static str, String)>, Box<dyn Error>> {
    if target_vendor != "apple" {
        return Ok(None);
    }

    let expected_key = build_support::apple_deployment_target_key(target_os).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported Apple target OS {target_os:?} for target {target}"),
        )
    })?;

    println!("cargo:rerun-if-env-changed=RUSTC");
    println!("cargo:rerun-if-env-changed={expected_key}");

    let rustc = env::var_os("RUSTC")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Cargo did not provide RUSTC"))?;
    let output = Command::new(rustc)
        .args(["--print", "deployment-target", "--target", target])
        .output()
        .map_err(|source| {
            io::Error::new(
                source.kind(),
                format!("failed to query rustc deployment target for {target}: {source}"),
            )
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "rustc could not report the deployment target for {target} ({}): {}",
                output.status,
                stderr.trim()
            ),
        )
        .into());
    }

    let (key, version) = build_support::parse_apple_deployment_target(target_os, &output.stdout)
        .map_err(|source| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("rustc emitted an invalid deployment target for {target}: {source}"),
            )
        })?;
    debug_assert_eq!(key, expected_key);

    Ok(Some((expected_key, version.to_owned())))
}

fn validate_wasm_compiler(compiler: &cc::Tool) -> Result<(), Box<dyn Error>> {
    if !compiler.is_like_clang() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{WASM_CC_ENV} must select an upstream LLVM clang with the wasm32 backend"),
        )
        .into());
    }

    let mut command: Command = compiler.to_command();
    let output = command.arg("--print-targets").output().map_err(|source| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("failed to inspect the compiler selected by {WASM_CC_ENV}: {source}"),
        )
    })?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("the compiler selected by {WASM_CC_ENV} could not list its registered targets"),
        )
        .into());
    }
    let registered_targets = String::from_utf8(output.stdout).map_err(|source| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the compiler selected by {WASM_CC_ENV} emitted non-UTF-8 target data: {source}"
            ),
        )
    })?;
    if !registered_targets
        .lines()
        .any(|line| line.trim_start().starts_with("wasm32"))
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "the compiler selected by {WASM_CC_ENV} has no wasm32 backend; Apple clang is unsupported, install upstream LLVM clang and set {WASM_CC_ENV} to its absolute path"
            ),
        )
        .into());
    }
    Ok(())
}

fn wasm_compiler(target: &str) -> Result<Option<PathBuf>, Box<dyn Error>> {
    if target != WASM32_UNKNOWN_UNKNOWN {
        return Ok(None);
    }
    let compiler = env::var_os(WASM_CC_ENV)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{WASM_CC_ENV} is required for {WASM32_UNKNOWN_UNKNOWN}; set it to an absolute upstream LLVM clang path with the wasm32 backend"
                ),
            )
        })?;
    let compiler = PathBuf::from(compiler);
    if !compiler.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{WASM_CC_ENV} must be an absolute path, got {compiler:?}"),
        )
        .into());
    }
    if !compiler.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{WASM_CC_ENV} must identify a regular compiler executable"),
        )
        .into());
    }
    Ok(Some(compiler))
}

fn configured_build(
    prepared: Option<&Path>,
    apple_deployment_target: Option<&(&'static str, String)>,
    compiler: Option<&Path>,
    freestanding: bool,
    implementation: build_support::MlKemImplementation,
) -> cc::Build {
    let mut build = cc::Build::new();
    if let Some(directory) = prepared {
        build.include(directory);
    }
    build.include("src").include(VENDORED_ROOT);
    if let Some((key, version)) = apple_deployment_target {
        build.env(key, version);
    }
    if let Some(compiler) = compiler {
        build.compiler(compiler);
    }
    if freestanding {
        build.define("QPN_MLKEM_FREESTANDING", None);
    }
    if let Some(march) = implementation.aarch64_march_flag() {
        // The explicit +sha3/+nosha3 suffix is load-bearing in both
        // directions: newer Apple simulator drivers keep the default CPU's
        // sha3 feature despite a bare -march=armv8-a, and each owned AArch64
        // FIPS 202 profile must see exactly the extension state its target
        // guarantees in hardware.
        build.inherit_rustflags(false).flag(march);
    }
    if implementation == build_support::MlKemImplementation::X86_64Dispatch {
        build.inherit_rustflags(false);
        for flag in build_support::X86_BASELINE_FLAGS {
            build.flag(flag);
        }
        if build.get_compiler().is_like_gnu() {
            // Pinned cc 1.12.0 supplies this exact GNU/Linux x86-64 baseline.
            // Remove only our builder flag; defaults and environment flags
            // remain subject to the full uniqueness and ISA checks below.
            build.remove_flag("-march=x86-64");
        }
    }
    build
}

fn same_compiler_metadata(left: &cc::Tool, right: &cc::Tool) -> bool {
    let left_command = left.to_command();
    let right_command = right.to_command();
    left_command.get_program() == right_command.get_program()
        && left_command.get_args().eq(right_command.get_args())
        && left_command.get_envs().eq(right_command.get_envs())
        && left.is_like_clang() == right.is_like_clang()
        && left.is_like_gnu() == right.is_like_gnu()
        && left.is_like_msvc() == right.is_like_msvc()
}

fn validate_compiler(
    compiler: &cc::Tool,
    implementation: build_support::MlKemImplementation,
    target_os: &str,
) -> Result<(), Box<dyn Error>> {
    let family = if compiler.is_like_msvc() {
        build_support::CCompilerFamily::Msvc
    } else if compiler.is_like_clang() {
        build_support::CCompilerFamily::Clang
    } else if compiler.is_like_gnu() {
        build_support::CCompilerFamily::Gnu
    } else {
        build_support::CCompilerFamily::Unsupported
    };
    if implementation.uses_aarch64_native()
        && !build_support::compiler_family_is_supported(implementation, family)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the allowlisted AArch64 backend requires Clang or GCC",
        )
        .into());
    }
    if !build_support::compiler_family_is_supported(implementation, family) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "q-periapt-mlkem-native-sys supports only MSVC, Clang, and GCC",
        )
        .into());
    }
    if let Some(expected_march) = implementation.aarch64_march_flag() {
        let command = compiler.to_command();
        let arguments = command
            .get_args()
            .map(|argument| {
                argument.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the AArch64 native compiler arguments must be UTF-8",
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let required_platform_define = (target_os == "android").then_some("-DANDROID");
        build_support::validate_native_compiler_arguments(
            arguments.iter().copied(),
            expected_march,
            required_platform_define,
        )
        .map_err(|source| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid fixed AArch64 compiler arguments: {source}"),
            )
        })?;
    }
    if implementation == build_support::MlKemImplementation::X86_64Dispatch {
        let command = compiler.to_command();
        let arguments = command
            .get_args()
            .map(|argument| {
                argument.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "x86-64 compiler arguments must be UTF-8",
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        build_support::validate_x86_compiler_arguments(arguments.iter().copied()).map_err(
            |source| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid baseline x86-64 compiler arguments: {source}"),
                )
            },
        )?;
    }
    Ok(())
}

fn compile_native_assembly(
    prepared: Option<&Path>,
    apple_deployment_target: Option<&(&'static str, String)>,
    c_compiler: &cc::Tool,
    implementation: build_support::MlKemImplementation,
    target_os: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    let mut assembly = configured_build(
        prepared,
        apple_deployment_target,
        None,
        false,
        implementation,
    );
    let assembly_compiler = assembly.get_compiler();
    validate_compiler(&assembly_compiler, implementation, target_os)?;
    if !same_compiler_metadata(c_compiler, &assembly_compiler) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the C and assembly compiler metadata differ for the native backend",
        )
        .into());
    }
    let wrapper = if implementation == build_support::MlKemImplementation::X86_64Dispatch {
        // 2.1.0 guards the hand-written AVX2 kernels with the assembler's
        // target feature. Keep the dispatcher and all C code at baseline ISA.
        assembly.asm_flag("-mavx2");
        X86_ASSEMBLY_WRAPPER
    } else {
        NATIVE_ASSEMBLY_WRAPPER
    };
    assembly
        .warnings(true)
        .warnings_into_errors(true)
        .flag("-Wall")
        .flag("-Wextra")
        .flag("-Werror");
    if env::var("TARGET")? == "aarch64-apple-ios" {
        // Apple's device assembler rewrites these two vector clears to MOVI.16B
        // for the generic device CPU. Spell its emitted instruction explicitly
        // while preserving the complete upstream SCU and the device ISA floor.
        let expanded = String::from_utf8(assembly.clone().file(wrapper).try_expand()?)?;
        let original = "movi v24.2d, #0000000000000000";
        if expanded.lines().filter(|s| s.trim() == original).count() != 2 {
            return Err(io::Error::other("unexpected upstream iOS vector clear sites").into());
        }
        let source = PathBuf::from(
            env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("missing OUT_DIR"))?,
        )
        .join("mlkem_bridge_ios.S");
        std::fs::write(&source, expanded.replace(original, "movi v24.16b, #0"))?;
        assembly.file(source);
    } else {
        assembly.file(wrapper);
    }
    validate_compiler(&assembly.get_compiler(), implementation, target_os)?;
    let objects = assembly.try_compile_intermediates().map_err(|source| {
        io::Error::other(format!(
            "failed to compile the selected mlkem-native assembly SCU: {source}"
        ))
    })?;
    let [object] = objects.as_slice() else {
        return Err(io::Error::other(format!(
            "the selected mlkem-native assembly SCU produced {} objects instead of one",
            objects.len()
        ))
        .into());
    };
    Ok(object.clone())
}

fn validate_native_build_environment(
    implementation: build_support::MlKemImplementation,
) -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=CRATE_CC_NO_DEFAULTS");
    if env::var_os("CRATE_CC_NO_DEFAULTS")
        .is_some_and(|value| !value.is_empty() && value != "0" && value != "no" && value != "false")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CRATE_CC_NO_DEFAULTS is unsupported for the owned native backend",
        )
        .into());
    }

    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    if let Some(encoded) = env::var_os("CARGO_ENCODED_RUSTFLAGS") {
        let encoded = encoded.into_string().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "CARGO_ENCODED_RUSTFLAGS must be UTF-8 for the owned native backend",
            )
        })?;
        if let Some(option) = build_support::inherited_c_codegen_option(&encoded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Rust codegen option {option} cannot be inherited by the owned native backend"
                ),
            )
            .into());
        }
        if implementation == build_support::MlKemImplementation::X86_64Dispatch {
            if let Some(option) = build_support::x86_cpu_codegen_option(&encoded) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput,
                    format!("Rust CPU/feature override {option} is unsupported by baseline x86-64 dispatch")).into());
            }
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=src/mlkem_bridge.c");
    // The one-shot candidate is qualified separately from native and dispatch
    // providers. Feature unification must not replace either native tier.
    let target = env::var("TARGET")?;
    let arm_one_shot = cfg!(feature = "aarch64-one-shot")
        && matches!(
            target.as_str(),
            "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin"
        );
    let portable_one_shot = cfg!(feature = "portable-one-shot")
        && !cfg!(feature = "linux-x86_64-avx2")
        && matches!(
            target.as_str(),
            "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-musl"
        );
    // The split profile must be requested explicitly. Ordinary feature
    // unification and the chained AVX-512 tier keep their existing selection.
    let split = cfg!(feature = "linux-x86_64-split")
        && !cfg!(feature = "linux-x86_64-avx512")
        && target == "x86_64-unknown-linux-gnu";
    println!("cargo:rustc-check-cfg=cfg(qpn_mlkem_x86_split)");
    let peer_bmi = (portable_one_shot || split) && target == "x86_64-unknown-linux-gnu";
    #[cfg(feature = "prepared-peer")]
    {
        println!("cargo:rerun-if-changed=src/prepared_peer.h");
        println!("cargo:rerun-if-changed=src/peer_pack.h");
        println!("cargo:rerun-if-changed=src/peer_inverse.h");
        println!("cargo:rerun-if-changed=src/portable_one_shot.h");
        println!("cargo:rerun-if-changed=src/aarch64_one_shot.h");
        // The upstream SCU clears parameter-specific definitions at its end.
        // Extend only the private build copy while those definitions are live.
        let scu = std::fs::read_to_string(Path::new(VENDORED_ROOT).join("mlkem_native.c"))?;
        let marker = r#"#include "src/poly_k.c""#;
        if scu.matches(marker).count() != 1 {
            return Err("unexpected mlkem-native SCU layout".into());
        }
        let peer_config = if split {
            "#if defined(QPN_MLKEM_BUILD_PORTABLE)\n#define QPN_MLKEM_PEER_BMI 1\n#endif\n"
        } else if peer_bmi {
            "#define QPN_MLKEM_PEER_BMI 1\n"
        } else {
            ""
        };
        let extra = if split {
            "#if defined(QPN_MLKEM_BUILD_PORTABLE)\n#include \"portable_one_shot.h\"\n#endif\n"
        } else if arm_one_shot {
            "#include \"aarch64_one_shot.h\"\n"
        } else if portable_one_shot {
            "#include \"portable_one_shot.h\"\n"
        } else {
            ""
        };
        let source = scu.replace(
            marker,
            &format!(
                "{marker}\n#if MLK_CONFIG_PARAMETER_SET == 768\n{peer_config}#include \"prepared_peer.h\"\n{extra}#endif"
            ),
        );
        with_prepared_source(&source, |directory| {
            compile(
                &target,
                arm_one_shot,
                portable_one_shot,
                peer_bmi,
                split,
                Some(directory),
            )
        })
    }
    #[cfg(not(feature = "prepared-peer"))]
    compile(
        &target,
        arm_one_shot,
        portable_one_shot,
        peer_bmi,
        split,
        None,
    )
}

// Cargo may reuse OUT_DIR across builds. Only expose this invocation's
// generated translation unit to the compiler, never the entire output tree.
#[cfg(feature = "prepared-peer")]
fn with_prepared_source(
    source: &str,
    compile: impl FnOnce(&Path) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
    if !out.is_absolute()
        || out
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err("Cargo OUT_DIR must be an absolute directory without parent traversal".into());
    }
    let root = out.canonicalize()?;
    let directory = tempfile::Builder::new()
        .prefix("qpn-peer-")
        .tempdir_in(&root)?;
    let result = (|| {
        use std::io::Write;
        if directory.path().canonicalize()?.parent() != Some(root.as_path()) {
            return Err("generated source directory left OUT_DIR".into());
        }
        std::fs::File::create_new(directory.path().join("mlkem_native.c"))?
            .write_all(source.as_bytes())?;
        compile(directory.path())
    })();
    let cleanup = directory.close();
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(()), Err(error)) => Err(error.into()),
        (Err(error), Err(cleanup)) => {
            Err(format!("{error}; generated source cleanup: {cleanup}").into())
        }
    }
}

fn compile(
    target: &str,
    arm_one_shot: bool,
    portable_one_shot: bool,
    peer_bmi: bool,
    split: bool,
    prepared: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed={NATIVE_C_WRAPPER}");
    println!("cargo:rerun-if-changed={PORTABLE_C_WRAPPER}");
    println!("cargo:rerun-if-changed={NATIVE_ASSEMBLY_WRAPPER}");
    println!("cargo:rerun-if-changed={X86_C_WRAPPER}");
    println!("cargo:rerun-if-changed={X86_ASSEMBLY_WRAPPER}");
    println!("cargo:rerun-if-changed=src/chained");
    println!("cargo:rerun-if-changed=src/mlkem_bridge.h");
    println!("cargo:rerun-if-changed=src/mlkem_config.h");
    println!("cargo:rerun-if-changed=src/mlkem_fips202_aarch64.h");
    println!("cargo:rerun-if-changed={VENDORED_ROOT}");
    println!("cargo:rerun-if-env-changed={WASM_CC_ENV}");
    println!("cargo:rustc-check-cfg=cfg(qpn_mlkem_x86_dispatch)");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH")?;
    let target_endian = env::var("CARGO_CFG_TARGET_ENDIAN")?;
    let target_env = env::var("CARGO_CFG_TARGET_ENV")?;
    let target_os = env::var("CARGO_CFG_TARGET_OS")?;
    let target_vendor = env::var("CARGO_CFG_TARGET_VENDOR")?;
    let enable_x86_candidate = env::var_os("CARGO_FEATURE_LINUX_X86_64_AVX2").is_some();
    let implementation = build_support::select_mlkem_implementation(
        target,
        &target_arch,
        &target_endian,
        &target_env,
        &target_os,
        &target_vendor,
        enable_x86_candidate,
    )
    .map_err(|source| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "native target metadata is inconsistent for {target}: {source}; arch={target_arch:?} endian={target_endian:?} env={target_env:?} os={target_os:?} vendor={target_vendor:?}"
            ),
        )
    })?;
    let chained = implementation == build_support::MlKemImplementation::X86_64Dispatch
        && env::var_os("CARGO_FEATURE_LINUX_X86_64_AVX512").is_some();
    let implementation_id = if arm_one_shot {
        match implementation {
            build_support::MlKemImplementation::Aarch64Native => {
                "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar+qp-768-one-shot"
            }
            build_support::MlKemImplementation::Aarch64NativeSha3 => {
                "mlkem-native-2.1.0/aarch64-native-arith+fips202-v84a+qp-768-one-shot"
            }
            _ => return Err("ARM one-shot requires the AArch64 provider".into()),
        }
    } else if portable_one_shot {
        if implementation != build_support::MlKemImplementation::Portable {
            return Err("one-shot candidate requires the portable C provider".into());
        }
        "mlkem-native-2.1.0/portable-c+qp-768-one-shot"
    } else if split {
        if implementation != build_support::MlKemImplementation::X86_64Dispatch {
            return Err("split mode requires the x86 dispatcher".into());
        }
        println!("cargo:rustc-cfg=qpn_mlkem_x86_split");
        "mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot-dispatch"
    } else if chained {
        "mlkem-native-2.1.0/x86_64-chained+avx2+portable-dispatch"
    } else {
        implementation.id()
    };
    println!("cargo:rustc-env=QPN_MLKEM_IMPLEMENTATION_ID={implementation_id}");
    if implementation.uses_aarch64_native()
        || implementation == build_support::MlKemImplementation::X86_64Dispatch
    {
        validate_native_build_environment(implementation)?;
    }
    if implementation == build_support::MlKemImplementation::X86_64Dispatch {
        let features = env::var("CARGO_CFG_TARGET_FEATURE")?;
        if !build_support::x86_rust_features_are_baseline(&features) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the AVX2 dispatcher must be compiled for baseline x86-64 Rust features",
            )
            .into());
        }
        println!("cargo:rustc-cfg=qpn_mlkem_x86_dispatch");
    }
    let apple_deployment_target = apple_deployment_target(target, &target_os, &target_vendor)?;
    let wasm_compiler = wasm_compiler(target)?;
    let freestanding = target_arch == "wasm32" || target_os == "none";

    let mut build = configured_build(
        prepared,
        apple_deployment_target.as_ref(),
        wasm_compiler.as_deref(),
        freestanding,
        implementation,
    );
    let plain_portable_tu = implementation == build_support::MlKemImplementation::Portable
        && !portable_one_shot
        && !split
        && !peer_bmi
        && !cfg!(feature = "prepared-peer");
    let compiler = build.get_compiler();
    validate_compiler(&compiler, implementation, &target_os)?;
    if target == WASM32_UNKNOWN_UNKNOWN {
        validate_wasm_compiler(&compiler)?;
    }
    build.warnings(true).warnings_into_errors(true);
    let mut registers = build.clone();

    if plain_portable_tu
        && target == "x86_64-unknown-linux-gnu"
        && compiler.is_like_gnu()
        && !compiler.is_like_clang()
        && env::var("HOST").as_deref() == Ok(target)
        && env::var("PROFILE").as_deref() == Ok("release")
        && env::var("OPT_LEVEL").as_deref() == Ok("3")
    {
        // Scalar Keccak carries 25 lanes across its double-round loop,
        // more than fit in x86-64 GPRs. Enable GCC's normally disabled
        // pre-allocation scheduler on x86, with pressure tracking to
        // limit spills without requesting additional round unrolling.
        build.flag("-fschedule-insns").flag("-fsched-pressure");
    }

    if compiler.is_like_msvc() {
        build
            .flag("/std:c11")
            .flag("/W4")
            .flag("/WX")
            .flag("/utf-8");
    } else if compiler.is_like_clang() || compiler.is_like_gnu() {
        build
            .flag("-std=c99")
            .flag("-pedantic-errors")
            .flag("-Wall")
            .flag("-Wextra")
            .flag("-Werror")
            .flag("-Wconversion")
            .flag("-Wsign-conversion")
            .flag("-Wshadow")
            .flag("-Wpointer-arith")
            .flag("-Wmissing-prototypes")
            .flag("-Wstrict-prototypes")
            .flag("-Wundef")
            .flag("-fvisibility=hidden");
        if freestanding {
            build.flag("-ffreestanding");
        }
    }

    // Keep scalar BMI1 instructions outside the baseline translation unit.
    if peer_bmi {
        println!("cargo:rerun-if-changed=src/peer_bmi.c");
        let mut permutation = build.clone();
        permutation
            .flag("-mbmi")
            .flag("-fno-lto")
            .file("src/peer_bmi.c");
        for object in permutation.try_compile_intermediates()? {
            build.object(object);
        }
    }

    // Validate the empty baseline before specializing any translation unit.
    // Never propagate AVX flags to a bridge, the Rust dispatcher or the SCU.
    if chained {
        validate_compiler(&build.get_compiler(), implementation, &target_os)?;
        let mut arithmetic = build.clone();
        arithmetic
            .flag("-mavx512bw")
            .file("src/chained/arithmetic.c")
            .file("src/chained/codec.c");
        let mut sampler = build.clone();
        sampler
            .flag("-mavx512bw")
            .flag("-mavx512vbmi")
            .flag("-mavx512vbmi2")
            .flag("-mbmi2")
            .flag("-mpopcnt")
            .file("src/chained/sampler.c");
        registers
            .asm_flag("-Wa,--fatal-warnings")
            .file("src/chained/registers.S");
        for unit in [arithmetic, sampler, registers] {
            for object in unit.try_compile_intermediates()? {
                build.object(object);
            }
        }
        build
            .include("vendor/mlkem-native/src")
            .file("src/chained/bridge.c");
    }
    build.file(if implementation.uses_aarch64_native() {
        NATIVE_C_WRAPPER
    } else {
        PORTABLE_C_WRAPPER
    });
    if implementation == build_support::MlKemImplementation::X86_64Dispatch {
        build.file(X86_C_WRAPPER);
    }

    if implementation.uses_aarch64_native()
        || implementation == build_support::MlKemImplementation::X86_64Dispatch
    {
        let assembly_object = compile_native_assembly(
            prepared,
            apple_deployment_target.as_ref(),
            &compiler,
            implementation,
            &target_os,
        )?;
        build.object(assembly_object);
    }

    validate_compiler(&build.get_compiler(), implementation, &target_os)?;
    build
        .try_compile("q_periapt_mlkem_native")
        .map_err(|source| {
            io::Error::other(format!(
                "failed to compile mlkem-native implementation {} for {target}: {source}",
                implementation.id()
            ))
        })?;
    Ok(())
}
