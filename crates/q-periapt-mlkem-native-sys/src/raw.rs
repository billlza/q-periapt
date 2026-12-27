// SPDX-License-Identifier: Apache-2.0 OR MIT

use core::ffi::c_int;

use crate::{ENCAPSULATION_SEED_LEN, KEY_GENERATION_SEED_LEN, SHARED_SECRET_LEN};

#[cfg(any(qpn_mlkem_x86_dispatch, test))]
#[path = "x86_cpu.rs"]
mod x86_cpu;

#[cfg(qpn_mlkem_x86_dispatch)]
pub(super) fn avx2_available() -> bool {
    x86_cpu::selected() != x86_cpu::Backend::Portable
}

// Only the 768 base unit contains the single-use sender. The receiver
// and key generation continue to use the unmodified CPU admission path.
#[cfg(qpn_mlkem_x86_dispatch)]
fn encapsulation_backend(public_key_len: usize) -> x86_cpu::Backend {
    if cfg!(qpn_mlkem_x86_split) && public_key_len == crate::MlKem768::PUBLIC_KEY_LEN {
        x86_cpu::Backend::Portable
    } else {
        x86_cpu::selected()
    }
}

#[cfg(all(test, qpn_mlkem_x86_split))]
#[test]
fn split_changes_only_the_768_sender() {
    use crate::{MlKem1024, MlKem512, MlKem768};

    let selected = x86_cpu::selected();
    assert_eq!(encapsulation_backend(MlKem512::PUBLIC_KEY_LEN), selected);
    assert_eq!(encapsulation_backend(MlKem1024::PUBLIC_KEY_LEN), selected);
    assert_eq!(
        encapsulation_backend(MlKem768::PUBLIC_KEY_LEN),
        x86_cpu::Backend::Portable
    );
}

#[cfg(all(qpn_mlkem_x86_dispatch, feature = "linux-x86_64-avx512"))]
pub(super) fn chained_available() -> bool {
    x86_cpu::selected() == x86_cpu::Backend::Chained
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Operation {
    Keypair,
    Encapsulate,
    CheckEmbeddedPublicKey,
    Decapsulate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CallResult {
    Aliasing,
    Status(Operation, c_int),
}

fn ranges_overlap(first: &[u8], second: &[u8]) -> bool {
    let first_start = first.as_ptr() as usize;
    let second_start = second.as_ptr() as usize;
    let Some(first_end) = first_start.checked_add(first.len()) else {
        return true;
    };
    let Some(second_end) = second_start.checked_add(second.len()) else {
        return true;
    };
    first_start < second_end && second_start < first_end
}

macro_rules! define_raw_parameter_set {
    (
        keypair = ($keypair_ffi:ident, $keypair:ident, $keypair_symbol:literal),
        encapsulate = ($encapsulate_ffi:ident, $encapsulate:ident, $encapsulate_symbol:literal),
        decapsulate = ($decapsulate_ffi:ident, $decapsulate:ident, $decapsulate_symbol:literal),
        check_public_key = ($check_public_key_ffi:ident, $check_public_key_symbol:literal),
        $(
            #[$gate:meta]
            native = ($tier:ident, $module:ident, $available:ident,
                      $native_keypair:literal, $native_encapsulate:literal,
                      $native_decapsulate:literal, $native_check:literal),
        )+
        public_key_len = $public_key_len:literal,
        decapsulation_key_len = $decapsulation_key_len:literal,
        ciphertext_len = $ciphertext_len:literal,
        embedded_public_key_offset = $embedded_public_key_offset:literal
    ) => {
        const _: () = assert!(
            $embedded_public_key_offset + $public_key_len <= $decapsulation_key_len,
            "embedded public key must fit in the decapsulation key"
        );

        unsafe extern "C" {
            #[link_name = $keypair_symbol]
            fn $keypair_ffi(
                public_key: *mut u8,
                decapsulation_key: *mut u8,
                seed: *const u8,
            ) -> c_int;
            #[link_name = $encapsulate_symbol]
            fn $encapsulate_ffi(
                ciphertext: *mut u8,
                shared_secret: *mut u8,
                public_key: *const u8,
                seed: *const u8,
            ) -> c_int;
            #[link_name = $decapsulate_symbol]
            fn $decapsulate_ffi(
                shared_secret: *mut u8,
                ciphertext: *const u8,
                decapsulation_key: *const u8,
            ) -> c_int;
            #[link_name = $check_public_key_symbol]
            fn $check_public_key_ffi(public_key: *const u8) -> c_int;
        }

        $(
        #[$gate]
        mod $module {
            use core::ffi::c_int;
            unsafe extern "C" {
                #[link_name = $native_keypair]
                pub(super) fn keypair(
                    public_key: *mut u8,
                    secret_key: *mut u8,
                    seed: *const u8,
                ) -> c_int;
                #[link_name = $native_encapsulate]
                pub(super) fn encapsulate(
                    ciphertext: *mut u8,
                    secret: *mut u8,
                    public_key: *const u8,
                    seed: *const u8,
                ) -> c_int;
                #[link_name = $native_decapsulate]
                pub(super) fn decapsulate(
                    secret: *mut u8,
                    ciphertext: *const u8,
                    secret_key: *const u8,
                ) -> c_int;
                #[link_name = $native_check]
                pub(super) fn check_public_key(public_key: *const u8) -> c_int;
            }

            #[cfg(test)]
            #[test]
            fn matches_portable_bytes_and_failures() -> Result<(), &'static str> {
                // This is a native qualification test, not a skipped success
                // on hardware that cannot exercise the candidate assembly.
                assert!(
                    super::$available(),
                    "{} differential qualification requires CPU and OS support",
                    stringify!($tier)
                );
                for value in 0_u8..32 {
                    // Public deterministic test material, never application keys.
                    let seed = [value; 64];
                    let coins = [value.wrapping_add(99); 32];
                    let mut pk_portable = [0; $public_key_len];
                    let mut sk_portable = [0; $decapsulation_key_len];
                    let mut pk_native = [0; $public_key_len];
                    let mut sk_native = [0; $decapsulation_key_len];
                    // SAFETY: all buffers are distinct exact-size arrays and the
                    // candidate's CPU/OS precondition was checked above.
                    unsafe {
                        assert_eq!(
                            super::$keypair_ffi(
                                pk_portable.as_mut_ptr(),
                                sk_portable.as_mut_ptr(),
                                seed.as_ptr()
                            ),
                            0
                        );
                        assert_eq!(
                            keypair(
                                pk_native.as_mut_ptr(),
                                sk_native.as_mut_ptr(),
                                seed.as_ptr()
                            ),
                            0
                        );
                    }
                    assert_eq!(pk_portable, pk_native);
                    assert_eq!(sk_portable, sk_native);
                    let mut ct_portable = [0; $ciphertext_len];
                    let mut ct_native = [0; $ciphertext_len];
                    let mut ss_portable = [0; 32];
                    let mut ss_native = [0; 32];
                    // SAFETY: exact, initialized, disjoint inputs/outputs.
                    unsafe {
                        assert_eq!(
                            super::$encapsulate_ffi(
                                ct_portable.as_mut_ptr(),
                                ss_portable.as_mut_ptr(),
                                pk_portable.as_ptr(),
                                coins.as_ptr()
                            ),
                            0
                        );
                        assert_eq!(
                            encapsulate(
                                ct_native.as_mut_ptr(),
                                ss_native.as_mut_ptr(),
                                pk_native.as_ptr(),
                                coins.as_ptr()
                            ),
                            0
                        );
                    }
                    assert_eq!(ct_portable, ct_native);
                    assert_eq!(ss_portable, ss_native);
                    let mut recovered_portable = [0; 32];
                    let mut recovered_native = [0; 32];
                    // SAFETY: exact, initialized, disjoint inputs/outputs.
                    unsafe {
                        assert_eq!(
                            super::$decapsulate_ffi(
                                recovered_portable.as_mut_ptr(),
                                ct_portable.as_ptr(),
                                sk_portable.as_ptr()
                            ),
                            0
                        );
                        assert_eq!(
                            decapsulate(
                                recovered_native.as_mut_ptr(),
                                ct_native.as_ptr(),
                                sk_native.as_ptr()
                            ),
                            0
                        );
                    }
                    assert_eq!(recovered_portable, ss_portable);
                    assert_eq!(recovered_native, ss_portable);

                    *ct_native.first_mut().ok_or("ciphertext extent")? ^= 1;
                    // SAFETY: correct-length invalid ciphertexts are allowed and
                    // must produce the identical implicit-rejection secret.
                    unsafe {
                        assert_eq!(
                            super::$decapsulate_ffi(
                                recovered_portable.as_mut_ptr(),
                                ct_native.as_ptr(),
                                sk_portable.as_ptr()
                            ),
                            0
                        );
                        assert_eq!(
                            decapsulate(
                                recovered_native.as_mut_ptr(),
                                ct_native.as_ptr(),
                                sk_native.as_ptr()
                            ),
                            0
                        );
                    }
                    assert_eq!(recovered_portable, recovered_native);
                    assert_ne!(recovered_native, ss_native);

                    // Independently reject a noncanonical first 12-bit coefficient.
                    let mut bad_pk = pk_native;
                    for (index, byte) in bad_pk.iter_mut().take(2).enumerate() {
                        if index == 0 {
                            *byte = 0xff;
                        } else {
                            *byte |= 0x0f;
                        }
                    }
                    // SAFETY: fixed public-key extent, arbitrary encodings permitted.
                    unsafe {
                        assert_eq!(super::$check_public_key_ffi(bad_pk.as_ptr()), -4);
                        assert_eq!(check_public_key(bad_pk.as_ptr()), -4);
                    }
                    *sk_native
                        .get_mut($embedded_public_key_offset + $public_key_len)
                        .ok_or("embedded hash extent")? ^= 1;
                    // SAFETY: full expanded-key extent with deliberately invalid H(EK).
                    unsafe {
                        assert_eq!(
                            super::$decapsulate_ffi(
                                recovered_portable.as_mut_ptr(),
                                ct_portable.as_ptr(),
                                sk_native.as_ptr()
                            ),
                            -5
                        );
                        assert_eq!(
                            decapsulate(
                                recovered_native.as_mut_ptr(),
                                ct_portable.as_ptr(),
                                sk_native.as_ptr()
                            ),
                            -5
                        );
                    }
                }
                Ok(())
            }
        }
        )+

        pub(super) fn $keypair(
            seed: &[u8; KEY_GENERATION_SEED_LEN],
            public_key_out: &mut [u8; $public_key_len],
            decapsulation_key_out: &mut [u8; $decapsulation_key_len],
        ) -> CallResult {
            let function: unsafe extern "C" fn(*mut u8, *mut u8, *const u8) -> c_int = $keypair_ffi;
            #[cfg(qpn_mlkem_x86_dispatch)]
            let function = match x86_cpu::selected() {
                $(
                    #[$gate]
                    x86_cpu::Backend::$tier => $module::keypair,
                )+
                _ => function,
            };
            // SAFETY: Exact array types establish all C buffer lengths. Rust's
            // shared/exclusive borrow rules establish that the seed and both
            // output buffers do not overlap and remain live for the call.
            let status = unsafe {
                function(
                    public_key_out.as_mut_ptr(),
                    decapsulation_key_out.as_mut_ptr(),
                    seed.as_ptr(),
                )
            };
            CallResult::Status(Operation::Keypair, status)
        }

        pub(super) fn $encapsulate(
            public_key: &[u8; $public_key_len],
            seed: &[u8; ENCAPSULATION_SEED_LEN],
            ciphertext_out: &mut [u8; $ciphertext_len],
            shared_secret_out: &mut [u8; SHARED_SECRET_LEN],
        ) -> CallResult {
            if ranges_overlap(public_key, seed) {
                return CallResult::Aliasing;
            }
            let function: unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *const u8) -> c_int =
                $encapsulate_ffi;
            #[cfg(qpn_mlkem_x86_dispatch)]
            let function = match encapsulation_backend($public_key_len) {
                $(
                    #[$gate]
                    x86_cpu::Backend::$tier => $module::encapsulate,
                )+
                _ => function,
            };
            // SAFETY: Exact array types establish all buffer lengths and the
            // checked range test establishes that the two shared inputs do not
            // overlap. Rust's exclusive borrows establish every other no-alias
            // relation required by the upstream C contract.
            let status = unsafe {
                function(
                    ciphertext_out.as_mut_ptr(),
                    shared_secret_out.as_mut_ptr(),
                    public_key.as_ptr(),
                    seed.as_ptr(),
                )
            };
            CallResult::Status(Operation::Encapsulate, status)
        }

        pub(super) fn $decapsulate(
            decapsulation_key: &[u8; $decapsulation_key_len],
            ciphertext: &[u8; $ciphertext_len],
            shared_secret_out: &mut [u8; SHARED_SECRET_LEN],
        ) -> CallResult {
            if ranges_overlap(decapsulation_key, ciphertext) {
                return CallResult::Aliasing;
            }
            let check_public_key: unsafe extern "C" fn(*const u8) -> c_int = $check_public_key_ffi;
            let decapsulate: unsafe extern "C" fn(*mut u8, *const u8, *const u8) -> c_int =
                $decapsulate_ffi;
            #[cfg(qpn_mlkem_x86_dispatch)]
            let (check_public_key, decapsulate) = match x86_cpu::selected() {
                $(
                    #[$gate]
                    x86_cpu::Backend::$tier => (
                        $module::check_public_key as unsafe extern "C" fn(*const u8) -> c_int,
                        $module::decapsulate
                            as unsafe extern "C" fn(*mut u8, *const u8, *const u8) -> c_int,
                    ),
                )+
                _ => (check_public_key, decapsulate),
            };

            // Give the public-key check a standalone object, matching the
            // upstream CBMC `memory_no_alias`/fresh-object precondition rather
            // than passing a subrange of the expanded key. This copies only
            // public material.
            let mut embedded_public_key = [0_u8; $public_key_len];
            for (destination, source) in embedded_public_key
                .iter_mut()
                .zip(decapsulation_key.iter().skip($embedded_public_key_offset))
            {
                *destination = *source;
            }
            // SAFETY: `embedded_public_key` is a distinct initialized array of
            // exactly the size required by the C check function.
            let public_key_status = unsafe { check_public_key(embedded_public_key.as_ptr()) };
            if public_key_status != 0 {
                return CallResult::Status(Operation::CheckEmbeddedPublicKey, public_key_status);
            }

            // SAFETY: Exact array types establish all buffer lengths. The
            // checked range test establishes that the two shared inputs do not
            // overlap; the exclusive output borrow establishes all remaining
            // no-alias relations. Upstream `dec` performs the mandatory H(EK)
            // check before decapsulation.
            let status = unsafe {
                decapsulate(
                    shared_secret_out.as_mut_ptr(),
                    ciphertext.as_ptr(),
                    decapsulation_key.as_ptr(),
                )
            };
            CallResult::Status(Operation::Decapsulate, status)
        }
    };
}

define_raw_parameter_set!(
    keypair = (
        ffi_mlkem512_keypair_derand,
        mlkem512_keypair_derand,
        "qpn_mlkem_bridge_v2_0_0_512_keypair_derand"
    ),
    encapsulate = (
        ffi_mlkem512_encapsulate_derand,
        mlkem512_encapsulate_derand,
        "qpn_mlkem_bridge_v2_0_0_512_encapsulate_derand"
    ),
    decapsulate = (
        ffi_mlkem512_decapsulate,
        mlkem512_decapsulate,
        "qpn_mlkem_bridge_v2_0_0_512_decapsulate"
    ),
    check_public_key = (
        ffi_mlkem512_check_public_key,
        "qpn_mlkem_bridge_v2_0_0_512_check_public_key"
    ),
    #[cfg(qpn_mlkem_x86_dispatch)]
    native = (
        Avx2,
        avx2_512,
        avx2_available,
        "qpn_mlkem_bridge_v2_0_0_avx2_512_keypair_derand",
        "qpn_mlkem_bridge_v2_0_0_avx2_512_encapsulate_derand",
        "qpn_mlkem_bridge_v2_0_0_avx2_512_decapsulate",
        "qpn_mlkem_bridge_v2_0_0_avx2_512_check_public_key"
    ),
    #[cfg(all(qpn_mlkem_x86_dispatch, feature = "linux-x86_64-avx512"))]
    native = (
        Chained,
        chained_512,
        chained_available,
        "qpn_mlkem_bridge_v2_0_0_chained_512_keypair_derand",
        "qpn_mlkem_bridge_v2_0_0_chained_512_encapsulate_derand",
        "qpn_mlkem_bridge_v2_0_0_chained_512_decapsulate",
        "qpn_mlkem_bridge_v2_0_0_chained_512_check_public_key"
    ),
    public_key_len = 800,
    decapsulation_key_len = 1632,
    ciphertext_len = 768,
    embedded_public_key_offset = 768
);

define_raw_parameter_set!(
    keypair = (
        ffi_mlkem768_keypair_derand,
        mlkem768_keypair_derand,
        "qpn_mlkem_bridge_v2_0_0_768_keypair_derand"
    ),
    encapsulate = (
        ffi_mlkem768_encapsulate_derand,
        mlkem768_encapsulate_derand,
        "qpn_mlkem_bridge_v2_0_0_768_encapsulate_derand"
    ),
    decapsulate = (
        ffi_mlkem768_decapsulate,
        mlkem768_decapsulate,
        "qpn_mlkem_bridge_v2_0_0_768_decapsulate"
    ),
    check_public_key = (
        ffi_mlkem768_check_public_key,
        "qpn_mlkem_bridge_v2_0_0_768_check_public_key"
    ),
    #[cfg(qpn_mlkem_x86_dispatch)]
    native = (
        Avx2,
        avx2_768,
        avx2_available,
        "qpn_mlkem_bridge_v2_0_0_avx2_768_keypair_derand",
        "qpn_mlkem_bridge_v2_0_0_avx2_768_encapsulate_derand",
        "qpn_mlkem_bridge_v2_0_0_avx2_768_decapsulate",
        "qpn_mlkem_bridge_v2_0_0_avx2_768_check_public_key"
    ),
    #[cfg(all(qpn_mlkem_x86_dispatch, feature = "linux-x86_64-avx512"))]
    native = (
        Chained,
        chained_768,
        chained_available,
        "qpn_mlkem_bridge_v2_0_0_chained_768_keypair_derand",
        "qpn_mlkem_bridge_v2_0_0_chained_768_encapsulate_derand",
        "qpn_mlkem_bridge_v2_0_0_chained_768_decapsulate",
        "qpn_mlkem_bridge_v2_0_0_chained_768_check_public_key"
    ),
    public_key_len = 1184,
    decapsulation_key_len = 2400,
    ciphertext_len = 1088,
    embedded_public_key_offset = 1152
);

define_raw_parameter_set!(
    keypair = (
        ffi_mlkem1024_keypair_derand,
        mlkem1024_keypair_derand,
        "qpn_mlkem_bridge_v2_0_0_1024_keypair_derand"
    ),
    encapsulate = (
        ffi_mlkem1024_encapsulate_derand,
        mlkem1024_encapsulate_derand,
        "qpn_mlkem_bridge_v2_0_0_1024_encapsulate_derand"
    ),
    decapsulate = (
        ffi_mlkem1024_decapsulate,
        mlkem1024_decapsulate,
        "qpn_mlkem_bridge_v2_0_0_1024_decapsulate"
    ),
    check_public_key = (
        ffi_mlkem1024_check_public_key,
        "qpn_mlkem_bridge_v2_0_0_1024_check_public_key"
    ),
    #[cfg(qpn_mlkem_x86_dispatch)]
    native = (
        Avx2,
        avx2_1024,
        avx2_available,
        "qpn_mlkem_bridge_v2_0_0_avx2_1024_keypair_derand",
        "qpn_mlkem_bridge_v2_0_0_avx2_1024_encapsulate_derand",
        "qpn_mlkem_bridge_v2_0_0_avx2_1024_decapsulate",
        "qpn_mlkem_bridge_v2_0_0_avx2_1024_check_public_key"
    ),
    #[cfg(all(qpn_mlkem_x86_dispatch, feature = "linux-x86_64-avx512"))]
    native = (
        Chained,
        chained_1024,
        chained_available,
        "qpn_mlkem_bridge_v2_0_0_chained_1024_keypair_derand",
        "qpn_mlkem_bridge_v2_0_0_chained_1024_encapsulate_derand",
        "qpn_mlkem_bridge_v2_0_0_chained_1024_decapsulate",
        "qpn_mlkem_bridge_v2_0_0_chained_1024_check_public_key"
    ),
    public_key_len = 1568,
    decapsulation_key_len = 3168,
    ciphertext_len = 1568,
    embedded_public_key_offset = 1536
);

#[cfg(feature = "prepared-peer")]
pub(super) mod peer {
    use super::{CallResult, Operation};
    use crate::Error;
    use core::ffi::c_int;

    type Expand = unsafe extern "C" fn(*mut u8, *const u8) -> c_int;
    type Apply = unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *const u8) -> c_int;

    // One pointer per prepared recipient binds expansion, application and
    // public diagnostics to the same provider for its entire lifetime.
    struct Provider {
        name: &'static str,
        expand: Expand,
        apply: Apply,
    }

    macro_rules! define_tier {
        ($module:ident, $id:expr, $prepare:literal, $apply:literal) => {
            mod $module {
                pub(super) static PROVIDER: super::Provider = super::Provider {
                    name: $id,
                    expand,
                    apply,
                };
                unsafe extern "C" {
                    #[link_name = $prepare]
                    pub(super) fn expand(out: *mut u8, pk: *const u8) -> core::ffi::c_int;
                    #[link_name = $apply]
                    pub(super) fn apply(
                        ct: *mut u8,
                        ss: *mut u8,
                        key: *const u8,
                        m: *const u8,
                    ) -> core::ffi::c_int;
                }
            }
        };
    }
    #[cfg(qpn_mlkem_x86_split)]
    const BASE_ID: &str = crate::ONE_SHOT_ID;
    #[cfg(all(qpn_mlkem_x86_dispatch, not(qpn_mlkem_x86_split)))]
    const BASE_ID: &str = "mlkem-native-2.1.0/portable-c";
    #[cfg(not(qpn_mlkem_x86_dispatch))]
    const BASE_ID: &str = crate::IMPLEMENTATION_ID;

    define_tier!(
        base,
        super::BASE_ID,
        "qpn_mlkem_bridge_v2_0_0_768_prepare_peer",
        "qpn_mlkem_bridge_v2_0_0_768_apply_peer"
    );
    #[cfg(qpn_mlkem_x86_split)]
    static SPLIT: Provider = Provider {
        name: crate::SPLIT_ID,
        expand: base::expand,
        apply: base::apply,
    };

    #[cfg(all(qpn_mlkem_x86_dispatch, not(qpn_mlkem_x86_split)))]
    define_tier!(
        avx2,
        "mlkem-native-2.1.0/x86_64-native-arith+fips202-avx2",
        "qpn_mlkem_bridge_v2_0_0_avx2_768_prepare_peer",
        "qpn_mlkem_bridge_v2_0_0_avx2_768_apply_peer"
    );
    #[cfg(all(qpn_mlkem_x86_dispatch, feature = "linux-x86_64-avx512"))]
    define_tier!(
        chained,
        "mlkem-native-2.1.0/x86_64-chained-avx512",
        "qpn_mlkem_bridge_v2_0_0_chained_768_prepare_peer",
        "qpn_mlkem_bridge_v2_0_0_chained_768_apply_peer"
    );

    fn select() -> &'static Provider {
        #[cfg(all(qpn_mlkem_x86_dispatch, feature = "linux-x86_64-avx512"))]
        if super::chained_available() {
            return &chained::PROVIDER;
        }
        #[cfg(qpn_mlkem_x86_split)]
        if super::avx2_available() {
            return &SPLIT;
        }
        #[cfg(all(qpn_mlkem_x86_dispatch, not(qpn_mlkem_x86_split)))]
        if super::avx2_available() {
            return &avx2::PROVIDER;
        }
        &base::PROVIDER
    }

    /// Validated, process-local public ML-KEM-768 state. No byte import or export.
    pub struct PreparedPublicKey768 {
        bytes: [u8; 6176],
        provider: &'static Provider,
    }

    impl PreparedPublicKey768 {
        /// Validate the encoded peer key and expand it for the current backend.
        pub fn new(pk: &[u8; 1184]) -> Result<Self, Error> {
            let mut owner = Self {
                bytes: [0; 6176],
                provider: select(),
            };
            // SAFETY: the selected implementation is admitted. The two distinct
            // buffers have fixed lengths. C copies only public data and keeps no pointer.
            let status = unsafe { (owner.provider.expand)(owner.bytes.as_mut_ptr(), pk.as_ptr()) };
            crate::map_call(CallResult::Status(Operation::Encapsulate, status))?;
            Ok(owner)
        }

        /// The backend bound to this key at expansion, including runtime dispatch.
        pub fn implementation_id(&self) -> &'static str {
            self.provider.name
        }

        /// Encapsulate with fresh caller-supplied coins under the original backend.
        pub fn encapsulate_derand(
            &self,
            coins: &[u8; 32],
            ct: &mut [u8; 1088],
            ss: &mut [u8; 32],
        ) -> Result<(), Error> {
            ct.fill(0);
            ss.fill(0);
            // SAFETY: the private function and bytes were paired by select(). The
            // shared state is immutable and outputs are disjoint exact-size arrays.
            let status = unsafe {
                (self.provider.apply)(
                    ct.as_mut_ptr(),
                    ss.as_mut_ptr(),
                    self.bytes.as_ptr(),
                    coins.as_ptr(),
                )
            };
            let result = crate::map_call(CallResult::Status(Operation::Encapsulate, status));
            if result.is_err() {
                ct.fill(0);
                ss.fill(0);
            }
            result
        }
    }

    unsafe extern "C" {
        #[link_name = "qpn_mlkem_bridge_v2_0_0_peer_absorb"]
        fn absorb(state: *mut u64, pos: u32, data: *const u8, len: usize);
        #[link_name = "qpn_mlkem_bridge_v2_0_0_peer_finish"]
        fn finish(state: *mut u64, pos: u32, out: *mut u8);
    }

    /// Incremental SHA3-256 with the pinned single-state permutation.
    #[derive(Default)]
    #[repr(align(64))]
    pub struct PeerSha3 {
        state: [u64; 25],
        pos: usize,
    }

    impl PeerSha3 {
        /// Add bytes without retaining a copy of the transcript.
        pub fn update(&mut self, data: &[u8]) {
            // SAFETY: state holds 25 lanes. The private cursor starts at zero
            // and is reduced mod 136 after every call. The input is disjoint.
            unsafe {
                absorb(
                    self.state.as_mut_ptr(),
                    self.pos as u32,
                    data.as_ptr(),
                    data.len(),
                )
            };
            self.pos = (self.pos + data.len() % 136) % 136;
        }
        /// Consume the state, apply SHA3 padding and return the digest.
        pub fn finalize(mut self) -> [u8; 32] {
            let mut out = [0; 32];
            // SAFETY: state and output are distinct, fixed-size arrays. The
            // cursor invariant permits both FIPS 202 padding writes.
            unsafe { finish(self.state.as_mut_ptr(), self.pos as u32, out.as_mut_ptr()) };
            out
        }
    }
    impl Drop for PeerSha3 {
        fn drop(&mut self) {
            for lane in &mut self.state {
                // SAFETY: each lane is uniquely borrowed and suitably aligned.
                unsafe { core::ptr::write_volatile(lane, 0) };
            }
        }
    }
}
