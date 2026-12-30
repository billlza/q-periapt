// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Additive 0.2.0 owner API within ABI major 2. The original nine signatures are
//! unchanged. An explicit, bounded registry owns opaque integer handles; these
//! are same-process ownership identifiers, not security capabilities.

mod connection;
mod persistent;
mod registry;
use super::{
    in_slice, out_buf, outputs_alias, region_ok, Q_PERIAPT_ERR_ALIASING, Q_PERIAPT_ERR_ENTROPY,
    Q_PERIAPT_ERR_INTERNAL, Q_PERIAPT_ERR_INVALID_KEYSHARE, Q_PERIAPT_ERR_LENGTH,
    Q_PERIAPT_ERR_NULL, Q_PERIAPT_ERR_PANIC, Q_PERIAPT_ERR_POLICY, Q_PERIAPT_OK,
};
pub use connection::*;
pub use persistent::*;
use q_periapt_policy::TrustedPolicyState;
use q_periapt_sdk::{self as sdk, Ciphertext, PublicKey};
use registry::{Object, Registry};
use std::{
    mem::size_of,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, RwLock,
    },
};

/// Closed, stale, nonexistent or wrong-type owner handle.
pub const Q_PERIAPT_ERR_CLOSED: i32 = -9;
/// An explicit object or operation budget is exhausted; no crypto fallback occurs.
pub const Q_PERIAPT_ERR_RESOURCE_LIMIT: i32 = -10;
/// Runtime limits or extension options are invalid.
pub const Q_PERIAPT_ERR_LIMITS: i32 = -11;
/// Unknown key purpose or invalid printable-ASCII protocol label.
pub const Q_PERIAPT_ERR_PURPOSE: i32 = -12;
/// Invalid private-key format, integrity or pairwise consistency.
pub const Q_PERIAPT_ERR_INVALID_PRIVATE_KEY: i32 = -13;
/// Owned SDK extension contract revision within C ABI major 2.
pub const Q_PERIAPT_SDK_EXTENSION_VERSION: u32 = 1;
/// Process-wide maximum of live and pending owner handles in this library instance.
pub const Q_PERIAPT_SDK_MAX_HANDLES: usize = 1024;
/// Process-wide maximum concurrent SDK calls; disposal and prepared policy
/// activation are exempt so exhaustion cannot block revocation.
pub const Q_PERIAPT_SDK_MAX_CALLS: usize = 64;
/// Canonical public key: ML-KEM-768 public key followed by X25519 public key.
pub const Q_PERIAPT_SDK_PUBLIC_KEY_LEN: usize = 1216;
/// Canonical ciphertext: ML-KEM-768 ciphertext followed by X25519 share.
pub const Q_PERIAPT_SDK_CIPHERTEXT_LEN: usize = 1120;
/// Explicit expert transfer: eight-byte QPK header, 2400-byte PQ key, 32-byte scalar.
pub const Q_PERIAPT_SDK_EXPANDED_KEY_LEN: usize = 2440;
/// Previous and next trusted policy states, each 36 canonical bytes.
pub const Q_PERIAPT_SDK_POLICY_UPDATE_STATES_LEN: usize = 72;
/// Maximum protocol/algorithm label length; bytes must be ASCII 0x21..=0x7e.
pub const Q_PERIAPT_SDK_MAX_PROTOCOL_LABEL_BYTES: usize = 255;
/// Application traffic from initiator to responder.
pub const Q_PERIAPT_PURPOSE_INITIATOR_TRAFFIC: u32 = 1;
/// Application traffic from responder to initiator.
pub const Q_PERIAPT_PURPOSE_RESPONDER_TRAFFIC: u32 = 2;
/// Initiator key confirmation (the protocol supplies the exchange).
pub const Q_PERIAPT_PURPOSE_INITIATOR_CONFIRMATION: u32 = 3;
/// Responder key confirmation (the protocol supplies the exchange).
pub const Q_PERIAPT_PURPOSE_RESPONDER_CONFIRMATION: u32 = 4;
/// Application exporter; protocol labels distinguish individual uses.
pub const Q_PERIAPT_PURPOSE_EXPORTER: u32 = 5;

type StatusResult<T> = Result<T, i32>;
fn owner_registry() -> &'static Registry<Q_PERIAPT_SDK_MAX_HANDLES> {
    static OWNERS: Registry<Q_PERIAPT_SDK_MAX_HANDLES> = Registry::new();
    &OWNERS
}
/// Borrowed input bytes. Null is allowed only when length is zero.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QPeriaptInput {
    /// Readable bytes, stable for the entire call.
    pub data: *const u8,
    /// Byte length.
    pub len: usize,
}
/// Caller-owned output bytes. Storage may initially be uninitialized.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QPeriaptOutput {
    /// Writable storage disjoint from all inputs and other outputs.
    pub data: *mut u8,
    /// Fixed output size or bounded capacity, as specified by each function.
    pub len: usize,
}
/// Runtime construction options. Initialize every field; `struct_size` equals
/// `sizeof(QPeriaptRuntimeOptions)`, and extension version equals the header value.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QPeriaptRuntimeOptions {
    /// Complete structure size, for mismatched-header rejection.
    pub struct_size: u32,
    /// SDK extension revision; ABI major remains 2.
    pub extension_version: u32,
    /// Exact signed policy document, at most 64 KiB.
    pub policy: QPeriaptInput,
    /// Detached ML-DSA-65 policy signature, 3309 bytes.
    pub signature: QPeriaptInput,
    /// Host-pinned ML-DSA-65 root, 1952 bytes.
    pub trust_root: QPeriaptInput,
    /// Empty for first installation, otherwise 36 trusted persistent bytes.
    pub previous_state: QPeriaptInput,
    /// Maximum retained keys for this runtime, 1..=1024.
    pub max_live_keys: u32,
    /// Maximum active KEM operations for this runtime, 1..=64.
    pub max_in_flight: u32,
}

// All three repr(C) options types start with these two u32 fields. Inspect
// only the supported prefix before reading pointer-bearing fields. A rejected
// header is a shape failure: no output is initialized or handle consulted.
// SAFETY: four readable immutable bytes are required initially; matching size
// requires eight, and a matching revision requires the complete options object.
unsafe fn validate_options_prefix(options: *const u8, expected: usize) -> StatusResult<()> {
    if options.is_null() {
        return Err(Q_PERIAPT_ERR_NULL);
    }
    if !region_ok(options, size_of::<u32>()) {
        return Err(Q_PERIAPT_ERR_LENGTH);
    }
    // SAFETY: the initial size word is readable even for an unsupported layout.
    let supplied = unsafe { options.cast::<u32>().read_unaligned() };
    if supplied as usize != expected {
        return Err(Q_PERIAPT_ERR_LIMITS);
    }
    if !region_ok(options, 2 * size_of::<u32>()) {
        return Err(Q_PERIAPT_ERR_LENGTH);
    }
    // SAFETY: matching size requires the two-word prefix; no other field is read.
    let revision = unsafe { options.add(size_of::<u32>()).cast::<u32>().read_unaligned() };
    if revision != Q_PERIAPT_SDK_EXTENSION_VERSION {
        return Err(Q_PERIAPT_ERR_LIMITS);
    }
    if !region_ok(options, expected) {
        return Err(Q_PERIAPT_ERR_LENGTH);
    }
    Ok(())
}

fn map_error(error: sdk::Error) -> i32 {
    match error {
        sdk::Error::Closed => Q_PERIAPT_ERR_CLOSED,
        sdk::Error::InvalidLength => Q_PERIAPT_ERR_LENGTH,
        sdk::Error::PolicyDenied => Q_PERIAPT_ERR_POLICY,
        sdk::Error::UpdateOwnerRequired => Q_PERIAPT_ERR_STORAGE_REQUIRED,
        sdk::Error::InvalidKeyShare => Q_PERIAPT_ERR_INVALID_KEYSHARE,
        sdk::Error::Entropy => Q_PERIAPT_ERR_ENTROPY,
        sdk::Error::ResourceLimit => Q_PERIAPT_ERR_RESOURCE_LIMIT,
        sdk::Error::InvalidLimits => Q_PERIAPT_ERR_LIMITS,
        sdk::Error::InvalidPurpose => Q_PERIAPT_ERR_PURPOSE,
        sdk::Error::InvalidPrivateKey => Q_PERIAPT_ERR_INVALID_PRIVATE_KEY,
        sdk::Error::Backend => Q_PERIAPT_ERR_INTERNAL,
    }
}

// The preferred lane is only a hint. No call state lives in TLS, and a
// permit can be dropped by a different thread. No lock spans SDK work.
const ADMISSION_LANE_COUNT: usize = 16;
const ADMISSION_LANE_CAPACITY: usize = Q_PERIAPT_SDK_MAX_CALLS / ADMISSION_LANE_COUNT;

const _: () = assert!(ADMISSION_LANE_COUNT * ADMISSION_LANE_CAPACITY == Q_PERIAPT_SDK_MAX_CALLS);

// Each two-way cache bucket grants exclusive access.
#[cfg(target_os = "macos")]
type HotLock<T> = std::sync::RwLock<T>;

#[cfg(not(target_os = "macos"))]
type HotLock<T> = std::sync::Mutex<T>;

#[cfg(target_os = "macos")]
type HotGuard<'a, T> = std::sync::RwLockWriteGuard<'a, T>;

#[cfg(not(target_os = "macos"))]
type HotGuard<'a, T> = std::sync::MutexGuard<'a, T>;

#[inline]
fn exclusive<T>(lock: &HotLock<T>) -> std::sync::LockResult<HotGuard<'_, T>> {
    #[cfg(target_os = "macos")]
    {
        lock.write()
    }

    #[cfg(not(target_os = "macos"))]
    {
        lock.lock()
    }
}

fn preferred_lane() -> usize {
    static NEXT_LANE: AtomicUsize = AtomicUsize::new(0);

    fn next_lane() -> usize {
        NEXT_LANE.fetch_add(1, Ordering::Relaxed) % ADMISSION_LANE_COUNT
    }

    std::thread_local! {
        static LANE: usize = next_lane();
    }

    match LANE.try_with(|lane| *lane) {
        Ok(lane) => lane,
        Err(_) => next_lane(),
    }
}

#[repr(align(128))]
struct AdmissionLane(AtomicUsize);
static ADMISSION_LANES: [AdmissionLane; ADMISSION_LANE_COUNT] =
    [const { AdmissionLane(AtomicUsize::new(0)) }; ADMISSION_LANE_COUNT];

const ADMISSION_FROZEN: usize = ADMISSION_LANE_CAPACITY.next_power_of_two() << 1;
const ADMISSION_COUNT_MASK: usize = !ADMISSION_FROZEN;
const _: () = assert!(ADMISSION_LANE_CAPACITY < ADMISSION_FROZEN);
static ADMISSION_SLOW_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Admission {
    lane: &'static AdmissionLane,
}
// Successful changes of lane counts and the saturation snapshot share a
// single order. In particular a release on one lane must remain ordered
// before a later acquisition on another, even while the lanes are frozen.
// Failed probes only supply hints for another checked compare-exchange.
struct AdmissionThaw;

impl Drop for AdmissionThaw {
    fn drop(&mut self) {
        for lane in &ADMISSION_LANES {
            lane.0.fetch_and(ADMISSION_COUNT_MASK, Ordering::SeqCst);
        }
    }
}

impl Admission {
    #[inline]
    fn enter() -> StatusResult<Self> {
        let lane = ADMISSION_LANES
            .get(preferred_lane())
            .ok_or(Q_PERIAPT_ERR_INTERNAL)?;
        match lane
            .0
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::Relaxed)
        {
            Ok(_) => Ok(Self { lane }),
            Err(observed) => Self::enter_contended(lane, observed),
        }
    }

    #[cold]
    fn enter_contended(lane: &'static AdmissionLane, mut observed: usize) -> StatusResult<Self> {
        for _ in 0..4 {
            if observed >= ADMISSION_LANE_CAPACITY {
                break;
            }
            match lane.0.compare_exchange(
                observed,
                observed + 1,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(Self { lane }),
                Err(current) => observed = current,
            }
        }
        for lane in &ADMISSION_LANES {
            if lane
                .0
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                return Ok(Self { lane });
            }
        }
        Self::enter_slow()
    }

    #[cold]
    #[inline(never)]
    fn enter_slow() -> StatusResult<Self> {
        let _lock = ADMISSION_SLOW_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Reverse drop order guarantees thaw before unlocking.
        let _thaw = AdmissionThaw;
        for lane in &ADMISSION_LANES {
            lane.0.fetch_or(ADMISSION_FROZEN, Ordering::SeqCst);
        }

        // All increments are now excluded. Drops can only decrease counts.
        for lane in &ADMISSION_LANES {
            let count = lane.0.load(Ordering::SeqCst) & ADMISSION_COUNT_MASK;
            if count < ADMISSION_LANE_CAPACITY {
                // This increment is the slow-path success linearization point.
                lane.0.fetch_add(1, Ordering::SeqCst);
                return Ok(Self { lane });
            }
        }
        // Every lane was full at its rescan, hence all were full when
        // the final lane was frozen. Failure linearizes at that freeze.
        Err(Q_PERIAPT_ERR_RESOURCE_LIMIT)
    }
}

impl Drop for Admission {
    #[inline]
    fn drop(&mut self) {
        // Subtraction preserves the freeze bit and linearizes release.
        self.lane.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
fn active_calls() -> usize {
    ADMISSION_LANES
        .iter()
        .map(|lane| lane.0.load(Ordering::Relaxed) & ADMISSION_COUNT_MASK)
        .sum()
}

#[derive(Clone, Copy)]
struct InputSpec {
    span: QPeriaptInput,
    min: usize,
    max: usize,
}
fn input(span: QPeriaptInput, min: usize, max: usize) -> InputSpec {
    InputSpec { span, min, max }
}
#[derive(Clone, Copy)]
enum CallMode {
    Standard,
    // Activation must remain available under call-budget exhaustion. It uses
    // only resources reserved before the host persists the next policy.
    Activation,
    // The public-key export writes every byte via OutBuf on success. Defer
    // initialization until failure; never borrow its uninitialized output.
    PublicKey,
}
struct OutputGuard<const N: usize> {
    outputs: [QPeriaptOutput; N],
    initialized: bool,
    committed: bool,
}
impl<const N: usize> OutputGuard<N> {
    // Call only after complete range/shape/alias checks and the C validity contract.
    unsafe fn new(outputs: [QPeriaptOutput; N]) -> Self {
        Self {
            outputs,
            initialized: false,
            committed: false,
        }
    }

    fn initialize(&mut self) {
        for output in self.outputs {
            // SAFETY: the caller guarantees each validated region is writable.
            unsafe { std::ptr::write_bytes(output.data, 0, output.len) };
        }
        self.initialized = true;
    }
}
impl<const N: usize> Drop for OutputGuard<N> {
    fn drop(&mut self) {
        if !self.committed {
            // Even rejection before the first raw write must leave a fully
            // initialized region before secure_wipe may borrow it as a slice.
            if !self.initialized {
                self.initialize();
            }
            for output in self.outputs {
                // SAFETY: initialize wrote every byte; the C call still owns the
                // valid, disjoint region. Erase success fragments even on panic.
                unsafe {
                    q_periapt_core::secure_wipe(std::slice::from_raw_parts_mut(
                        output.data,
                        output.len,
                    ));
                }
            }
        }
    }
}

/// Invalid pointer shapes/lengths or aliasing leave outputs untouched. Once the
/// entire I/O shape is validated, every subsequent failure leaves outputs zero.
unsafe fn execute<const I: usize, const O: usize>(
    inputs: [InputSpec; I],
    outputs: [(QPeriaptOutput, usize); O],
    operation: impl FnOnce() -> StatusResult<()>,
) -> i32 {
    // SAFETY: the same public validity contract applies to all modes.
    unsafe { execute_with_mode(inputs, outputs, CallMode::Standard, operation) }
}

unsafe fn execute_with_mode<const I: usize, const O: usize>(
    inputs: [InputSpec; I],
    outputs: [(QPeriaptOutput, usize); O],
    mode: CallMode,
    operation: impl FnOnce() -> StatusResult<()>,
) -> i32 {
    for spec in inputs {
        if spec.span.len < spec.min
            || spec.span.len > spec.max
            || !region_ok(spec.span.data, spec.span.len)
        {
            return Q_PERIAPT_ERR_LENGTH;
        }
        if spec.span.len != 0 && spec.span.data.is_null() {
            return Q_PERIAPT_ERR_NULL;
        }
    }
    for (span, expected) in outputs {
        if span.len != expected || !region_ok(span.data, span.len) {
            return Q_PERIAPT_ERR_LENGTH;
        }
        if span.data.is_null() {
            return Q_PERIAPT_ERR_NULL;
        }
    }
    if outputs_alias(
        &inputs.map(|i| (i.span.data, i.span.len)),
        &outputs.map(|(o, _)| (o.data.cast_const(), o.len)),
    ) {
        return Q_PERIAPT_ERR_ALIASING;
    }
    // SAFETY: every shape and alias check succeeded; validity is the public C contract.
    let mut guard = unsafe { OutputGuard::new(outputs.map(|(span, _)| span)) };
    if !matches!(mode, CallMode::PublicKey) {
        guard.initialize();
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _admission = if !matches!(mode, CallMode::Activation) {
            Some(Admission::enter()?)
        } else {
            None
        };
        operation()
    }))
    .unwrap_or(Err(Q_PERIAPT_ERR_PANIC));
    match result {
        Ok(()) => {
            guard.committed = true;
            Q_PERIAPT_OK
        }
        Err(error) => error,
    }
}

unsafe fn read<'a>(span: QPeriaptInput) -> StatusResult<&'a [u8]> {
    // SAFETY: execute validated the bounded input; the enclosing C caller
    // guarantees its readability and lifetime through this synchronous call.
    unsafe { in_slice(span.data, span.len) }.ok_or(Q_PERIAPT_ERR_NULL)
}
unsafe fn write(span: QPeriaptOutput, bytes: &[u8]) -> StatusResult<()> {
    // SAFETY: execute established a valid disjoint output of the exact size.
    let mut output = unsafe { out_buf(span.data, span.len) }.ok_or(Q_PERIAPT_ERR_NULL)?;
    if output.len() != bytes.len() {
        return Err(Q_PERIAPT_ERR_INTERNAL);
    }
    output.copy_from_slice(bytes);
    Ok(())
}
fn handle_output(out: *mut u64) -> QPeriaptOutput {
    QPeriaptOutput {
        data: out.cast(),
        len: 8,
    }
}

fn runtime(handle: u64) -> StatusResult<Arc<sdk::Runtime>> {
    match owner_registry().get(handle)?.0 {
        Object::Runtime(runtime) => Ok(runtime),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Object::Persistent(owner) => Ok(Arc::clone(&owner.runtime)),
        _ => Err(Q_PERIAPT_ERR_CLOSED),
    }
}

/// Return the additive SDK contract revision, without changing C ABI major 2.
#[no_mangle]
pub extern "C" fn q_periapt_sdk_extension_version() -> u32 {
    const _: [(); Q_PERIAPT_SDK_PUBLIC_KEY_LEN] = [(); sdk::PUBLIC_KEY_LEN];
    const _: [(); Q_PERIAPT_SDK_CIPHERTEXT_LEN] = [(); sdk::CIPHERTEXT_LEN];
    const _: [(); Q_PERIAPT_SDK_EXPANDED_KEY_LEN] = [(); sdk::expert::EXPANDED_KEY_LEN];
    Q_PERIAPT_SDK_EXTENSION_VERSION
}

/// Explicit expert import of the expanded ContextBound format. Uses fresh
/// platform coins for pairwise validation and derives the paired public keys.
/// # Safety
/// `encoded` is readable/immutable for 2440 bytes; `out_key` is writable for eight
/// bytes and disjoint. The caller owns and must protect/erase the input copy.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_expert_key_import(
    handle: u64,
    encoded: QPeriaptInput,
    out_key: *mut u64,
) -> i32 {
    let output = handle_output(out_key);
    // SAFETY: execute validates all buffer shapes/aliases before access.
    unsafe {
        execute(
            [input(
                encoded,
                sdk::expert::EXPANDED_KEY_LEN,
                sdk::expert::EXPANDED_KEY_LEN,
            )],
            [(output, 8)],
            || {
                let runtime = runtime(handle)?;
                let mut slot = owner_registry().reserve(handle)?;
                let key =
                    sdk::expert::import_expanded(&runtime, read(encoded)?).map_err(map_error)?;
                slot.install(Object::Key(Arc::new(RwLock::new(key))))?;
                write(output, &slot.id().to_ne_bytes())?;
                slot.publish()
            },
        )
    }
}

/// Explicit plaintext export for professional key transfer. This is not a
/// default getter, encrypted storage, an authorization token or a seed key.
/// # Safety
/// `output` is writable for exactly 2440 bytes; the caller owns its erasure.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_expert_key_export(
    handle: u64,
    output: QPeriaptOutput,
) -> i32 {
    // SAFETY: the public output validity/lifetime contract applies.
    unsafe {
        execute([], [(output, sdk::expert::EXPANDED_KEY_LEN)], || {
            let key = owner_registry().key(handle)?;
            let key = key.read().map_err(|_| Q_PERIAPT_ERR_INTERNAL)?;
            write(
                output,
                sdk::expert::export_expanded(&key)
                    .map_err(map_error)?
                    .as_bytes(),
            )
        })
    }
}

/// Prepare a strictly newer signed policy using the runtime's pinned root.
/// No new-policy key operation is possible before explicit activation.
/// # Safety
/// Policy/signature are readable and immutable, `out_update` is writable for
/// eight bytes and disjoint from inputs. Policy <=64 KiB, signature 3309 bytes.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_runtime_prepare_update(
    handle: u64,
    policy: QPeriaptInput,
    signature: QPeriaptInput,
    out_update: *mut u64,
) -> i32 {
    let output = handle_output(out_update);
    // SAFETY: shapes and aliasing precede reads/publication.
    unsafe {
        execute(
            [input(policy, 1, 65_536), input(signature, 3309, 3309)],
            [(output, 8)],
            || {
                let runtime = match owner_registry().get(handle)?.0 {
                    Object::Runtime(runtime) => runtime,
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    Object::Persistent(_) => return Err(Q_PERIAPT_ERR_STORAGE_REQUIRED),
                    _ => return Err(Q_PERIAPT_ERR_CLOSED),
                };
                let mut slot = owner_registry().reserve(handle)?;
                let update = runtime
                    .prepare_policy_update(read(policy)?, read(signature)?)
                    .map_err(map_error)?;
                slot.install_policy_update(update)?;
                write(output, &slot.id().to_ne_bytes())?;
                slot.publish()
            },
        )
    }
}

/// Return previous || next trusted states (36 bytes each) for the host's atomic
/// compare-and-persist operation. These public bytes are not an authority token.
/// # Safety
/// `output` is writable for exactly 72 bytes for the entire call.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_policy_update_states(
    handle: u64,
    output: QPeriaptOutput,
) -> i32 {
    // SAFETY: the validated output remains writable throughout the call.
    unsafe {
        execute(
            [],
            [(output, Q_PERIAPT_SDK_POLICY_UPDATE_STATES_LEN)],
            || {
                let Object::PolicyUpdate { value, .. } = owner_registry().get(handle)?.0 else {
                    return Err(Q_PERIAPT_ERR_CLOSED);
                };
                let update = value.read().map_err(|_| Q_PERIAPT_ERR_INTERNAL)?;
                let (previous, next) = update
                    .as_ref()
                    .ok_or(Q_PERIAPT_ERR_CLOSED)?
                    .states()
                    .map_err(map_error)?;
                let mut bytes = [0; Q_PERIAPT_SDK_POLICY_UPDATE_STATES_LEN];
                let (left, right) = bytes.split_at_mut(36);
                left.copy_from_slice(&previous.encode());
                right.copy_from_slice(&next.encode());
                write(output, &bytes)
            },
        )
    }
}

/// Activate only after host compare-and-persist succeeds. Consumes the update
/// handle, returns a different runtime handle and revokes/drains old children.
/// Activation/disposal are exempt from the call budget and need no new slot.
/// On failure after persistence, stop old-runtime use and recover from the
/// signed policy plus persisted state; the SDK cannot inspect external storage.
/// # Safety
/// `out_runtime` is writable for eight bytes throughout the call.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_policy_update_activate(
    handle: u64,
    out_runtime: *mut u64,
) -> i32 {
    let output = handle_output(out_runtime);
    // SAFETY: the unmetered transition retains the full shape/alias/output checks.
    unsafe {
        execute_with_mode([], [(output, 8)], CallMode::Activation, || {
            let (Object::PolicyUpdate { value, successor }, parent) =
                owner_registry().get(handle)?
            else {
                return Err(Q_PERIAPT_ERR_CLOSED);
            };
            let mut update = match value.write() {
                Ok(update) => update,
                Err(poisoned) => {
                    drop(poisoned);
                    // Cleanup may recover the poisoned update only to dispose it.
                    // Preserve an internal-error result even if disposal succeeds.
                    return match owner_registry().close(parent) {
                        Ok(()) | Err(Q_PERIAPT_ERR_CLOSED) => Err(Q_PERIAPT_ERR_INTERNAL),
                        Err(error) => Err(error),
                    };
                }
            };
            write(output, &successor.to_ne_bytes())?;
            let (slot, parent) =
                owner_registry().activate_policy_update(handle, &value, &mut update)?;
            drop(update); // parent disposal must never wait on our own update lock
            match owner_registry().close(parent) {
                Ok(()) | Err(Q_PERIAPT_ERR_CLOSED) => {} // another closer may own disposal
                Err(error) => return Err(error),
            }
            slot.publish()
        })
    }
}

/// Construct a verified immutable runtime; no serialized decision is accepted.
/// Persist its trusted state atomically before use. A valid policy excluding the
/// fixed suite/profile creates a disabled runtime; query runtime_enabled. Its
/// key operations return POLICY, while future signed updates remain possible.
///
/// # Safety
/// `options` initially provides four readable immutable bytes (`struct_size`).
/// Matching size requires the eight-byte size/revision prefix; matching revision
/// requires the fully initialized complete structure. Unsupported size/revision
/// returns LIMITS without reading later fields or writing output. Every accepted
/// input buffer is readable and immutable for its length throughout the call;
/// `out_runtime` is writable for eight bytes. No input/output regions may overlap.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_runtime_new(
    options: *const QPeriaptRuntimeOptions,
    out_runtime: *mut u64,
) -> i32 {
    // SAFETY: the caller supplies the readable prefix and, when supported,
    // the complete object according to the staged validity contract above.
    if let Err(error) =
        unsafe { validate_options_prefix(options.cast(), size_of::<QPeriaptRuntimeOptions>()) }
    {
        return error;
    }
    // SAFETY: complete initialized structure is required by this function's contract.
    let config = unsafe { options.read_unaligned() };
    let header = QPeriaptInput {
        data: options.cast(),
        len: size_of::<QPeriaptRuntimeOptions>(),
    };
    let output = handle_output(out_runtime);
    // SAFETY: the documented C contract covers all input and output buffers.
    unsafe {
        execute(
            [
                input(header, header.len, header.len),
                input(config.policy, 1, 65_536),
                input(config.signature, 3309, 3309),
                input(config.trust_root, 1952, 1952),
                input(
                    config.previous_state,
                    if config.previous_state.len == 0 {
                        0
                    } else {
                        TrustedPolicyState::ENCODED_LEN
                    },
                    TrustedPolicyState::ENCODED_LEN,
                ),
            ],
            [(output, 8)],
            || {
                let mut slot = owner_registry().reserve(0)?;
                let previous = read(config.previous_state)?;
                let previous = if previous.is_empty() {
                    None
                } else {
                    Some(TrustedPolicyState::decode(previous).map_err(|_| Q_PERIAPT_ERR_POLICY)?)
                };
                let runtime = sdk::Runtime::from_signed_policy(
                    read(config.policy)?,
                    read(config.signature)?,
                    read(config.trust_root)?,
                    previous.as_ref(),
                    sdk::Limits {
                        max_live_keys: config.max_live_keys as usize,
                        max_in_flight: config.max_in_flight as usize,
                    },
                )
                .map_err(map_error)?;
                slot.install(Object::Runtime(Arc::new(runtime)))?;
                write(output, &slot.id().to_ne_bytes())?;
                slot.publish()
            },
        )
    }
}

/// Read the authenticated persistent state (36 bytes).
/// # Safety
/// `output` is a valid writable region of exactly 36 bytes for this call.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_runtime_state(handle: u64, output: QPeriaptOutput) -> i32 {
    // SAFETY: output validity is required by the public contract.
    unsafe {
        execute([], [(output, 36)], || {
            let runtime = runtime(handle)?;
            // An unwind can revoke a persistent epoch before its registry slot
            // is explicitly disposed. Closed owners must not report stale
            // metadata as a successful recovery-state query.
            runtime.is_enabled().map_err(map_error)?;
            write(output, &runtime.trusted_state().encode())
        })
    }
}

/// Return whether this runtime's authenticated policy permits the fixed suite:
/// one means enabled, zero means disabled. This is not a lease across close.
/// # Safety
/// `out_enabled` is writable for four bytes throughout the call.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_runtime_enabled(handle: u64, out_enabled: *mut u32) -> i32 {
    let output = QPeriaptOutput {
        data: out_enabled.cast(),
        len: 4,
    };
    // SAFETY: the output's validity/lifetime is the caller's contract.
    unsafe {
        execute([], [(output, 4)], || {
            let enabled = u32::from(runtime(handle)?.is_enabled().map_err(map_error)?);
            write(output, &enabled.to_ne_bytes())
        })
    }
}

/// Generate a hybrid key using platform randomness. Private bytes remain owned.
/// # Safety
/// `out_key` is writable for eight bytes for this call.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_key_generate(handle: u64, out_key: *mut u64) -> i32 {
    let output = handle_output(out_key);
    // SAFETY: output validity is required by the public contract.
    unsafe {
        execute([], [(output, 8)], || {
            let runtime = runtime(handle)?;
            #[cfg(all(
                any(target_os = "linux", windows),
                target_pointer_width = "64",
                target_has_atomic = "64"
            ))]
            let _generation = progress::Generation::start();
            let mut slot = owner_registry().reserve(handle)?;
            let key = runtime.generate_key().map_err(map_error)?;
            slot.install(Object::Key(Arc::new(RwLock::new(key))))?;
            write(output, &slot.id().to_ne_bytes())?;
            slot.publish()
        })
    }
}

/// Export only the key's canonical public bytes (1216 bytes).
/// # Safety
/// `output` is a valid writable region of exactly the published public-key size.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_key_public(handle: u64, output: QPeriaptOutput) -> i32 {
    // SAFETY: the caller supplies writable storage. execute_with_mode checks
    // the entire range before invoking the closure. The length check below
    // partitions that range into disjoint, exhaustive spans, so the offset
    // cannot wrap. Both writes use OutBuf without borrowing or reading the
    // potentially uninitialized destination.
    let status = unsafe {
        execute_with_mode(
            [],
            [(output, Q_PERIAPT_SDK_PUBLIC_KEY_LEN)],
            CallMode::PublicKey,
            || {
                #[cfg(any(target_os = "macos", target_os = "linux", windows))]
                let key = owner_registry().public_read_key(handle)?;
                #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
                let key = owner_registry().key(handle)?;
                let key = key.read().map_err(|_| Q_PERIAPT_ERR_INTERNAL)?;
                let public_key = key.public_key().map_err(map_error)?;
                let (pq, traditional) = public_key.as_wire_parts();
                if pq.len().checked_add(traditional.len()) != Some(output.len) {
                    return Err(Q_PERIAPT_ERR_INTERNAL);
                }

                let prefix = QPeriaptOutput {
                    data: output.data,
                    len: pq.len(),
                };
                let suffix = QPeriaptOutput {
                    data: output.data.wrapping_add(pq.len()),
                    len: traditional.len(),
                };
                write(prefix, pq)?;
                write(suffix, traditional)
            },
        )
    };
    #[cfg(all(
        any(target_os = "linux", windows),
        target_pointer_width = "64",
        target_has_atomic = "64"
    ))]
    if status == Q_PERIAPT_OK {
        #[cfg(target_os = "linux")]
        progress::after_public_read(handle);
        #[cfg(windows)]
        progress::after_public_read();
    }
    status
}

/// Encapsulate with fresh platform randomness, returning ciphertext and a secret owner.
/// # Safety
/// Input regions are readable/immutable for the call. Outputs are writable for
/// their stated lengths and disjoint from all inputs and each other.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_encapsulate(
    handle: u64,
    peer: QPeriaptInput,
    context: QPeriaptInput,
    ciphertext: QPeriaptOutput,
    out_secret: *mut u64,
) -> i32 {
    let secret_out = handle_output(out_secret);
    // SAFETY: the caller guarantees buffer validity; execute checks shapes/aliasing first.
    unsafe {
        execute(
            [
                input(peer, sdk::PUBLIC_KEY_LEN, sdk::PUBLIC_KEY_LEN),
                input(context, 0, 65_536),
            ],
            [(ciphertext, sdk::CIPHERTEXT_LEN), (secret_out, 8)],
            || {
                let runtime = runtime(handle)?;
                let mut slot = owner_registry().reserve(handle)?;
                let peer = PublicKey::from_bytes(read(peer)?).map_err(map_error)?;
                let result = runtime
                    .encapsulate(&peer, read(context)?)
                    .map_err(map_error)?;
                slot.install(Object::Secret(Arc::new(RwLock::new(result.secret))))?;
                write(ciphertext, &result.ciphertext.to_bytes())?;
                write(secret_out, &slot.id().to_ne_bytes())?;
                slot.publish()
            },
        )
    }
}

/// Decapsulate with the owner's paired keys and verified runtime. Correct-length
/// invalid PQ ciphertexts still succeed with an implicit-rejection secret.
/// # Safety
/// Inputs are readable/immutable for the call; `out_secret` is writable for
/// eight bytes and disjoint from inputs.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_decapsulate(
    handle: u64,
    ciphertext: QPeriaptInput,
    context: QPeriaptInput,
    out_secret: *mut u64,
) -> i32 {
    let output = handle_output(out_secret);
    // SAFETY: the documented validity/lifetime contract applies to all regions.
    unsafe {
        execute(
            [
                input(ciphertext, sdk::CIPHERTEXT_LEN, sdk::CIPHERTEXT_LEN),
                input(context, 0, 65_536),
            ],
            [(output, 8)],
            || {
                let (object, parent) = owner_registry().get(handle)?;
                let Object::Key(key) = object else {
                    return Err(Q_PERIAPT_ERR_CLOSED);
                };
                let mut slot = owner_registry().reserve(parent)?;
                let key = key.read().map_err(|_| Q_PERIAPT_ERR_INTERNAL)?;
                let ciphertext = Ciphertext::from_bytes(read(ciphertext)?).map_err(map_error)?;
                let secret = key
                    .decapsulate(&ciphertext, read(context)?)
                    .map_err(map_error)?;
                slot.install(Object::Secret(Arc::new(RwLock::new(secret))))?;
                write(output, &slot.id().to_ne_bytes())?;
                slot.publish()
            },
        )
    }
}

/// Explicitly copy a combined secret for an external protocol/KDF. The caller
/// owns this exported copy; this is not a private-key export or key confirmation.
/// # Safety
/// `output` is a valid writable region of exactly 32 bytes for the call.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_secret_export(handle: u64, output: QPeriaptOutput) -> i32 {
    // SAFETY: output validity is required by the public contract.
    unsafe {
        execute([], [(output, 32)], || {
            let Object::Secret(secret) = owner_registry().get(handle)?.0 else {
                return Err(Q_PERIAPT_ERR_CLOSED);
            };
            let secret = secret.read().map_err(|_| Q_PERIAPT_ERR_INTERNAL)?;
            write(
                output,
                secret.export_for_protocol().map_err(map_error)?.as_bytes(),
            )
        })
    }
}

/// Derive an owned 256-bit application key using version-1 HKDF-SHA-256. Binds
/// runtime policy/root, fixed suite/profile, purpose, protocol label and context.
/// This is not a TLS key schedule, peer authentication or key confirmation.
/// # Safety
/// Inputs are readable/immutable for the call; `out_key` is writable for eight
/// bytes and disjoint from inputs. Label is 1..=255 bytes; context is <=64 KiB.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_secret_derive(
    handle: u64,
    purpose: u32,
    protocol_label: QPeriaptInput,
    context: QPeriaptInput,
    out_key: *mut u64,
) -> i32 {
    let output = handle_output(out_key);
    // SAFETY: execute validates all public extents/aliasing before accessing them.
    unsafe {
        execute(
            [
                input(protocol_label, 1, sdk::MAX_PROTOCOL_LABEL_BYTES),
                input(context, 0, 65_536),
            ],
            [(output, 8)],
            || {
                let purpose = sdk::KeyPurpose::try_from(purpose).map_err(map_error)?;
                let (object, parent) = owner_registry().get(handle)?;
                let Object::Secret(secret) = object else {
                    return Err(Q_PERIAPT_ERR_CLOSED);
                };
                let mut slot = owner_registry().reserve(parent)?;
                let secret = secret.read().map_err(|_| Q_PERIAPT_ERR_INTERNAL)?;
                let key = secret
                    .derive_key(purpose, read(protocol_label)?, read(context)?)
                    .map_err(map_error)?;
                slot.install(Object::DerivedKey(Arc::new(RwLock::new(key))))?;
                write(output, &slot.id().to_ne_bytes())?;
                slot.publish()
            },
        )
    }
}

/// Explicitly copy one derived application key. A KEM-secret handle is rejected.
/// The caller owns and must erase the exported copy.
/// # Safety
/// `output` is writable for exactly 32 bytes for the entire call.
#[no_mangle]
pub unsafe extern "C" fn q_periapt_sdk_derived_key_export(
    handle: u64,
    output: QPeriaptOutput,
) -> i32 {
    // SAFETY: output validity is required by the caller contract.
    unsafe {
        execute([], [(output, 32)], || {
            let Object::DerivedKey(key) = owner_registry().get(handle)?.0 else {
                return Err(Q_PERIAPT_ERR_CLOSED);
            };
            let key = key.read().map_err(|_| Q_PERIAPT_ERR_INTERNAL)?;
            write(
                output,
                key.export_for_protocol().map_err(map_error)?.as_bytes(),
            )
        })
    }
}

/// Revoke an owner handle. Runtime close also revokes all child handles and
/// disposes those still registered. Operations retain memory until their lease
/// ends; no new child can publish after runtime revocation. A concurrent closer
/// may already own disposal of a child. Repeated close returns ERR_CLOSED.
#[no_mangle]
pub extern "C" fn q_periapt_sdk_close(handle: u64) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| owner_registry().close(handle))) {
        Ok(Ok(())) => Q_PERIAPT_OK,
        Ok(Err(error)) => error,
        Err(_) => Q_PERIAPT_ERR_PANIC,
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_has_atomic = "64"
))]
mod progress {
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[repr(align(128))]
    struct Count(AtomicUsize);
    // Preserve the active count across wraparound of the activity epoch.
    const COUNT: usize = 0x7f;
    const STEP: usize = COUNT + 1;
    const _: () = assert!(super::Q_PERIAPT_SDK_MAX_CALLS <= COUNT);
    // A relaxed sample can only cause or skip a yield. It is shared across
    // runtimes and never participates in admission or revocation.
    static ACTIVE: Count = Count(AtomicUsize::new(0));
    #[must_use]
    pub(super) struct Generation(());
    impl Generation {
        #[inline]
        pub(super) fn start() -> Self {
            ACTIVE.0.fetch_add(STEP + 1, Ordering::Relaxed);
            Self(())
        }
    }
    impl Drop for Generation {
        #[inline]
        fn drop(&mut self) {
            ACTIVE.0.fetch_add(STEP - 1, Ordering::Relaxed);
        }
    }
    // Counts of successful reads. These control the scheduling hint only.
    // The independent ARM reader uses a longer window than the x86 reader.
    const PERIOD: u16 = if cfg!(target_arch = "aarch64") {
        1_792
    } else {
        1_280
    };
    std::thread_local! {
        static LAST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static REMAINING: std::cell::Cell<u16> = const { std::cell::Cell::new(PERIOD) };
        #[cfg(target_arch="aarch64")]
        static SHARED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    // Routing and scheduling only. A hit never grants access. The next
    // sample clears the handle even if the calling thread changes keys.
    #[cfg(target_arch = "aarch64")]
    #[inline]
    pub(super) fn recently_shared(handle: u64) -> bool {
        handle != 0
            && SHARED
                .try_with(|last| last.get() == handle)
                .unwrap_or(false)
    }

    // Only a slow lookup with another live lease can shorten this budget.
    // A replica or an old weak hint alone is not evidence of a current reader.
    #[cfg(target_arch = "aarch64")]
    #[inline]
    pub(super) fn shared_reader(handle: u64) {
        let _ = SHARED.try_with(|last| last.set(handle));
        let _ = REMAINING.try_with(|left| left.set(left.get().min(64)));
    }
    // All permits and locks are gone before the caller invokes this hint.
    #[inline]
    pub(super) fn after_public_read(handle: u64) {
        let sample = REMAINING.try_with(|left| {
            let n = left.get().wrapping_sub(1);
            left.set(n);
            n == 0
        });
        if matches!(sample, Ok(true)) {
            observe(handle);
        }
    }
    // Two matching active samples consume one hint. A generation that
    // finishes or starts between probes changes the epoch, even when
    // the number of active writers is unchanged.
    fn stalled(last: &std::cell::Cell<usize>, word: usize) -> bool {
        if word & COUNT != 0 && last.get() == word {
            last.set(0);
            true
        } else {
            last.set(word);
            false
        }
    }
    #[cold]
    #[inline(never)]
    fn observe(handle: u64) {
        let _ = REMAINING.try_with(|left| left.set(PERIOD));
        #[cfg(target_arch = "aarch64")]
        let shared = SHARED
            .try_with(|last| last.replace(0) == handle)
            .unwrap_or(false);
        #[cfg(not(target_arch = "aarch64"))]
        let shared = {
            let _ = handle;
            false
        };
        let waiting = LAST
            .try_with(|last| {
                if shared {
                    last.set(0);
                    false
                } else {
                    stalled(last, ACTIVE.0.load(Ordering::Relaxed))
                }
            })
            .unwrap_or(false);
        if shared || waiting {
            std::thread::yield_now();
        }
    }
    #[test]
    fn two_active_samples_are_consumed_once_and_reset_on_progress() {
        let last = std::cell::Cell::new(0);
        let first = STEP + 1;
        let next = 3 * STEP + 1;
        assert!(!stalled(&last, 0));
        assert!(!stalled(&last, first));
        assert!(!stalled(&last, next));
        assert!(stalled(&last, next));
        assert!(!stalled(&last, next));
        assert!(!stalled(&last, 4 * STEP));
        assert!(!stalled(&last, 4 * STEP));
        assert!(!stalled(&last, 1));
        assert!(stalled(&last, 1));
    }
    #[cfg(all(test, target_arch = "aarch64"))]
    #[test]
    fn only_the_next_sample_uses_the_short_budget() {
        assert!(!recently_shared(0));
        shared_reader(7);
        assert!(recently_shared(7));
        assert!(!recently_shared(7 + (1_u64 << 32)));
        for _ in 0..63 {
            after_public_read(7);
        }
        REMAINING.with(|left| assert_eq!(left.get(), 1));
        shared_reader(7);
        after_public_read(9);
        assert!(!recently_shared(7));
        assert!(!recently_shared(9));
        REMAINING.with(|left| assert_eq!(left.get(), PERIOD));
    }
}

#[cfg(all(windows, target_pointer_width = "64", target_has_atomic = "64"))]
mod progress {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    // Low bits count active generations. Both entry and exit advance the
    // high bits so back-to-back generations can be distinguished even when
    // the active count is unchanged. Wraparound only affects a yield.
    const ACTIVE: usize = 0x7f;
    const EPOCH: usize = 1 << 7;
    const _: () = assert!(super::Q_PERIAPT_SDK_MAX_CALLS <= ACTIVE);
    const INTERVAL: usize = 32_768;
    const COOLDOWN: u8 = 3;
    const _: () = assert!(INTERVAL.is_power_of_two());
    #[repr(align(128))]
    struct Aligned(AtomicUsize);
    // Racing or wrapped samples can only change a scheduling hint.
    static WORD: Aligned = Aligned(AtomicUsize::new(0));
    #[must_use]
    pub(super) struct Generation(());
    impl Generation {
        #[inline]
        pub(super) fn start() -> Self {
            WORD.0.fetch_add(EPOCH + 1, Relaxed);
            Self(())
        }
    }
    impl Drop for Generation {
        #[inline]
        fn drop(&mut self) {
            WORD.0.fetch_add(EPOCH - 1, Relaxed);
        }
    }
    #[derive(Clone, Copy, Default)]
    struct Sample {
        previous: Option<usize>,
        yielded: bool,
        skip: u8,
    }
    // A second matching active sample suggests that the generator stalled.
    // After progress resumes, skip a few samples before rearming.
    #[inline]
    fn transition(s: Sample, word: usize) -> (Sample, bool) {
        if s.skip != 0 {
            return (
                Sample {
                    skip: s.skip - 1,
                    ..Sample::default()
                },
                false,
            );
        }
        if s.yielded && s.previous != Some(word) {
            return (
                Sample {
                    skip: COOLDOWN,
                    ..Sample::default()
                },
                false,
            );
        }
        let should_yield = word & ACTIVE != 0 && s.previous == Some(word);
        (
            Sample {
                previous: Some(word),
                yielded: should_yield,
                skip: 0,
            },
            should_yield,
        )
    }
    thread_local! {
        static READS: Cell<usize> = const { Cell::new(0) };
        static SAMPLE: Cell<Sample> = const {
            Cell::new(Sample { previous: None, yielded: false, skip: 0 })
        };
    }
    // Call only after a successful read, with all locks and permits released.
    #[inline]
    pub(super) fn after_public_read() {
        let due = READS
            .try_with(|reads| {
                let n = (reads.get() + 1) & (INTERVAL - 1);
                reads.set(n);
                n == 0
            })
            .unwrap_or(false);
        if !due {
            return;
        }
        observe();
    }
    #[cold]
    #[inline(never)]
    fn observe() {
        let should_yield = SAMPLE
            .try_with(|sample| {
                let s = sample.get();
                let word = if s.skip == 0 { WORD.0.load(Relaxed) } else { 0 };
                let (next, should_yield) = transition(s, word);
                sample.set(next);
                should_yield
            })
            .unwrap_or(false);
        if should_yield {
            std::thread::yield_now();
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn sampling_and_cooldown() {
            let active = EPOCH + 1;
            let changed = 3 * EPOCH + 1;
            let (s, y) = transition(Sample::default(), 0);
            assert!(!y);
            let (s, y) = transition(s, 0);
            assert!(!y);
            let (s, y) = transition(s, active);
            assert!(!y);
            let (s, y) = transition(s, active);
            assert!(y);
            let (s, y) = transition(s, active);
            assert!(y);
            let (mut s, y) = transition(s, changed);
            assert!(!y);
            assert_eq!(s.skip, COOLDOWN);
            assert_eq!(s.previous, None);
            for _ in 0..COOLDOWN {
                let (next, y) = transition(s, changed);
                assert!(!y);
                assert_eq!(next.previous, None);
                s = next;
            }
            assert_eq!(s.skip, 0);
            let (s, y) = transition(s, changed);
            assert!(!y);
            let (_, y) = transition(s, changed);
            assert!(y);
        }
        #[test]
        fn progress_without_yield_needs_no_cooldown() {
            let (s, _) = transition(Sample::default(), EPOCH + 1);
            let (s, y) = transition(s, 2 * EPOCH + 2);
            assert!(!y);
            assert_eq!(s.skip, 0);
            let (_, y) = transition(s, 2 * EPOCH + 2);
            assert!(y);
        }
    }
}
