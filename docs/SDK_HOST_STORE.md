# Host policy persistence in 0.2.0

The release evidence below describes the original 0.2.0 cohort. The
[v0.2.1 host store](https://github.com/billlza/q-periapt/blob/v0.2.1/crates/q-periapt-host-store/Cargo.toml)
uses redb 4.3.0. The [development manifest](../crates/q-periapt-host-store/Cargo.toml)
pins redb 4.6.0. A dependency version and an on-disk format number describe
different things. Use a copy of the store for upgrade testing.

`q-periapt-host-store::PolicyStore` supplies the SDK's persist-before-activate
sequence on macOS/Linux. Rust, the C functions and Swift/Kotlin's
`QPeriaptPersistentRuntime` share that implementation. The crate is published as
0.2.0, and the released native SDK has qualified Linux x86_64 and aarch64 package
consumers. Both peers in the retained installed macOS-to-Linux connection
checkpoint recover separate persisted state before use. The
[release evidence](https://github.com/billlza/q-periapt/tree/v0.2.0-verified-cohort/release/0.2.0)
and the checkpoints below identify the exact source, package and runtime scope.
**C ABI major stays 2; the SDK
table now has 51 exports**, including eight explicit policy-recovery helpers and
entry points. Existing declarations/layouts remain unchanged. SDK C persistent-runtime
entry points support macOS/Linux; the Rust storage and native Continuity platform
scope is recorded separately in the [installation guide](SDK_GETTING_STARTED.md).

The Windows Rust host-store implementation adds file-level private storage on local NTFS through the
same persist-before-activate sequence. It requires an absolute drive path and
current-user ownership, with DACL grants restricted to that user or LocalSystem.
Exclusive creation applies a protected DACL; admission never repairs permissions
on an existing path. Reparse points, multiple hard links, alternate streams,
device aliases and network volumes are rejected. Configuration reads use read-only
handles beneath the pinned private parent, reject empty or oversized files, and
recheck both file and parent DACLs. Callers still bound the actual read; an admitted
length is not an immutable-file guarantee. Prepared Windows directory trees can
be published without replacement when child handles are closed. Publication never
closes a caller-owned database; a live child causes native refusal and retains the
prepared tree. The Windows reference first-install coordinator instead completes
private state preparation, closes only its unreleased preparation owner, publishes
the complete directory, and re-admits it against the original inputs. A competing
opener can cause Busy after publication; a changed policy or missing key is refused
without repair. No owner is returned before exact final admission. Unix retains
its original live owner through publication. Anonymous private scratch remains
unsupported. Native Windows validation is separate from Unix evidence and does
not imply full Continuity qualification.

## Accepted state and ownership

`provision(path, policy, signature, root, limits)` is explicit first installation.
It verifies the signed document, initializes a fresh private staging database with
immediate two-phase commit, syncs its complete initial state, then publishes it by
NOREPLACE rename and pinned-parent sync. The same Database and exclusive lock remain
owned throughout; no second backend is constructed from a probe descriptor. Only
after publication does the caller receive its runtime owner. Existing destinations
are never overwritten. `open(path, root, limits)` opens existing state, validates its
schema/root/exact state and re-verifies the signed policy. Missing, empty, corrupt,
foreign or unsupported storage does not become first installation.

A failed creation is not proof that no state was installed. Before publication,
failure can retain a private `.private-attempt-v2-*/payload` while the formal
path remains absent. Only the original explicit first-use intent, before any active
use, can authorize a bounded retry; neither an arbitrary open error nor loss of a
previously active store authorizes it. After publication, an error retains the
formal database and its original state. Reconcile it with the same independently
retained root and configured signed policy. Publication never deletes the payload
or formal target; after publication it retires only its own control fields and may
fail partway through that retirement. No recovery scans or selects staging files.
The separate original attempt lease enables explicit bounded
[v2 publication maintenance](PRIVATE_PUBLICATION_MAINTENANCE.md), including empty
unpublished files, without weakening the operational-store opener. Incomplete and
legacy residues are refused; physical erasure is not provided.

Existing partial formal databases remain refused without schema initialization or
replacement. An admitted redb open can still update its own allocator/recovery
metadata before application-schema rejection; this is not a promise of byte-for-byte
read-only diagnostics. The low-level unreleased Rust initializer now borrows
`&Database` and returns `()`, while the helper retains and returns the original
Database. Product C/Swift runtime function signatures are unchanged.

`open_configured(path, policy, signature, root, limits)` also reconciles the
host's configured policy before exposing the runtime: the same exact state is
idempotent, a strictly newer valid policy is durably applied, and an older or
invalid policy is rejected. C and Swift always require this configured form.

`runtime()` returns a shared operational SDK runtime without policy-update
authority. The store privately retains `PolicyOwner`; manual
`prepare_policy_update` on its runtime aliases returns `UpdateOwnerRequired`.
Use `replace_policy` below. Successor aliases and reopened stores retain this
restriction, so a consumer cannot bypass the store's commit through an alias.
This is an API capability boundary, not isolation from hostile same-process
code that explicitly bootstraps another runtime. Keep the store alive while
using it: store close/drop revokes the runtime and all retained key/connection
aliases before releasing the file lease. Already admitted SDK calls may finish
with their existing leases. A valid disabling policy is stored and recovered as
a disabled runtime; endpoint/key creation then fails. It is never replaced by a
permissive default.

`replace_policy(expected, policy, signature)` performs:

1. Check the caller's expected version/digest and verify a strictly newer signed
   policy under the existing root. Stale inputs, rollback, equivocation and bad
   signatures leave the current runtime unchanged.
2. Re-read the exact current image inside a database write transaction and
   compare its state to `expected`. Write the complete signed image and new
   trusted state atomically.
3. Commit with immediate durability and two-phase commit, then activate the
   prepared runtime and revoke the previous one.

Any storage/commit/activation failure in the mutation phase closes the store and
its old runtime. The mutation temporarily owns its Active epoch on the stack;
unwinding also drops and revokes it, even if a caller catches the panic. Only a
completed activation restores the store. The panic itself is not swallowed. A commit error has an explicitly uncertain outcome. The host
must retain/reconcile the requested signed policy before serving again; opening
an old-or-new recoverable database is not permission to silently resume old
rights. If persistence succeeded but another thread closed the runtime before
activation, reopening recovers the new stored image. These are distinct outcomes.

The connection diagnostic always reconciles its configured signed policy
against the recovered floor before constructing an endpoint. Reapplying the
same exact policy requires no update; a newer document is committed; an older,
invalid or disabling configuration never opens a listener.

## Independent online-root recovery

The opt-in v2 image adds a fixed independent ML-DSA-65 recovery root. This is a
SDK policy-authority recovery profile exposed through Rust, C, Swift and Kotlin/JVM. It does
not implement threshold governance, a remotely authenticated issuer service, or
Continuity identity-root replacement. The original C/Swift constructors retain
v1 behavior and cannot open v2 without its required recovery configuration.

An online root can sign `u32::MAX` and exhaust normal policy updates. A v1 store
cannot recover that condition without explicit enrollment of independently
authorized recovery configuration. In v2, the online key cannot authorize root
replacement or consume its separate recovery-generation budget. Replacing a root
requires an already pinned recovery key and proof of possession by the incoming
online key over the same exact transition. A signature on the candidate policy
alone is insufficient. The initial and every incoming online key must differ from the recovery key,
and an online root already used in this store cannot return later.

1. At explicit first provisioning, independently retain
   `PolicyRecoveryTrust::new(scope, initial_root, recovery_root)`. The 32-byte scope
   must be nonzero. Obtain the recovery key's signature on `enrollment_message()`
   to prove that the configured key is usable, and call `provision_recoverable`.
   Existing v1 files are not silently enrolled. There is no recovery-root rotation
   in this profile; compromise/loss of that key needs a separate trust ceremony.
   Scope is an authorization domain, not a filesystem path or device identifier.
   Stores with the same original trust and exact predecessor/history can accept
   the same authorization. Use independently provisioned distinct scopes when
   per-store approval is required; no Continuity device permission is implied.
2. Generate one nonzero 32-byte operation ID and retain it. Call
   `prepare_authority_recovery` with the exact candidate policy/signature/root.
   It verifies the candidate and returns a statement with the original trust
   commitment, exact previous root and policy, committed history, generation,
   operation and target root/policy. It exposes no candidate runtime and changes
   no persistent state. Concurrent policy advancement makes the statement stale.
3. Independently inspect and authorize that statement. The recovery key signs
   `authorization_message()`; the incoming online key signs `possession_message()`.
   The role domains differ. Preserve the original statement, both signatures and
   exact target policy; assemble `PolicyRecoveryAuthorization` without treating
   that assembly/parsing as verification.
4. `recover_authority` verifies both role signatures and the candidate policy,
   checks exact predecessor/root/history, then atomically commits all nine image
   fields. Only afterwards does its prepared owner revoke old aliases and activate
   the successor. Signature/stale errors leave the old owner usable. Storage,
   uncertain commit or activation failures close the store; no old-policy fallback
   is returned. Allocations and successor preparation precede the commit.
5. After an uncertain outcome, use `open_recovering` with the ORIGINAL trust,
   authorization and target policy. `Applied` means this call committed it;
   `AlreadyApplied` means that exact target remains current;
   `AppliedThenAdvanced` means it committed but a later authorized policy/root is
   current. The last case never restores the older requested policy. An unrelated
   state fails. `open_recoverable_configured` similarly reconciles ordinary policy
   updates under the currently authenticated root before exposing a runtime.

The schema marker is `QPeriapt-Host-Policy-v2` in the existing policy table. In
addition to schema/root/policy/signature/state, it stores the original recovery
trust, enrollment signature, bounded authority history and latest signed receipt.
Every history entry is root SHA-256, operation ID and request digest (96 bytes);
genesis uses zero operation/request fields. The latest independent signature
commits the complete predecessor history. Reopening checks the external original
trust, enrollment, unique historical roots/operations, latest receipt signatures,
root, and current policy at or above that receipt's floor. The signed policy is
reverified before a runtime can be returned.

The generation must increase by exactly one; callers cannot jump it to a maximum.
There are at most **4,096 root replacements** per provisioned store. This explicit
lifetime/storage bound is not consumed by online policy updates. No history pruning
or capacity reset is supplied. The independent recovery authority remains trusted;
this is not a claim to survive its compromise or an unlimited sequence of changes.
The underlying SDK KATs, raw KEM format and 68-byte root/policy binding are unchanged.
Never reusing a historical online root prevents a local authority epoch from
recreating that old root identity. Possession proofs do not prove that a key is
fresh, uncompromised or unknown to an attacker; issuers must supply appropriate keys.

The canonical request is 2,168 bytes, in this order:

| Field | Bytes |
| --- | ---: |
| `QPRCV001` | 8 |
| SHA-256 trust commitment | 32 |
| Recovery generation, big-endian | 8 |
| Original operation ID | 32 |
| SHA-256 predecessor root | 32 |
| Previous `TrustedPolicyState` | 36 |
| SHA-256 predecessor history commitment | 32 |
| Incoming ML-DSA-65 root | 1,952 |
| Target `TrustedPolicyState` | 36 |

The authorization appends the 3,309-byte recovery signature and 3,309-byte incoming
possession signature, totaling 8,786 bytes. Domain strings and canonical encodings
are in `policy/recovery.rs`; parsing rejects truncated/trailing or out-of-bound
containers. Public digests, IDs and parsed statements are never authority tokens.

Protected-file storage still cannot detect restoration of an entire older disk
image. This path does not erase exported keys or retained backups, authorize an
expired Continuity credential, change a policy family, retire remote sessions,
or establish post-compromise message confidentiality. Continuity's family is
bound to its own policy signing key, and its renewal fixes family, signer and SDK
binding. Cross-family migration is outside this host-policy operation and must
preserve Continuity's separate authorization contract. The released package's
[installed qualification](https://github.com/billlza/q-periapt/blob/v0.2.0-verified-cohort/release/0.2.0/qualification/installed_coverage.json)
retains its declared execution scope; host-policy recovery does not substitute
for protocol review or authorize an implicit new installation.

## C, Swift and Kotlin ownership

### Explicit enrollment of an existing v1 policy image

First retain the exact current signed policy/state, original online root, an
independently chosen recovery root and scope, and its recovery-key enrollment
proof. These trust inputs must come from host authorization outside incoming
policies; the proof establishes possession, not that a peer may appoint a root.
Close the previous store owner before enrollment. Rust calls
`PolicyStore::enroll_recovery(path, expected_state, trust, proof, limits)`;
C calls `q_periapt_sdk_runtime_enroll_recovery_store` with the original signed
policy in `QPeriaptRecoverableStoreOptions`; Swift calls `enrollRecovery`.

Enrollment opens the existing protected file under its exclusive lease. It
authenticates the original policy and compares its exact root/version/digest to
the retained input. One immediate two-phase transaction adds the four recovery
fields and v2 schema marker while preserving the existing root, signed policy
and floor, including `u32::MAX` and a disabled policy. No runtime is returned
before persistence. Missing/corrupt files are never created or replaced.

Retry an error, lost result or cancellation with the same inputs. An identical
initial v2 configuration succeeds without another write; success states that
the configuration is present, not that this call performed a fresh commit.
The original retry rejects later policy/root changes and conflicting trust or
proofs instead of clearing history. Rust reports a stale expected state as
`StoreError::Stale`; its existing C mapping is `ERR_CLOSED`. Reconcile later
ordinary policy or root operations using their corresponding configured/recovery
entry points. Swift cancellation closes an undelivered owner while retaining
the durable enrollment. The old owner and its keys remain closed.

This upgrades the policy image inside a file readable by the current redb
backend. It does not migrate redb file format 2 to 3, reset rollback state,
rotate the recovery key, or migrate a Continuity account root.

### Recovery owner transfer

The additive recovery API uses `QPeriaptRecoverableStoreOptions`: the same
size/version prefix, path, candidate signed policy, runtime limits, and explicit
original scope/initial/recovery roots. `enrollment_signature` is required
for explicit provisioning and enrollment; both other open functions
require its canonical empty form. The enrollment-message and recovery-signing-
messages helpers produce canonical public statements without granting authority.
`q_periapt_sdk_runtime_prepare_recovery` changes no state. Retain its exact
request and collect both signatures before `q_periapt_sdk_runtime_recover_authority`.

An `APPLIED` mutation returns a new runtime handle and revokes the old epoch.
`ALREADY_APPLIED` and `APPLIED_THEN_ADVANCED` return **zero successor handle** and
preserve the current owner and children. They must not be treated as new owners.
`q_periapt_sdk_runtime_open_recovering_store` always returns an owner on success
because it acquires a new store lease, including when the receipt was already
applied. A post-commit publication failure reports `ERR_STORE_COMMITTED`; reopen
using the original authorization instead of assuming rollback. A v1 store reports
`ERR_RECOVERY_REQUIRED` and is never automatically enrolled.
Recovery reopen also requires the exact candidate signed policy bound by that
original authorization, even after later policy updates. Substituting a newer
policy is rejected. A successful reopen returns the persisted current runtime,
not the old candidate policy; ordinary `openRecoverable` takes the current policy.

Swift exposes `QPeriaptPolicyRecoveryTrust`, `QPeriaptPolicyRecoveryRequest`,
`QPeriaptPolicyRecoveryAuthorization`, and the corresponding persistent runtime
methods. `recoverAuthority` returns `.applied(owner)`, `.alreadyApplied`, or
`.appliedThenAdvanced`. Cancellation waits for admitted work and disposes only a
newly returned owner; cancelling a successful replay leaves the current owner
usable. Parsing or assembling these public containers is not signature verification.
The original trust, signed request and exact requested policy must be available
after process restart. Public test vectors are examples, never deployment roots.

Kotlin/JVM exposes the same immutable trust/request/authorization containers and
`QPeriaptPersistentRuntime` operations. `recoverAuthority` returns the sealed
`Applied(runtime)`, `AlreadyApplied`, or `AppliedThenAdvanced` result. Only
`Applied` owns a new runtime; `openRecovering` always owns a newly opened runtime
and reports its historical disposition separately. Public helper construction
checks grammar, while the native store verifies signatures and current authority.
Async methods clone inputs before executor dispatch. A cancelled JVM future can
finish before the admitted worker; that worker disposes only an undelivered new
owner. Synchronous calls and explicit close may block on filesystem sync.

Recovery storage is currently implemented on macOS/Linux. Other platforms expose
the C symbols but return `ERR_UNSUPPORTED_PLATFORM` for storage operations.

`q_periapt_sdk_runtime_provision_store` and `q_periapt_sdk_runtime_open_store`
take `QPeriaptStoreOptions`: exact structure size/extension version, UTF-8
absolute path (1..4096 bytes, no NUL), signed policy, signature, pinned root and
runtime limits. The host creates the private parent directory first. These
functions return the same runtime handle type consumed by keys and connections.
On other native platforms these three storage functions return
`ERR_UNSUPPORTED_PLATFORM`; no weaker permission model is selected.

`q_periapt_sdk_runtime_update_store` admits work and reserves a new monotonic
identity before committing. It swaps the old registry slot for the successor,
then removes old children. No filesystem operation runs under the global handle
table lock. It rechecks the old handle after acquiring the store lock, so an
update queued on an obsolete epoch cannot revoke the new store. Direct manual
prepare/activate on a persistent runtime returns `ERR_STORAGE_REQUIRED`.

Existing statuses retain their values. New statuses distinguish insecure or
failed storage (`ERR_STORAGE`), an existing lease (`ERR_STORE_BUSY`), uncertain
commit (`ERR_COMMIT_UNCERTAIN`) and a commit whose runtime could not be delivered
(`ERR_STORE_COMMITTED`). On mutation/publication failure or unwind, the store
and previous epoch are closed. Reconcile the latest requested policy on reopen;
never treat an empty output handle as evidence that disk state did not change.

Swift's async `provision`, `open` and `update` perform disk work on a worker and
wait for admitted native work to finish. Cancellation closes any undelivered
successor before returning; a completed commit remains durable. `update`
returns a new persistent owner whose immutable `.runtime` can create keys and
connections. Old wrappers cannot close that new identity. Child wrappers retain
the runtime and its store lease. Prefer `await persistent.close()` for explicit
cleanup: the synchronous `.runtime.close()` and destructor fallback can block
on storage. Async close completes even when its caller is already cancelled.

## Filesystem and resource boundary

The module reuses the policy agent's descriptor-relative private filesystem
implementation, now shared from this crate. Every absolute directory component
is opened without following symlinks. The final directory must be owned by the
effective user with exact mode 0700; state files require exact 0600. macOS/iOS
extended ACLs are rejected through the narrow descriptor-ACL adapter.
Linux/Android mode/ACL mask correspondence is used. Android uses `O_PATH` and
iOS uses `O_SEARCH` for intermediate ancestors that permit traversal but not
listing. Final directory descriptors remain readable and fully validated.
Other host platform permission models are not implemented; they fail closed. File hard links are refused by
the policy store.

The development redb 4.6.0 backend is wrapped by `LockedFileBackend`, which takes a nonblocking exclusive whole-file lock for the
entire store lifetime. A second owner, including another process, receives
`Busy`. File size and unclean-header checks run **after** that lock is acquired.
The retained guard rejects unclean files not written with the reviewed two-phase
mode; corruption is not permission to select an older policy manually.

The database backend caps reads, writes and file growth at 64 MiB; its configured
cache is 2 MiB. These are component bounds, not a whole-process OOM guarantee.
The one closed table contains exactly five values: schema
`QPeriapt-Host-Policy-v1`, pinned root (1952 bytes), trusted state (36 bytes),
signed policy (1..65536 bytes), and signature (3309 bytes). No private KEM/TLS
keys or application payloads are stored here. Filesystem sync may block; it is
not forcibly cancelled midway through an update.

The host must protect the directory and storage and use this ownership protocol.
Advisory locks are coordination between cooperating processes, not isolation
from hostile code with the same account/privileges. Durability assumes the
filesystem and storage honor their synchronization guarantees. Restoring an old
valid whole-disk/database snapshot is outside this local boundary and requires
an external monotonic authority. No hardware power-loss qualification or
production IPC authority is claimed.

## Released 0.2.0 evidence

The [verified publication cohort](https://github.com/billlza/q-periapt/blob/v0.2.0-verified-cohort/release/0.2.0/publication/VERIFIED_COHORT.json)
records all twelve published SDK crates, including `q-periapt-host-store`, and
the public platform assets. The [selected CI qualification](https://github.com/billlza/q-periapt/blob/v0.2.0-verified-cohort/release/0.2.0/qualification/ci.json)
records successful native Linux x86_64/aarch64 package extraction and consumer
execution. The [native package readbacks](https://github.com/billlza/q-periapt/blob/v0.2.0-verified-cohort/release/0.2.0/evidence/catalogs/sdk-native.json)
bind those archives to their original runtime jobs; the later readback itself
does not rerun native consumers.

The [installed macOS-to-Linux checkpoint](../research/sdk-alpha1/evidence/20261008-installed-macos-linux-connection/README.md)
passes all twelve connection cases, including persisted revocation, restart
rollback refusal and re-enabling. Its Linux peer runs in a native aarch64 VM
on the same physical Mac. This establishes that observed OS boundary while
retaining the checkpoint's separate source identities and physical-host scope.

## Development checkpoints and retained test scope

Thirteen host-store tests pass: six retained filesystem tests and seven new
policy/store tests. They use real files and subprocesses for exclusive access,
commit/restart, an abrupt process exit after a successful commit, exact state and
root validation, and revocation/re-enabling. An injected sync error uses a real
file backend and requires the old runtime to close; a second injection closes
the runtime during the actual commit and requires recovery of the newer state
after activation fails. This is bounded failure testing, not exhaustive crash
or power-loss proof.

The prior extraction checkpoint passed the agent's 259 tests, its isolated umask
regression, and 90 source-binding/workflow/dependency-contract tests. This work
adds no third-party package version. The latest full workspace run passes 614
tests, with the umask case run separately. A subsequent state-query repair passes
all 40 FFI tests: an unwind had closed the runtime but still allowed its trusted
state to be returned successfully. The retained regression fails before the
repair and now requires `ERR_CLOSED` with erased output. Workspace Clippy,
warning-denied rustdoc, strict Swift concurrency and all eleven Swift tests pass.

Five native persistence tests cover real updates/recovery, output and call-budget
atomicity, full-table slot reuse, queued stale updates, close during publication
and unwind after commit. Three Swift tests cover lifecycle, worker cancellation
after an actual commit, and a child retaining the store lease until disposal.
The macOS test fixture had to use its canonical `/private/var` path: Foundation's
URL normalization retained the `/var` symlink. The store's no-symlink checks
were retained. The later [iOS storage checkpoint](../research/sdk-alpha1/evidence/20261012-ios-main-integrated/README.md)
executes the integrated store on the offered physical iPhone, including two fresh
identity/registration routes, exact reopening and eight symlink/mode refusals.
Its app uses raw `realpath` for its own container directory. This is scoped
runtime evidence; it does not qualify every recovery API or the release package.
The four NDK C layout checks remain compile-time ABI evidence.

The actual Swift/Rust socket diagnostic passes twelve cases with persistent
state on both peers. Each peer explicitly provisions once and subsequently
opens its existing store. The last three cases persist a signed revocation,
reject an older configured policy after restart, then persist a newer
re-enabling policy and complete fresh client connections. Executables and the
loaded dylib are frozen and hashed. That earlier diagnostic used macOS peers;
the subsequent installed macOS-to-Linux checkpoint above supplies native Linux
execution with its own package and source identities.

At that checkpoint, the proof-input map adds the shared crate and the agent adapter, growing
from 249 to 254 inputs. The historical 0.1.5 results file is unchanged and is
explicitly rejected as a current initial/installed baseline. No current source
transition, proof, receipt or publication is inferred from the map update.
See the [persistent-binding checkpoint](../research/sdk-alpha1/evidence/20260925-persistent-runtime-bindings/manifest.json)
and [release-readiness ledger](SDK_0_2_RELEASE_READINESS.md).

## Storage dependency refresh

The 0.2.0 storage implementation uses redb 4.3.0 and requires Rust 1.90 or newer. New
stores use redb file format v3. Existing redb 2.6 format-v2 files are refused
with the underlying `UpgradeRequired(2)` error; opening never initializes an
empty replacement or automatically migrates a protected store. Preserve the
original file and its independent state/witness material. A separate migration
operation must preserve the application's schema, authenticated head and
rollback policy before a legacy deployment can move to the new producer.

For the original five-field host policy image, the optional
[`qperiapt policy-store-upgrade` maintenance command](../crates/q-periapt-cli/README.md#offline-host-policy-store-upgrade)
provides explicit format conversion on macOS/Linux with an independently
retained root and exact expected state. Ordinary SDK opens remain unchanged.
This command does not migrate Continuity state or enroll recovery authority.
The [standalone maintenance package](POLICY_MAINTENANCE.md) provides the same
command without a Rust installation. Its native CI lanes build from the
qualified SDK archives, retain the required notices, and execute the tool after
archive extraction. The [0.2.0 package qualification](https://github.com/billlza/q-periapt/blob/v0.2.0-verified-cohort/release/0.2.0/qualification/package_readback.json)
and verified publication cohort retain the completed distribution evidence;
minimum-OS execution and hardware power-loss behavior keep their separate scope.

The [format-upgrade investigation](../research/sdk-alpha1/evidence/20261008-storage-format-upgrade/README.md)
records successful interrupted policy-image conversions and continuous-lock
handoffs, plus legacy-parser and corrupt-header counterexamples. In particular,
`UpgradeRequired(2)` alone is not sufficient authority to invoke an old parser.
Those fixture-only programs are not a deployment migration interface.

`LockedFileBackend` obtains an exclusive whole-file lock before checking the
inode, extent or recovery header. It supports redb's explicit whole-storage
lock path; shared and byte-range modes are unavailable for protected stores.
The lock remains held through database recovery and transactions that outlive
the `Database` handle. Every write continues to require immediate durability
and two-phase commit; errors setting either storage policy are propagated.

## macOS media completion in 0.2.1

The filesystem adapter identifies its already-open file and pins the matching mount. It admits a local APFS volume only when the system utility reports exactly one physical store on an internal Apple Fabric SSD. Device discovery is bounded and shared between live owners. An unavailable capability, an unsupported volume or an occupied group with 16 pending callers uses an individual full file completion. Errors from a selected ordering or full-sync operation reach the owner. Applications do not need a volume path or an environment setting.

Every contending member completes its own file push before enrolling. A later successful full sync covers precisely the members in that snapshot under Darwin's same-device contract. A late arrival waits for another full sync. The publication lease is ordered before the control record, and the payload and rename parents remain separately durable.

The native Continuity journal and Witness own a single exclusive redb database. The application prepares one immediate two-phase transaction before entering the synchronous commit. The owner stays unavailable across all internal ordering barriers and the final full sync. A previously opened read transaction sees its old snapshot. If a commit or the final device completion fails, the caller loses the database owner and must reopen using the original identity. Freshly converting a one-phase primary, growing or shrinking the file, injected custom backends, and raw redb consumers use full completions at the corresponding boundaries. Each journal intent completes before a signed Witness transition and the installation of its target is another complete transaction.

This development checkout exposes the pinned redb 4.6.0 types. The final media completion is part of the installed owner API, independent of a Cargo workspace patch. [Darwin storage contract](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fcntl.2)
