// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Real local device journal. Encrypted aggregate writes bind the initial
//! operation, private result, one-time claims and immutable response together.
use crate::{
    bootstrap, codec::Decoder, crypto::digest, BootstrapContext, DeviceSigningKey, Error,
    ResponderOperation, VerifiedDevice,
};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use q_periapt_core::ZeroizingBytes;
#[cfg(any(not(any(unix, windows)), all(test, unix)))]
use q_periapt_host_store::filesystem::open_private_file;
#[cfg(any(unix, windows))]
use q_periapt_host_store::filesystem::open_private_parent;
use q_periapt_host_store::filesystem::{
    open_private_database, publish_private_bytes, OwnedDatabase, OwnedWriteError,
    PrivateDatabaseError, PrivatePublicationError,
};
use q_periapt_sdk::expert::{PqKeySource, TraditionalKeySource};
use redb::{
    Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition, TableHandle,
};
#[cfg(all(test, unix))]
use std::io::Write;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, Read},
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("continuity_device_candidate_v21");
use crate::contract::{
    MAX_JOURNAL_IMAGE_BYTES as MAX_IMAGE, MAX_SESSION_OPERATION_RECORDS as MAX_RECORDS,
};
const HEADER: usize = 8 + 32 + 32 + 8 + 24;
const PENDING_CHECKPOINT: usize = 40 + 5817 + 4633 + 32 + 1 + 32;
const COMPLETE_CHECKPOINT: usize = PENDING_CHECKPOINT - 32 + 136;

mod pending_recovery;
pub(crate) use pending_recovery::PendingRecoveryLineage;
pub use pending_recovery::{
    PendingWriteRecoveryInspection, PendingWriteRecoveryRequest, PendingWriteRecoveryView,
};
mod account_authority;
mod anchoring;
pub(crate) use account_authority::AccountAuthorityOpen;
pub use account_authority::JournalAccountAuthority;
mod cancellation;
pub use cancellation::{
    BootstrapCancellation, BootstrapCancellationJournal, BootstrapEntry, BootstrapOperationId,
    BootstrapPrekeyDisposition, BootstrapPrekeyUse,
};
mod initiator;
mod messages;
mod prekeys;
mod publication;
mod responder;
mod rosters;
pub use rosters::RosterRefreshMaterials;
pub(crate) use rosters::{
    LocalPolicyRenewalCommit, LocalPolicyRenewalResolution, LocalPolicyRenewalTarget,
    LocalRenewalCommit, LocalRenewalResolution, LocalRenewalTarget, RenewalRequestSnapshot,
};
pub mod retired_report;
mod write_intent;
use anchoring::{AttachedAnchor, Protection};
pub use initiator::{CommittedInitiation, InitiationId};
pub(crate) use messages::{acknowledgement_epoch, message_epoch, message_route, Delivery};
pub use messages::{
    AbandonedDelivery, AbandonedEpoch, AbandonedSession, ClosedEpochResolution, CommittedPlaintext,
    EpochResolutionId, EpochResolutionStatus, FanoutAbandonment, FanoutAbandonmentId,
    FanoutAbandonmentJournal, FanoutId, FanoutInput, FanoutMember, FanoutMemberState,
    FanoutMemberStatus, FanoutOutput, FanoutReconciliation, FanoutStatus, FanoutTarget, MessageId,
    MessageStatus, RekeyControlMessage, RekeyControlStep, RekeyFlight, RekeyOfferStatus,
    RekeyProgress, RekeyRequestStatus, RekeyResponseStatus, ReservedAbandonment, SendProgress,
    SessionClosure, SessionClosureArchive, SessionClosureId, SessionClosureJournal,
    SessionClosureStatus, UnconfirmedMessage, UnconsumedDelivery,
};
pub use prekeys::{PrekeyId, PrekeyStatus};
pub use publication::{
    PrekeyPublicationError, PrekeyPublicationId, PrekeyPublicationKey, PrekeyPublicationPlan,
    PrekeyPublicationRequest, PrekeyPublicationRun, PrekeyPublicationStatus,
    PreparedPrekeyPublication, MAX_PREKEY_PUBLICATIONS,
};
pub(crate) use write_intent::account_root::transfer as account_root_transfer;
pub(crate) use write_intent::account_root::{
    root_attempts, RootAttemptPreparation, RootWitnessBinding,
};
pub use write_intent::account_root::{
    AccountRootJournalRecovery, AccountRootJournalState, AccountRootJournalTransition,
    TransferredAccountRootJournalPlan, TransferredAccountRootJournalTransition,
    TransferredAccountRootPreparation,
};
pub(crate) use write_intent::witness_handoff::{WitnessAdoptionLineage, WitnessSelectionProgress};
pub use write_intent::witness_handoff::{
    WitnessJournalAdoption, WitnessJournalAdoptionPlan, WitnessJournalAdoptionState,
    WitnessPendingRecovery,
};
pub(crate) use write_intent::CredentialCancellationTarget;
pub(crate) use write_intent::WitnessedCredentialIntent;

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
enum RecordKind {
    Responder = 1,
    Initiator = 2,
    Prekey = 3,
    Messages = 4,
    Roster = 5,
    Fanout = 6,
    Publication = 7,
}

/// Explicit local persistence failures. No storage error is reported as absence.
#[derive(Debug)]
pub enum DurableError {
    /// Authenticated lookup found no record for this exact operation.
    Absent,
    /// Closed store, including one revoked after any storage write failure.
    Closed,
    /// Required private path or exact key-file shape was refused.
    PrivateFile,
    /// Original protected database admission failure.
    Database(PrivateDatabaseError),
    /// Original filesystem failure.
    Io(io::Error),
    /// Original storage operation failure.
    Storage(Box<redb::Error>),
    /// Commit did not acknowledge success. Reopen and query the exact operation.
    CommitUncertain(redb::CommitError),
    /// Sealed image authentication failed; a wrong key is not first use.
    Authentication,
    /// Unknown schema, malformed authenticated state or inconsistent record relationships.
    Corrupt,
    /// Authenticated local checkpoint failed its protocol-structure/signature checks.
    InvalidCheckpoint(Error),
    /// The expected owner, context or current aggregate differs.
    Conflict,
    /// A one-time public key is reserved or consumed by another operation.
    PrekeyClaimed,
    /// The inventory request was explicitly retired and cannot be reactivated.
    KeyRetired,
    /// Bounded journal capacity or revision counter is exhausted.
    Capacity,
    /// This stage requires its original signing/prekey owner before it can resume.
    Suspended,
    /// This journal or policy requires an attached authenticated witness.
    AnchorRequired,
    /// An existing operation lacks a required original session cleanup archive.
    ArchiveRequired,
    /// Fresh witness evidence is unavailable or conflicts with the saved state.
    Anchor(Box<crate::AnchorClientError>),
    /// This exact input already has a durable definitive-failure record.
    Rejected,
    /// Original cryptographic, policy, expiry or runtime failure.
    Protocol(Error),
}
impl fmt::Display for DurableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Absent => "exact journal operation is absent",
            Self::Closed => "device journal is closed",
            Self::PrivateFile => "private journal path or key file rejected",
            Self::Database(_) => "protected database admission failed",
            Self::Io(_) => "journal I/O failed",
            Self::Storage(_) => "journal storage failed",
            Self::CommitUncertain(_) => "journal commit outcome is uncertain",
            Self::Authentication => "sealed journal authentication failed",
            Self::Corrupt => "journal image is inconsistent",
            Self::InvalidCheckpoint(_) => "stored cryptographic checkpoint is invalid",
            Self::Conflict => "journal scope or expected image differs",
            Self::PrekeyClaimed => "one-time prekey already claimed",
            Self::KeyRetired => "prekey inventory entry is retired",
            Self::Capacity => "journal capacity exhausted",
            Self::Suspended => "reserved computation requires reconciliation",
            Self::AnchorRequired => "authenticated witness is required",
            Self::ArchiveRequired => "original session cleanup archive is required",
            Self::Anchor(_) => "journal witness admission failed",
            Self::Rejected => "operation has a durable failure record",
            Self::Protocol(_) => "authenticated bootstrap failed",
        })
    }
}
impl std::error::Error for DurableError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Storage(e) => Some(e),
            Self::CommitUncertain(e) => Some(e),
            Self::Anchor(e) => Some(e.as_ref()),
            Self::Protocol(e) | Self::InvalidCheckpoint(e) => Some(e),
            _ => None,
        }
    }
}
impl From<OwnedWriteError> for DurableError {
    fn from(error: OwnedWriteError) -> Self {
        match error {
            OwnedWriteError::Begin(e) => storage(e),
            OwnedWriteError::Configure(e) => storage(e),
            OwnedWriteError::Commit(e) => Self::CommitUncertain(e),
        }
    }
}
impl From<Error> for DurableError {
    fn from(e: Error) -> Self {
        Self::Protocol(e)
    }
}
impl From<crate::AnchorClientError> for DurableError {
    fn from(error: crate::AnchorClientError) -> Self {
        Self::Anchor(Box::new(error))
    }
}
impl From<io::Error> for DurableError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<PrivateDatabaseError> for DurableError {
    fn from(e: PrivateDatabaseError) -> Self {
        Self::Database(e)
    }
}
impl From<PrivatePublicationError> for DurableError {
    fn from(error: PrivatePublicationError) -> Self {
        let kind = error.operation().kind();
        if error.staging_name().is_none()
            && matches!(
                kind,
                io::ErrorKind::AlreadyExists
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::Unsupported
            )
        {
            Self::PrivateFile
        } else {
            Self::Io(io::Error::new(kind, error))
        }
    }
}
pub(crate) fn storage(e: impl Into<redb::Error>) -> DurableError {
    DurableError::Storage(Box::new(e.into()))
}

/// Non-cloneable local wrapping key. The protected key file must be kept outside
/// database backups; this file backend assumes a trusted same-UID host. It is
/// neither a hardware key store nor an anti-rollback anchor.
pub struct JournalKey(Box<ZeroizingBytes<32>>);
impl JournalKey {
    pub(crate) fn installation_binding(&self) -> [u8; 32] {
        digest(
            b"Q-PERIAPT-CONTINUITY-INSTALLATION-KEY/v1",
            self.0.as_bytes(),
        )
    }
    pub(crate) fn anchor_state_key(&self) -> Result<ZeroizingBytes<32>, Error> {
        let mut key = ZeroizingBytes::zeroed();
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.0.as_bytes())
            .expand(
                b"Q-PERIAPT-CONTINUITY-ANCHOR-STATE-KEY/v1",
                key.as_mut_bytes(),
            )
            .map_err(|_| Error::Provider)?;
        Ok(key)
    }
    fn write_intent_key(&self) -> Result<ZeroizingBytes<32>, Error> {
        let mut key = ZeroizingBytes::zeroed();
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.0.as_bytes())
            .expand(
                b"Q-PERIAPT-CONTINUITY-WRITE-INTENT-KEY/v1",
                key.as_mut_bytes(),
            )
            .map_err(|_| Error::Provider)?;
        Ok(key)
    }
    fn account_root_fence_key(&self) -> Result<ZeroizingBytes<32>, Error> {
        let mut key = ZeroizingBytes::zeroed();
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.0.as_bytes())
            .expand(
                b"Q-PERIAPT-CONTINUITY-ACCOUNT-ROOT-FENCE-KEY/v1",
                key.as_mut_bytes(),
            )
            .map_err(|_| Error::Provider)?;
        Ok(key)
    }
    fn witness_handoff_key(&self) -> Result<ZeroizingBytes<32>, Error> {
        let mut key = ZeroizingBytes::zeroed();
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.0.as_bytes())
            .expand(
                b"Q-PERIAPT-CONTINUITY-WITNESS-HANDOFF-CONTROL-KEY/v1",
                key.as_mut_bytes(),
            )
            .map_err(|_| Error::Provider)?;
        Ok(key)
    }
    pub(crate) fn signing_owner_key(&self) -> Result<ZeroizingBytes<32>, Error> {
        let mut key = ZeroizingBytes::zeroed();
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.0.as_bytes())
            .expand(
                b"Q-PERIAPT-CONTINUITY-SIGNING-OWNER-KEY/v1",
                key.as_mut_bytes(),
            )
            .map_err(|_| Error::Provider)?;
        Ok(key)
    }
    pub(crate) fn enrollment_state_key(&self) -> Result<ZeroizingBytes<32>, Error> {
        let mut key = ZeroizingBytes::zeroed();
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.0.as_bytes())
            .expand(
                b"Q-PERIAPT-CONTINUITY-ENROLLMENT-STATE-KEY/v1",
                key.as_mut_bytes(),
            )
            .map_err(|_| Error::Provider)?;
        Ok(key)
    }
    pub(crate) fn account_authority_key(&self) -> Result<ZeroizingBytes<32>, Error> {
        let mut key = ZeroizingBytes::zeroed();
        hkdf::Hkdf::<sha2::Sha256>::new(None, self.0.as_bytes())
            .expand(
                b"Q-PERIAPT-CONTINUITY-ACCOUNT-AUTHORITY-KEY/v1",
                key.as_mut_bytes(),
            )
            .map_err(|_| Error::Provider)?;
        Ok(key)
    }
    /// Generate and durably provision a fresh key without replacing an existing file.
    pub fn provision(path: &Path) -> Result<Self, DurableError> {
        let (key, image) = Self::prepare_file()?;
        #[cfg(all(test, unix))]
        tests::key_files::at_sync(tests::key_files::Barrier::ProvisionPublication, false)?;
        publish_private_bytes(path, &image)?;
        #[cfg(all(test, unix))]
        tests::key_files::at_sync(tests::key_files::Barrier::ProvisionPublication, true)?;
        #[cfg(all(test, unix))]
        tests::key_files::after_key_publication()?;
        Ok(key)
    }
    pub(crate) fn prepare_file() -> Result<(Self, Zeroizing<Vec<u8>>), DurableError> {
        let mut key = Box::new(ZeroizingBytes::zeroed());
        getrandom::fill(key.as_mut_bytes()).map_err(|_| Error::Entropy)?;
        #[cfg(all(test, unix))]
        tests::key_files::at_checkpoint(tests::key_files::Checkpoint::Reserved)?;
        let mut image = Zeroizing::new(b"QPVKEY01".to_vec());
        #[cfg(all(test, unix))]
        tests::key_files::at_checkpoint(tests::key_files::Checkpoint::Header)?;
        image.extend_from_slice(key.as_bytes());
        Ok((Self(key), image))
    }
    /// Reopen an existing immutable private key file and reconcile its durability
    /// before returning the owner. Partial files are refused, never replaced.
    #[cfg(any(unix, windows))]
    pub fn open(path: &Path) -> Result<Self, DurableError> {
        let (parent, leaf) = open_private_parent(path).map_err(|_| DurableError::PrivateFile)?;
        let mut file = parent
            .open_state_file(leaf)
            .map_err(|_| DurableError::PrivateFile)?;
        let key = Self::read_file(&mut file)?;
        #[cfg(all(test, unix))]
        tests::key_files::at_sync(tests::key_files::Barrier::OpenDirectory, false)?;
        #[cfg(all(test, windows))]
        crate::windows_key_reopen::at_sync(
            crate::windows_key_reopen::Boundary::WrappingDirectory,
            false,
        )?;
        parent
            .sync_entries()
            .map_err(|_| DurableError::PrivateFile)?;
        #[cfg(all(test, unix))]
        tests::key_files::at_sync(tests::key_files::Barrier::OpenDirectory, true)?;
        #[cfg(all(test, windows))]
        crate::windows_key_reopen::at_sync(
            crate::windows_key_reopen::Boundary::WrappingDirectory,
            true,
        )?;
        #[cfg(all(test, unix))]
        tests::key_files::at_checkpoint(tests::key_files::Checkpoint::OpenDirectorySynced)?;
        Ok(key)
    }
    /// Refuse platforms without reviewed private-file admission.
    #[cfg(not(any(unix, windows)))]
    pub fn open(path: &Path) -> Result<Self, DurableError> {
        let mut file = open_private_file(path, false).map_err(|_| DurableError::PrivateFile)?;
        Self::read_file(&mut file)
    }
    fn check_file(file: &std::fs::File, length: u64) -> Result<(), DurableError> {
        let metadata = file.metadata()?;
        if metadata.len() != length {
            return Err(DurableError::PrivateFile);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Err(DurableError::PrivateFile);
            }
        }
        Ok(())
    }
    fn read_file(file: &mut std::fs::File) -> Result<Self, DurableError> {
        Self::check_file(file, 40)?;
        let mut bytes = Zeroizing::new([0u8; 40]);
        file.read_exact(bytes.as_mut_slice())?;
        let key = Self::decode_file(bytes.as_slice())?;
        let mut extra = [0];
        if file.read(&mut extra)? != 0 {
            return Err(DurableError::PrivateFile);
        }
        Self::check_file(file, 40)?;
        #[cfg(all(test, unix))]
        tests::key_files::at_checkpoint(tests::key_files::Checkpoint::OpenRead)?;
        #[cfg(all(test, unix))]
        tests::key_files::at_sync(tests::key_files::Barrier::OpenFile, false)?;
        #[cfg(all(test, windows))]
        crate::windows_key_reopen::at_sync(
            crate::windows_key_reopen::Boundary::WrappingFile,
            false,
        )?;
        file.sync_all()?;
        #[cfg(all(test, unix))]
        tests::key_files::at_sync(tests::key_files::Barrier::OpenFile, true)?;
        #[cfg(all(test, windows))]
        crate::windows_key_reopen::at_sync(
            crate::windows_key_reopen::Boundary::WrappingFile,
            true,
        )?;
        #[cfg(all(test, unix))]
        tests::key_files::at_checkpoint(tests::key_files::Checkpoint::OpenFileSynced)?;
        Ok(key)
    }
    pub(crate) fn decode_file(bytes: &[u8]) -> Result<Self, DurableError> {
        if bytes.len() != 40 || bytes.get(..8) != Some(b"QPVKEY01") {
            return Err(DurableError::PrivateFile);
        }
        let mut key = Box::new(ZeroizingBytes::zeroed());
        key.as_mut_bytes()
            .copy_from_slice(bytes.get(8..).ok_or(DurableError::PrivateFile)?);
        Ok(Self(key))
    }
}

/// Independent expected store identity. It distinguishes journals for the same
/// device/key; it is not a monotonic head or a rollback-detection capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalIdentity([u8; 32]);
impl JournalIdentity {
    /// Generate a new public creation identity. Retain it durably and independently
    /// before provisioning; never reuse it to replace a lost journal.
    pub fn generate() -> Result<Self, Error> {
        let mut id = [0; 32];
        getrandom::fill(&mut id).map_err(|_| Error::Entropy)?;
        Self::from_trusted_state(id)
    }
    /// Load trusted configuration, not the header of the database being opened.
    pub fn from_trusted_state(bytes: [u8; 32]) -> Result<Self, Error> {
        crate::codec::nonzero(&bytes)?;
        Ok(Self(bytes))
    }
    /// Public identity to provision independently of the database image.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Exact durable phase observed after authenticated readback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DurableStatus {
    /// A successful read proves this exact operation is absent.
    Absent = 0,
    /// Responder authentication is reserved; recovery needs the exact selected prekeys.
    Executing = 1,
    /// The exact encrypted response/root is pinned; final commit can resume without crypto.
    Prepared = 2,
    /// One-time consumption and exact response/outbox are committed together.
    AwaitingFinal = 3,
    /// Final confirmation and private root are durably installed.
    Complete = 4,
    /// A definitive failure is retained, without consuming a prekey.
    Rejected = 5,
    /// Initiator initial wire and its private reply state are committed.
    AwaitingReply = 6,
    /// Initiator root/final outbox are committed; responder receipt is not implied.
    FinalCommitted = 7,
    /// Initiator accepted result is pinned before final outbox commit.
    FinalPrepared = 8,
    /// One exact signed reply is reserved for deterministic confirmation processing.
    ProcessingReply = 9,
    /// Initiator key-generation coins and nonce are durably reserved.
    InitialKeyReserved = 10,
    /// Initiator encapsulation coins bind the exact key and application context.
    InitialKemReserved = 11,
    /// Complete initial body and purpose-bound signing randomness are durable.
    InitialSignatureReserved = 12,
    /// Validated initial contribution and sealed responder encapsulation are durable.
    ResponseKemReserved = 13,
    /// Complete responder body and its purpose-bound signing randomness are durable.
    ResponseSignatureReserved = 14,
    /// A prekey's platform key-generation randomness is durably reserved.
    PrekeyReserved = 15,
    /// The prekey public record and recovery token are committed.
    PrekeyAvailable = 16,
    /// One-time key consumption and the response outbox committed together.
    PrekeyConsumed = 17,
    /// Explicitly retired key; its logical recovery token is absent.
    PrekeyRetired = 18,
    /// Bootstrap root transferred to the paired durable message state.
    Messages = 19,
    /// Monotonic authenticated account roster in this journal image.
    Roster = 20,
    /// All required fanout input slots are reserved in one aggregate transaction.
    FanoutReserved = 21,
    /// All fanout ciphertexts and chain advances committed in one transaction.
    FanoutCommitted = 22,
    /// All message operations are frozen for explicit abandonment accounting.
    MessagesAbandoning = 23,
    /// Permanently closed session; only keyless reconciliation metadata remains.
    MessagesAbandoned = 24,
    /// Reserved fanout and every member session are frozen together.
    FanoutAbandoning = 25,
    /// Host acknowledged the exact report; every member session is terminal.
    FanoutAbandoned = 26,
    /// One independent session is frozen for explicit local loss accounting.
    MessagesClosing = 27,
    /// Host acknowledged session closure; only keyless reconciliation remains.
    MessagesClosed = 28,
    /// Permanently cancelled bootstrap; only public input and cancellation metadata remain.
    BootstrapCancelled = 29,
    /// An early cancelled bootstrap burned this claimed one-time key without a response release.
    PrekeyAbandoned = 30,
    /// Persistent publication ordinal fence and bounded original intents/artifacts.
    PublicationRegistry = 31,
}
impl DurableStatus {
    fn decode(byte: u8) -> Result<Self, DurableError> {
        match byte {
            1 => Ok(Self::Executing),
            2 => Ok(Self::Prepared),
            3 => Ok(Self::AwaitingFinal),
            4 => Ok(Self::Complete),
            5 => Ok(Self::Rejected),
            6 => Ok(Self::AwaitingReply),
            7 => Ok(Self::FinalCommitted),
            8 => Ok(Self::FinalPrepared),
            9 => Ok(Self::ProcessingReply),
            10 => Ok(Self::InitialKeyReserved),
            11 => Ok(Self::InitialKemReserved),
            12 => Ok(Self::InitialSignatureReserved),
            13 => Ok(Self::ResponseKemReserved),
            14 => Ok(Self::ResponseSignatureReserved),
            15 => Ok(Self::PrekeyReserved),
            16 => Ok(Self::PrekeyAvailable),
            17 => Ok(Self::PrekeyConsumed),
            18 => Ok(Self::PrekeyRetired),
            19 => Ok(Self::Messages),
            20 => Ok(Self::Roster),
            21 => Ok(Self::FanoutReserved),
            22 => Ok(Self::FanoutCommitted),
            23 => Ok(Self::MessagesAbandoning),
            24 => Ok(Self::MessagesAbandoned),
            25 => Ok(Self::FanoutAbandoning),
            26 => Ok(Self::FanoutAbandoned),
            27 => Ok(Self::MessagesClosing),
            28 => Ok(Self::MessagesClosed),
            29 => Ok(Self::BootstrapCancelled),
            30 => Ok(Self::PrekeyAbandoned),
            31 => Ok(Self::PublicationRegistry),
            _ => Err(DurableError::Corrupt),
        }
    }
}

#[cfg_attr(test, derive(Eq, PartialEq))]
struct Record {
    kind: RecordKind,
    context: [u8; 32],
    phase: DurableStatus,
    authorities: Vec<[u8; 32]>,
    keys: Vec<[u8; 32]>,
    prekeys: Vec<[u8; 32]>,
    cancellation: Option<cancellation::Metadata>,
    payload: Zeroizing<Vec<u8>>,
}
impl Record {
    fn check_request(
        &self,
        context: &BootstrapContext,
        initial: &[u8],
    ) -> Result<(), DurableError> {
        if self.kind != RecordKind::Responder {
            return Err(DurableError::Conflict);
        }
        let expected_keys = if self.phase == DurableStatus::Rejected {
            Vec::new()
        } else {
            context.one_time_fingerprints()
        };
        let saved_initial = responder::initial_bytes(self.phase, &self.payload)?;
        if self.context != context.digest()
            || self.authorities != rosters::context_accounts(context)
            || self.keys != expected_keys
            || saved_initial != initial
        {
            return Err(DurableError::Conflict);
        }
        Ok(())
    }
}
struct Image {
    local_account: [u8; 32],
    next_fanout: u64,
    id: [u8; 32],
    owner: [u8; 32],
    revision: u64,
    digest: [u8; 32],
    protection: Protection,
    records: BTreeMap<[u8; 32], Record>,
    // Per-image verification memo only; never encoded or retained by Active.
    roster_decode_cache: rosters::RosterDecodeCache,
    account_authority: Option<account_authority::Scope>,
    authority_access: Option<crate::AccountAuthorityAccess>,
    // Evidence held by the original enrollment owner; absent from encoded journal bytes.
    enrollment_completion: Option<std::sync::Arc<crate::enrollment::EnrollmentPolicyCompletion>>,
}
impl Image {
    fn record_count(&self, kind: RecordKind) -> usize {
        self.records
            .values()
            .filter(|record| record.kind == kind)
            .count()
    }
    fn operation_count(&self) -> usize {
        self.records
            .values()
            .filter(|record| {
                !matches!(
                    record.kind,
                    RecordKind::Prekey | RecordKind::Roster | RecordKind::Publication
                )
            })
            .count()
    }
}
struct Active {
    request_rosters: Option<rosters::RosterDecodeCache>,
    db: OwnedDatabase,
    key: JournalKey,
    owner: [u8; 32],
    id: [u8; 32],
    protection: Protection,
    anchor: Option<AttachedAnchor>,
    account_authority: Option<JournalAccountAuthority>,
    enrollment_completion: Option<std::sync::Arc<crate::enrollment::EnrollmentPolicyCompletion>>,
}
impl Active {
    fn anchor_client(&self) -> Option<&crate::AnchorClient> {
        self.anchor.as_ref().map(|a| &a.client)
    }
    fn load_image(&self) -> Result<Image, DurableError> {
        write_intent::load_active_image(self)
    }
}

/// Owned, encrypted macOS/Linux device journal with an exclusive database
/// lifetime lock. Every successful response is persisted before bytes are returned.
/// It enforces commit ordering and claims across all contexts for one device.
/// Required-anchor policies also require fresh evidence from their pinned witness;
/// local-only policies do not detect restoration of an entire older database.
pub struct DeviceJournal {
    active: Option<Active>,
}

#[cfg(all(
    feature = "connection-tls",
    not(all(target_arch = "wasm32", target_os = "unknown"))
))]
mod public_roster_scope {
    use super::DeviceJournal;
    use std::ops::{Deref, DerefMut};

    /// Keeps only pure verification of signed public rosters until this request ends.
    pub(crate) struct Request<'a> {
        journal: &'a mut DeviceJournal,
        installed: bool,
    }

    impl DeviceJournal {
        pub(crate) fn request_rosters(&mut self) -> Request<'_> {
            let installed = self.active.as_mut().is_some_and(|active| {
                if active.request_rosters.is_some() {
                    return false;
                }
                active.request_rosters = Some(Default::default());
                true
            });
            Request {
                journal: self,
                installed,
            }
        }
    }
    impl Deref for Request<'_> {
        type Target = DeviceJournal;
        fn deref(&self) -> &DeviceJournal {
            self.journal
        }
    }
    impl DerefMut for Request<'_> {
        fn deref_mut(&mut self) -> &mut DeviceJournal {
            self.journal
        }
    }
    impl Drop for Request<'_> {
        fn drop(&mut self) {
            if self.installed {
                if let Some(active) = &mut self.journal.active {
                    active.request_rosters = None;
                }
            }
        }
    }
}

#[cfg_attr(
    not(all(target_arch = "wasm32", target_os = "unknown")),
    maybe_async::must_be_sync
)]
impl DeviceJournal {
    pub(crate) async fn check_installation_state(
        &mut self,
        device: &VerifiedDevice,
        policy: &impl AsRef<crate::HistoricalSessionPolicy>,
        require_genesis: bool,
    ) -> Result<(), DurableError> {
        self.check_policy(policy)?;
        let image = self.image().await?;
        if image.owner != bootstrap::storage_owner(device)
            || (require_genesis && (image.revision != 1 || !rosters::is_genesis(&image, device)?))
        {
            return Err(DurableError::Conflict);
        }
        self.check_release(&image).await
    }
    /// Explicitly provision a new empty journal for the independently verified local device.
    /// The caller must durably retain this fresh identity before calling. After an
    /// unknown published result, reopen this exact path/key/device/identity. Only the
    /// original never-active first-use intent can retry absent unpublished genesis;
    /// never replace a missing or malformed journal that may have been active.
    pub async fn provision(
        path: &Path,
        key: JournalKey,
        device: &VerifiedDevice,
        identity: JournalIdentity,
    ) -> Result<Self, DurableError> {
        Self::provision_with_storage(
            crate::storage::Storage::native()?,
            path,
            key,
            device,
            identity,
        )
        .await
    }
    pub(crate) async fn provision_with_storage(
        store: crate::storage::Storage,
        path: &Path,
        key: JournalKey,
        device: &VerifiedDevice,
        identity: JournalIdentity,
    ) -> Result<Self, DurableError> {
        Self::provision_with_protection(store, path, key, device, identity, Protection::Local).await
    }
    async fn provision_with_protection(
        store: crate::storage::Storage,
        path: &Path,
        key: JournalKey,
        device: &VerifiedDevice,
        identity: JournalIdentity,
        protection: Protection,
    ) -> Result<Self, DurableError> {
        let owner = bootstrap::storage_owner(device);
        let id = identity.0;
        let image = Image {
            local_account: device.account_id(),
            next_fanout: 0,
            id,
            owner,
            revision: 1,
            digest: [0; 32],
            protection,
            records: rosters::genesis(device)?,
            account_authority: None,
            authority_access: None,
            enrollment_completion: None,
            roster_decode_cache: rosters::RosterDecodeCache::default(),
        };
        let sealed = seal(&key, &image)?;
        let db = store
            .provision_journal_database(path, |db| {
                let transaction = transaction(db)?;
                {
                    transaction
                        .open_table(TABLE)
                        .map_err(storage)?
                        .insert("image", sealed.as_slice())
                        .map_err(storage)?;
                }
                #[cfg(all(test, unix))]
                tests::provisioning::genesis_boundary("before-commit", &id, image_hash(&sealed));
                transaction
                    .commit()
                    .map_err(DurableError::CommitUncertain)?;
                #[cfg(all(test, unix))]
                tests::provisioning::genesis_boundary("after-commit", &id, image_hash(&sealed));
                Ok::<_, DurableError>(())
            })
            .await?;
        #[cfg(all(test, unix))]
        tests::provisioning::genesis_boundary("after-publication", &id, image_hash(&sealed));
        Ok(Self {
            active: Some(Active {
                request_rosters: None,
                db,
                key,
                owner,
                id,
                protection,
                anchor: None,
                account_authority: None,
                enrollment_completion: None,
            }),
        })
    }

    /// Authenticate and reopen existing storage; missing, wrong-key and malformed stores fail.
    pub async fn open(
        path: &Path,
        key: JournalKey,
        device: &VerifiedDevice,
        expected_id: JournalIdentity,
    ) -> Result<Self, DurableError> {
        Self::open_with_storage(
            crate::storage::Storage::native()?,
            path,
            key,
            device,
            expected_id,
        )
        .await
    }
    pub(crate) async fn open_with_storage(
        store: crate::storage::Storage,
        path: &Path,
        key: JournalKey,
        device: &VerifiedDevice,
        expected_id: JournalIdentity,
    ) -> Result<Self, DurableError> {
        let db = store.open_journal_database(path).await?;
        Self::open_database(db, key, device, expected_id)
    }

    // Database admission is platform-specific; authenticated journal recovery is
    // shared. Keep this seam private so callers cannot substitute an arbitrary
    // backend for a durable journal owner.
    fn open_database(
        db: impl Into<OwnedDatabase>,
        key: JournalKey,
        device: &VerifiedDevice,
        expected_id: JournalIdentity,
    ) -> Result<Self, DurableError> {
        let owner = bootstrap::storage_owner(device);
        let db = db.into();
        let image = write_intent::recover(&db, &key, owner, expected_id)?;
        if image.local_account != device.account_id() {
            return Err(DurableError::Conflict);
        }
        account_authority::admit_reopen(&image, None, &key, None)?;
        Ok(Self {
            active: Some(Active {
                request_rosters: None,
                db,
                key,
                owner,
                id: image.id,
                protection: image.protection,
                anchor: None,
                account_authority: None,
                enrollment_completion: None,
            }),
        })
    }
    /// Drop the database lease and erase this wrapping-key owner.
    pub fn close(&mut self) {
        self.active = None;
    }
    /// Read back the public identity retained before creation; this does not
    /// replace independent identity configuration.
    pub fn identity(&self) -> Result<JournalIdentity, DurableError> {
        Ok(JournalIdentity(
            self.active.as_ref().ok_or(DurableError::Closed)?.id,
        ))
    }

    /// Derive witness enrollment metadata only from this authenticated empty
    /// revision-1 journal. This does not enroll it or enable anchored operation.
    pub fn anchor_genesis(
        &mut self,
        device: &VerifiedDevice,
        policy: &crate::VerifiedSessionPolicy,
    ) -> Result<crate::AnchorGenesis, DurableError> {
        self.check_policy(policy)?;
        let active = self.active.as_ref().ok_or(DurableError::Closed)?;
        let image = active.load_image()?;
        if image.owner != bootstrap::storage_owner(device)
            || image.id != active.id
            || image.protection != active.protection
            || image.revision != 1
            || !rosters::is_genesis(&image, device)?
        {
            return Err(DurableError::Conflict);
        }
        Ok(crate::AnchorGenesis::from_journal(
            self.identity()?,
            device,
            policy,
            image.digest,
        )?)
    }

    async fn image(&mut self) -> Result<Image, DurableError> {
        let result = self.image_attempt().await;
        if result.is_err() {
            self.close();
        }
        result
    }
    async fn image_attempt(&mut self) -> Result<Image, DurableError> {
        let active = self.active.as_mut().ok_or(DurableError::Closed)?;
        let mut image = active.load_image()?;
        if image.id == active.id && image.protection == active.protection {
            active.attach_account_authority(&mut image)?;
            active.check_current(&image).await?;
            active.check_account_authority(&image)?;
            if let Some(completion) = &active.enrollment_completion {
                rosters::check_enrollment_policy_completion(&image, completion)?;
                image.enrollment_completion = Some(std::sync::Arc::clone(completion));
            }
            Ok(image)
        } else {
            Err(DurableError::Conflict)
        }
    }
    async fn persist(&mut self, image: &mut Image) -> Result<(), DurableError> {
        self.install_next_image(image).await?;
        self.confirm_committed_image(image).await?;
        #[cfg(all(test, unix))]
        tests::after_commit(image);
        Ok(())
    }

    // All callers confirm this durable revision before continuing or returning.
    async fn install_next_image(&mut self, image: &mut Image) -> Result<(), DurableError> {
        let result = self.install_next_image_attempt(image).await;
        if result.is_err() {
            self.close();
        }
        result
    }

    async fn install_next_image_attempt(&mut self, image: &mut Image) -> Result<(), DurableError> {
        let sealed = self.seal_next_image(image)?;
        let active = self.active.as_ref().ok_or(DurableError::Closed)?;
        active.check_account_authority(image)?;
        write_intent::commit(&mut self.active, image, &sealed).await?;
        image.digest = image_hash(&sealed);
        Ok(())
    }

    async fn confirm_committed_image(&mut self, image: &Image) -> Result<(), DurableError> {
        let active = self.active.as_mut().ok_or(DurableError::Closed)?;
        let result = active
            .check_current(image)
            .await
            .and_then(|()| active.check_account_authority(image));
        if result.is_err() {
            self.close();
        }
        result
    }

    fn seal_next_image(&self, image: &mut Image) -> Result<Vec<u8>, DurableError> {
        cancellation::validate_image(image)?;
        prekeys::validate_image(image)?;
        messages::validate_image(image)?;
        rosters::validate_image(image)?;
        let active = self.active.as_ref().ok_or(DurableError::Closed)?;
        if image.protection != active.protection || image.id != active.id {
            return Err(DurableError::Conflict);
        }
        image.revision = image
            .revision
            .checked_add(1)
            .filter(|v| *v != u64::MAX)
            .ok_or(DurableError::Capacity)?;
        seal(&active.key, image)
    }
    fn admission(
        &self,
        context: &BootstrapContext,
        initial: &[u8],
        now: u64,
    ) -> Result<[u8; 32], DurableError> {
        context.check(now)?;
        self.query_id(context, initial)
    }
    fn query_id(
        &self,
        context: &BootstrapContext,
        initial: &[u8],
    ) -> Result<[u8; 32], DurableError> {
        self.check_policy(context.original_policy())?;
        let active = self.active.as_ref().ok_or(DurableError::Closed)?;
        context.check_journal_role(active.id, active.owner, crate::BootstrapRole::Responder)?;
        if context.storage_owner() != active.owner {
            return Err(DurableError::Conflict);
        }
        context.validate_initial_signature(initial)?;
        Ok(operation_id(&context.digest(), initial))
    }
    /// Linearizable exact-input query after authenticated database readback.
    pub async fn status(
        &mut self,
        context: &BootstrapContext,
        initial: &[u8],
    ) -> Result<DurableStatus, DurableError> {
        // Read-only reconciliation remains possible after policy close/expiry.
        // This reports no permission to execute, dispatch or release a secret.
        // A retained view is scoped to one established message session. Its
        // bootstrap source is not an unrestricted status-query capability.
        if context.retained_binding().is_some() {
            return Err(Error::Scope.into());
        }
        let id = self.query_id(context, initial)?;
        let image = self.image().await?;
        if let Some(record) = image.records.get(&id) {
            record.check_request(context, initial)?;
        }
        Ok(image
            .records
            .get(&id)
            .map_or(DurableStatus::Absent, |r| r.phase))
    }
    async fn release_prepared(
        &mut self,
        image: &mut Image,
        id: [u8; 32],
        context: Arc<BootstrapContext>,
        now: u64,
    ) -> Result<Vec<u8>, DurableError> {
        messages::require_live_source(image, &id)?;
        let record = image.records.get(&id).ok_or(DurableError::Absent)?;
        rosters::authorize_context(image, &context, now)?;
        match record.phase {
            DurableStatus::Executing
            | DurableStatus::ResponseKemReserved
            | DurableStatus::ResponseSignatureReserved => return Err(DurableError::Suspended),
            DurableStatus::Rejected => return Err(DurableError::Rejected),
            DurableStatus::Absent => return Err(DurableError::Corrupt),
            _ => {}
        }
        let operation = self.restore_record(Arc::clone(&context), &record.payload)?;
        let reply = operation.stored_reply()?.to_vec();
        if record.phase == DurableStatus::Prepared {
            context.check(now)?;
            prekeys::consume(image, &id)?;
            image
                .records
                .get_mut(&id)
                .ok_or(DurableError::Corrupt)?
                .phase = DurableStatus::AwaitingFinal;
            self.persist(image).await?;
        }
        context.check(now)?;
        self.check_context_release(image, &context, now).await?;
        Ok(reply)
    }
    fn restore_record(
        &mut self,
        context: Arc<BootstrapContext>,
        payload: &[u8],
    ) -> Result<ResponderOperation, DurableError> {
        match ResponderOperation::restore_checkpoint(context, payload) {
            Ok(operation) => Ok(operation),
            Err(error) => {
                self.close();
                Err(DurableError::InvalidCheckpoint(error))
            }
        }
    }
    /// Resume a pinned/committed response without a signing owner or prekey secret.
    /// Pending plans require their original signer; Executing also needs its prekeys.
    pub async fn resume(
        &mut self,
        context: Arc<BootstrapContext>,
        initial: &[u8],
        now: u64,
    ) -> Result<Vec<u8>, DurableError> {
        let id = self.admission(&context, initial, now)?;
        let mut image = self.image().await?;
        if let Some(record) = image.records.get(&id) {
            record.check_request(&context, initial)?;
        }
        self.release_prepared(&mut image, id, context, now).await
    }
    /// Authenticate final confirmation and durably install completion before
    /// returning the public session identity. Replays must use the exact final bytes.
    pub async fn finish(
        &mut self,
        context: Arc<BootstrapContext>,
        initial: &[u8],
        final_wire: &[u8],
        now: u64,
    ) -> Result<[u8; 32], DurableError> {
        let id = self.admission(&context, initial, now)?;
        let mut image = self.image().await?;
        messages::require_live_source(&image, &id)?;
        rosters::authorize_context(&image, &context, now)?;
        let record = image.records.get_mut(&id).ok_or(DurableError::Absent)?;
        record.check_request(&context, initial)?;
        if !matches!(
            record.phase,
            DurableStatus::AwaitingFinal | DurableStatus::Complete | DurableStatus::Messages
        ) {
            return Err(DurableError::Suspended);
        }
        let mut operation = self.restore_record(Arc::clone(&context), &record.payload)?;
        let session = operation.finish(final_wire, now)?.id();
        if record.phase == DurableStatus::AwaitingFinal {
            record.payload = operation.checkpoint()?;
            record.phase = DurableStatus::Complete;
            self.persist(&mut image).await?;
        }
        context.check(now)?;
        self.check_context_release(&image, &context, now).await?;
        Ok(session)
    }
}

pub(crate) fn transaction(db: &Database) -> Result<redb::WriteTransaction, DurableError> {
    let mut tx = db.begin_write().map_err(storage)?;
    tx.set_durability(Durability::Immediate).map_err(storage)?;
    tx.set_two_phase_commit(true);
    Ok(tx)
}
fn operation_id(context: &[u8; 32], initial: &[u8]) -> [u8; 32] {
    let mut bytes = context.to_vec();
    bytes.extend_from_slice(initial);
    digest(b"Q-PERIAPT-CONTINUITY-VAULT-OP-CANDIDATE/v1", &bytes)
}
fn image_hash(wire: &[u8]) -> [u8; 32] {
    digest(b"Q-PERIAPT-CONTINUITY-VAULT-IMAGE-CANDIDATE/v2", wire)
}
fn load(db: &Database, key: &JournalKey, owner: [u8; 32]) -> Result<Image, DurableError> {
    let (image, pending) = write_intent::load_snapshot(db, key, owner)?;
    if pending.is_some() {
        return Err(DurableError::Suspended);
    }
    Ok(image)
}
fn image_table(
    read: &redb::ReadTransaction,
) -> Result<redb::ReadOnlyTable<&'static str, &'static [u8]>, DurableError> {
    let names: Vec<_> = read
        .list_tables()
        .map_err(storage)?
        .map(|t| t.name().to_owned())
        .collect();
    if names != [TABLE.name()]
        || read
            .list_multimap_tables()
            .map_err(storage)?
            .next()
            .is_some()
    {
        return Err(DurableError::Corrupt);
    }
    read.open_table(TABLE).map_err(storage)
}
fn seal(key: &JournalKey, image: &Image) -> Result<Vec<u8>, DurableError> {
    let publication = image
        .records
        .values()
        .any(|r| r.kind == RecordKind::Publication);
    let (outer_tag, inner_tag) = image_tags(publication, image.account_authority.is_some());
    let mut plaintext = crate::codec::encode_secret(|plaintext| {
        plaintext.extend_from_slice(inner_tag);
        image.protection.encode(plaintext);
        if let Some(scope) = image.account_authority {
            scope.encode(plaintext);
        }
        plaintext.extend_from_slice(&image.local_account);
        plaintext.extend_from_slice(&image.next_fanout.to_be_bytes());
        plaintext.extend_from_slice(&(image.records.len() as u16).to_be_bytes());
        for (id, record) in &image.records {
            plaintext.extend_from_slice(id);
            plaintext.extend_from_slice(&record.context);
            plaintext.push(record.kind as u8);
            plaintext.push(record.phase as u8);
            plaintext.push(record.authorities.len() as u8);
            for account in &record.authorities {
                plaintext.extend_from_slice(account);
            }
            plaintext.push(record.keys.len() as u8);
            for key in &record.keys {
                plaintext.extend_from_slice(key);
            }
            plaintext.push(record.prekeys.len() as u8);
            for key in &record.prekeys {
                plaintext.extend_from_slice(key);
            }
            if matches!(record.kind, RecordKind::Initiator | RecordKind::Responder) {
                cancellation::encode(&record.cancellation, plaintext);
            } else if record.cancellation.is_some() {
                return Err(Error::Encoding);
            }
            plaintext.extend_from_slice(&(record.payload.len() as u32).to_be_bytes());
            plaintext.extend_from_slice(&record.payload);
        }
        Ok(())
    })
    .map_err(|error| match error {
        Error::Capacity => DurableError::Capacity,
        Error::Encoding => DurableError::Corrupt,
        other => DurableError::Protocol(other),
    })?;
    #[cfg(all(test, unix))]
    tests::encoding_compat::check(image, &plaintext);
    if image.operation_count() > MAX_RECORDS
        || image.record_count(RecordKind::Prekey) > prekeys::MAX_PREKEY_RECORDS
        || image.record_count(RecordKind::Roster) > rosters::MAX_ROSTERS
        || image.record_count(RecordKind::Publication) > 1
        || plaintext.len() > MAX_IMAGE
    {
        return Err(DurableError::Capacity);
    }
    let mut wire = outer_tag.to_vec();
    wire.extend_from_slice(&image.id);
    wire.extend_from_slice(&image.owner);
    wire.extend_from_slice(&image.revision.to_be_bytes());
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;
    wire.extend_from_slice(&nonce);
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.0.as_bytes()).map_err(|_| DurableError::Corrupt)?;
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(nonce), &wire, plaintext.as_mut_slice().into())
        .map_err(|_| DurableError::Authentication)?;
    wire.extend_from_slice(&plaintext);
    wire.extend_from_slice(&tag);
    Ok(wire)
}
fn unseal(key: &JournalKey, owner: [u8; 32], wire: &[u8]) -> Result<Image, DurableError> {
    unseal_with_rosters(key, owner, wire, rosters::RosterDecodeCache::default())
}

fn unseal_with_rosters(
    key: &JournalKey,
    owner: [u8; 32],
    wire: &[u8],
    cache: rosters::RosterDecodeCache,
) -> Result<Image, DurableError> {
    match unseal_image(key, owner, wire, cache) {
        Err(DurableError::Protocol(Error::Encoding)) => Err(DurableError::Corrupt),
        result => result,
    }
}
fn image_tags(publication: bool, managed: bool) -> (&'static [u8; 8], &'static [u8; 8]) {
    match (publication, managed) {
        (false, false) => (b"QPVLT021", b"QPVIMG21"),
        (true, false) => (b"QPVLT022", b"QPVIMG22"),
        (false, true) => (b"QPVLT023", b"QPVIMG23"),
        (true, true) => (b"QPVLT024", b"QPVIMG24"),
    }
}
fn unseal_image(
    key: &JournalKey,
    owner: [u8; 32],
    wire: &[u8],
    cache: rosters::RosterDecodeCache,
) -> Result<Image, DurableError> {
    if !(HEADER + 16 + 115..=HEADER + 16 + MAX_IMAGE).contains(&wire.len()) {
        return Err(DurableError::Corrupt);
    }
    let mut outer = Decoder::new(wire);
    let (publication, managed) = match outer.array::<8>()? {
        tag if tag == *b"QPVLT021" => (false, false),
        tag if tag == *b"QPVLT022" => (true, false),
        tag if tag == *b"QPVLT023" => (false, true),
        tag if tag == *b"QPVLT024" => (true, true),
        _ => return Err(DurableError::Corrupt),
    };
    let id = outer.array::<32>()?;
    if outer.array::<32>()? != owner {
        return Err(DurableError::Conflict);
    }
    let revision = outer.u64()?;
    if revision == 0 || revision == u64::MAX {
        return Err(DurableError::Corrupt);
    }
    let nonce = outer.array::<24>()?;
    let mut bytes = Zeroizing::new(outer.take(wire.len() - HEADER - 16)?.to_vec());
    let tag = Tag::from(outer.array::<16>()?);
    outer.finish()?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.0.as_bytes()).map_err(|_| DurableError::Corrupt)?;
    cipher
        .decrypt_inout_detached(
            &XNonce::from(nonce),
            wire.get(..HEADER).ok_or(DurableError::Corrupt)?,
            bytes.as_mut_slice().into(),
            &tag,
        )
        .map_err(|_| DurableError::Authentication)?;
    let mut inner = Decoder::new(&bytes);
    if inner.array::<8>()? != *image_tags(publication, managed).1 {
        return Err(DurableError::Corrupt);
    }
    let protection = Protection::decode(&mut inner)?;
    let account_authority = if managed {
        Some(account_authority::Scope::decode(&mut inner)?)
    } else {
        None
    };
    let local_account = inner.array::<32>()?;
    let next_fanout = inner.u64()?;
    let count = usize::from(inner.u16()?);
    if count
        > MAX_RECORDS
            + prekeys::MAX_PREKEY_RECORDS
            + rosters::MAX_ROSTERS
            + usize::from(publication)
    {
        return Err(DurableError::Capacity);
    }
    let mut records = BTreeMap::new();
    let mut claims = BTreeSet::new();
    let mut previous = None;
    for _ in 0..count {
        let op = inner.array::<32>()?;
        if previous.is_some_and(|p| p >= op) {
            return Err(DurableError::Corrupt);
        }
        previous = Some(op);
        let context = inner.array::<32>()?;
        let [kind, phase, authority_count] = inner.array::<3>()?;
        let kind = match kind {
            1 => RecordKind::Responder,
            2 => RecordKind::Initiator,
            3 => RecordKind::Prekey,
            4 => RecordKind::Messages,
            5 => RecordKind::Roster,
            6 => RecordKind::Fanout,
            7 if publication => RecordKind::Publication,
            _ => return Err(DurableError::Corrupt),
        };
        let phase = DurableStatus::decode(phase)?;
        if authority_count > 2 {
            return Err(DurableError::Corrupt);
        }
        let mut authorities = Vec::new();
        for _ in 0..authority_count {
            let account = inner.array::<32>()?;
            if account == [0; 32] || authorities.last().is_some_and(|p| *p >= account) {
                return Err(DurableError::Corrupt);
            }
            authorities.push(account);
        }
        let [count] = inner.array::<1>()?;
        if count > 2
            || ((phase == DurableStatus::Rejected || kind != RecordKind::Responder) && count != 0)
        {
            return Err(DurableError::Corrupt);
        }
        let mut keys = Vec::new();
        for _ in 0..count {
            let key = inner.array::<32>()?;
            if keys.last().is_some_and(|p| *p >= key) || !claims.insert(key) {
                return Err(DurableError::Corrupt);
            }
            keys.push(key);
        }
        let [reference_count] = inner.array()?;
        if !matches!(reference_count, 0 | 2)
            || (kind != RecordKind::Responder && reference_count != 0)
        {
            return Err(DurableError::Corrupt);
        }
        let mut prekeys = Vec::new();
        for _ in 0..reference_count {
            prekeys.push(inner.array()?);
        }
        let cancellation = if matches!(kind, RecordKind::Initiator | RecordKind::Responder) {
            cancellation::decode(&mut inner)?
        } else {
            None
        };
        let length = u32::from_be_bytes(inner.array()?) as usize;
        let payload = Zeroizing::new(inner.take(length)?.to_vec());
        if kind == RecordKind::Initiator {
            initiator::validate_record(&id, &op, &context, phase, &payload)?;
        } else if kind == RecordKind::Responder {
            responder::validate_record(&id, &op, &context, phase, &payload)?;
        }
        records.insert(
            op,
            Record {
                kind,
                context,
                phase,
                authorities,
                keys,
                prekeys,
                cancellation,
                payload,
            },
        );
    }
    inner.finish()?;
    let image = Image {
        local_account,
        next_fanout,
        id,
        owner,
        revision,
        digest: image_hash(wire),
        protection,
        records,
        account_authority,
        authority_access: None,
        enrollment_completion: None,
        roster_decode_cache: cache,
    };
    if let Some(scope) = image.account_authority {
        scope.check_shape(&image)?;
    }
    cancellation::validate_image(&image)?;
    prekeys::validate_image(&image).map_err(|_| DurableError::Corrupt)?;
    if publication
        != image
            .records
            .values()
            .any(|r| r.kind == RecordKind::Publication)
    {
        return Err(DurableError::Corrupt);
    }
    publication::validate_image(&image).map_err(|_| DurableError::Corrupt)?;
    messages::validate_image(&image)?;
    rosters::validate_image(&image).map_err(|_| DurableError::Corrupt)?;
    Ok(image)
}

#[cfg(all(test, unix))]
pub(crate) mod tests;
