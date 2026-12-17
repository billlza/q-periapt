// SPDX-License-Identifier: Apache-2.0 OR MIT
//! External consumer of the public installation, identity and TLS contracts.
#![cfg(all(any(unix, windows), feature = "connection-tls"))]

use p::connection_transport::{
    Actor, Cancellation, ConnectionEndpoint, Consumer, Consumption, Run, RunLimits, Served,
    Submission,
};
use q_periapt_continuity_identity_candidate as p;
use q_periapt_host_store::{
    filesystem::{
        open_private_database, open_private_file, publish_private_bytes, OwnedPrivateDirectory,
        PrivateDatabaseError,
    },
    PolicyStore,
};
use q_periapt_rustls::connection::{Credentials, Limits};
use q_periapt_sig::Signer;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[path = "owned_connection/platform.rs"]
mod platform;
#[cfg(unix)]
use platform::sync_directory;
pub(crate) use platform::{create_private_directory, create_private_file, temporary_directory};
// The foreign witness fixture needs the same native private-directory lifetime.
pub(crate) type FixtureDirectory = platform::FixtureDirectory;

#[path = "owned_connection/process_wait.rs"]
pub(crate) mod process_wait;
pub(crate) use process_wait::{wait, OwnedChild};

#[path = "owned_connection/enrollment.rs"]
pub(crate) mod enrollment;
#[path = "owned_connection/publication.rs"]
pub(crate) mod publication;
#[path = "owned_connection/reopen.rs"]
mod reopen;
#[path = "owned_connection/replacement.rs"]
mod replacement;
#[path = "owned_connection/retirement.rs"]
pub(crate) mod retirement;
#[path = "owned_connection/roster_renewal.rs"]
mod roster_renewal;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub(crate) fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}
pub(crate) fn store(path: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut file = create_private_file(&path.join(name))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        sync_directory(path)
    }
    #[cfg(windows)]
    {
        platform::publish_bytes(&path.join(name), bytes)
    }
}
fn publish_observation(
    path: &Path,
    name: &str,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let mut pending = tempfile::NamedTempFile::new_in(path)?;
    write(pending.as_file_mut())?;
    pending.as_file().sync_all()?;
    platform::finish_observation(pending, path, name)
}
pub(crate) fn publish_marker(path: &Path, name: &str) -> io::Result<()> {
    publish_observation(path, name, |file| file.write_all(b"1"))
}
fn publish_ready(path: &Path, name: &str, address: SocketAddr) -> io::Result<()> {
    publish_observation(path, name, |file| {
        file.write_all(address.to_string().as_bytes())
    })
}
fn marker_publication_control(path: &Path) -> Result<()> {
    // A repeated observation must report a collision so restart readback can
    // compare the original bytes. A private-admission failure is not absence.
    let stored = "observation-store-control";
    store(path, stored, b"original")?;
    assert_eq!(
        store(path, stored, b"different")
            .expect_err("immutable observation was replaced")
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(read(path, stored, b"original".len())?, b"original");
    let name = "marker-publication-control";
    publish_observation(path, name, |file| {
        // Pause at the actual writer boundary: a concurrent path reader must
        // observe absence both before and after writing the unpublished file.
        assert_eq!(
            fs::read(path.join(name))
                .expect_err("partial marker became visible")
                .kind(),
            io::ErrorKind::NotFound
        );
        file.write_all(b"1")?;
        assert_eq!(
            fs::read(path.join(name))
                .expect_err("unsynced marker became visible")
                .kind(),
            io::ErrorKind::NotFound
        );
        Ok(())
    })?;
    assert_eq!(read(path, name, 1)?, b"1");
    assert_eq!(
        publish_marker(path, name)
            .expect_err("marker was replaced")
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(read(path, name, 1)?, b"1");
    Ok(())
}
pub(crate) fn read(path: &Path, name: &str, maximum: usize) -> Result<Vec<u8>> {
    let directory = OwnedPrivateDirectory::open(path)?;
    let file = directory.open_config_file(name, maximum)?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(maximum)? + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err("invalid configured file size".into());
    }
    Ok(bytes)
}
// A live child's cloned stdio handles share its file offset. Use a separate
// authenticated reader and verify that it names the same log before reading.
// Until the first byte arrives the original empty handle is authoritative.
fn read_live_log(path: &Path, name: &str, writer: &fs::File, maximum: usize) -> Result<Vec<u8>> {
    let original = writer.metadata()?;
    if original.len() == 0 {
        return Ok(Vec::new());
    }
    let directory = OwnedPrivateDirectory::open(path)?;
    let reader = directory.open_config_file(name, maximum)?;
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        let opened = reader.metadata()?;
        (original.dev(), original.ino()) == (opened.dev(), opened.ino())
    };
    #[cfg(windows)]
    let same = {
        use q_periapt_host_store::filesystem::private_file_identity;
        private_file_identity(writer)? == private_file_identity(&reader)?
    };
    if !same {
        return Err("live child log identity changed".into());
    }
    let mut bytes = Vec::new();
    reader
        .take(
            u64::try_from(maximum)?
                .checked_add(1)
                .ok_or("live log bound overflow")?,
        )
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err("live child log exceeded bound".into());
    }
    Ok(bytes)
}
/// Read the original log handle only after its child has finished writing.
/// Stdio clones share the file cursor; rewinding a live child's log is invalid.
/// Empty output is valid, unlike the authenticated input records above.
pub(crate) fn read_completed_log(file: &mut fs::File, maximum: usize) -> Result<Vec<u8>> {
    use std::io::Seek;
    let limit = u64::try_from(maximum)?
        .checked_add(1)
        .ok_or("completed child log bound overflow")?;
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err("completed child log exceeded bound".into());
    }
    Ok(bytes)
}
pub(crate) fn array<const N: usize>(path: &Path, name: &str) -> Result<[u8; N]> {
    read(path, name, N)?
        .try_into()
        .map_err(|_| "configured width differs".into())
}
fn paths(path: &Path) -> Result<p::InstallationPaths> {
    Ok(p::InstallationPaths::new(
        &path.join("installation.redb"),
        &path.join("journal.redb"),
        &path.join("archives.redb"),
    )?)
}
fn key(path: &Path) -> Result<p::JournalKey> {
    Ok(p::JournalKey::open(&path.join("wrap.key"))?)
}
fn role(path: &Path) -> Result<p::BootstrapRole> {
    match array::<1>(path, "role")? {
        [1] => Ok(p::BootstrapRole::Initiator),
        [2] => Ok(p::BootstrapRole::Responder),
        _ => Err("unknown configured bootstrap role".into()),
    }
}
pub(crate) fn limits() -> RunLimits {
    RunLimits {
        exchanges: 8,
        timeout: Duration::from_secs(20),
        connect_timeout: Duration::from_secs(1),
        outer_deadline: None,
    }
}
pub(crate) fn tls_limits() -> Limits {
    Limits {
        max_connections: 1,
        handshake_ms: 10_000,
        request_ms: 10_000,
        idle_ms: 10_000,
    }
}

pub(crate) struct SdkIssuer {
    key: Zeroizing<[u8; q_periapt_backends::ML_DSA_65_SK_LEN]>,
    public: [u8; q_periapt_backends::ML_DSA_65_VK_LEN],
}
impl SdkIssuer {
    fn new() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut())?;
        let (key, public) = q_periapt_backends::MlDsa65::generate(*seed);
        Ok(Self {
            key: Zeroizing::new(key),
            public,
        })
    }
    pub(crate) fn policy(&self, revision: u64, enabled: bool) -> Result<(Vec<u8>, Vec<u8>)> {
        let kems = if enabled {
            "[\"ML-KEM-768\",\"X25519\"]"
        } else {
            "[\"ML-KEM-1024\",\"X25519\"]"
        };
        let text = format!("schema_version=1\npolicy_version={revision}\nmin_nist_level=3\ndefault_profile=\"ContextBound\"\nallowed_kems={kems}\nallowed_sigs=[\"ML-DSA-65\"]\ndeprecated=[]\n").into_bytes();
        let mut randomness = Zeroizing::new([0; 32]);
        getrandom::fill(randomness.as_mut())?;
        let mut signature = vec![0; q_periapt_backends::ML_DSA_65_SIG_LEN];
        q_periapt_backends::MlDsa65
            .sign(
                self.key.as_ref(),
                &q_periapt_policy::policy_signature_message(&text),
                randomness.as_ref(),
                &mut signature,
            )
            .map_err(|e| io::Error::other(format!("SDK policy signing failed: {e:?}")))?;
        Ok((text, signature))
    }
}
pub(crate) fn sdk(path: &Path) -> Result<PolicyStore> {
    Ok(PolicyStore::open_configured(
        &path.join("sdk.redb"),
        &read(path, "sdk-policy", 4096)?,
        &read(path, "sdk-signature", 8192)?,
        &read(path, "sdk-root", 8192)?,
        q_periapt_sdk::Limits::default(),
    )?)
}
pub(crate) fn protocol_policy(
    path: &Path,
    store: &PolicyStore,
) -> Result<Arc<p::VerifiedSessionPolicy>> {
    let checkpoint = p::PolicyCheckpoint::from_trusted_state(
        u64::from_be_bytes(array(path, "policy-version")?),
        array(path, "policy-digest")?,
    )?;
    let pin = p::PolicyPin::new(
        array(path, "family")?,
        p::PublicKey::decode(&read(path, "policy-root", 8192)?)?,
        checkpoint,
    )?;
    Ok(Arc::new(pin.verify(
        &read(path, "protocol-policy", 8192)?,
        store.runtime()?,
        now()?,
    )?))
}
fn account(path: &Path, label: &str, family: [u8; 32]) -> Result<p::AccountPin> {
    Ok(p::AccountPin::new(
        array(path, &format!("{label}-account"))?,
        p::PublicKey::decode(&read(path, &format!("{label}-root"), 8192)?)?,
        p::RosterCheckpoint::from_trusted_state(
            u64::from_be_bytes(array(path, &format!("{label}-roster-version"))?),
            array(path, &format!("{label}-roster-digest"))?,
        )?,
        family,
    )?)
}
fn with_bundle<T>(
    path: &Path,
    check: impl FnOnce(p::BootstrapBundle, p::BootstrapRequirements<'_>) -> Result<T>,
) -> Result<T> {
    with_bundle_for_family(path, array(path, "family")?, check)
}
pub(crate) fn with_bundle_for_family<T>(
    path: &Path,
    family: [u8; 32],
    check: impl FnOnce(p::BootstrapBundle, p::BootstrapRequirements<'_>) -> Result<T>,
) -> Result<T> {
    let i = account(path, "initiator", family)?;
    let r = account(path, "responder", family)?;
    let requirements = p::BootstrapRequirements {
        initiator: p::ExpectedDevice::new(
            &i,
            array(path, "initiator-device")?,
            u64::from_be_bytes(array(path, "initiator-generation")?),
        )?,
        responder: p::ExpectedDevice::new(
            &r,
            array(path, "responder-device")?,
            u64::from_be_bytes(array(path, "responder-generation")?),
        )?,
        quality: p::PrekeyQuality::OneTimeBoth,
        directory: p::DirectoryExpectation::from_trusted_state(array(path, "directory")?)?,
    };
    let bundle = p::BootstrapBundle::from_bytes(&read(
        path,
        "bootstrap.bundle",
        p::MAX_BOOTSTRAP_BUNDLE_BYTES,
    )?)?;
    check(bundle, requirements)
}
fn context(path: &Path, sdk: &PolicyStore, at: u64) -> Result<Arc<p::BootstrapContext>> {
    let policy = protocol_policy(path, sdk)?;
    let context = with_bundle(path, |bundle, requirements| {
        Ok(Arc::new(bundle.verify(
            Arc::clone(&policy),
            requirements,
            at,
        )?))
    })?;
    assert!(std::ptr::eq(
        Arc::as_ptr(&policy),
        context.current_policy().expect("fixture policy owner")
    ));
    assert_eq!(
        context.device(p::BootstrapRole::Initiator).device_id(),
        array::<16>(path, "initiator-device")?
    );
    assert_eq!(
        context.device(p::BootstrapRole::Responder).device_id(),
        array::<16>(path, "responder-device")?
    );
    Ok(context)
}

pub(crate) struct Peer {
    pub(crate) service: enrollment::DeviceOwner,
    pub(crate) context: Arc<p::BootstrapContext>,
    policy_store: PolicyStore,
    certificate: Vec<u8>,
    tls_key: Zeroizing<Vec<u8>>,
    peer_certificate: Vec<u8>,
    pub(crate) peer_name: String,
}
impl Peer {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        Self::open_with_witness(path, None)
    }
    pub(crate) fn open_with_witness(path: &Path, witness: Option<&WitnessFixture>) -> Result<Self> {
        Self::open_at_with_witness(path, witness, now()?)
    }
    pub(crate) fn open_at_with_witness(
        path: &Path,
        witness: Option<&WitnessFixture>,
        at: u64,
    ) -> Result<Self> {
        Self::open_with_anchor(
            path,
            witness.map(|value| value.client(path)).transpose()?,
            at,
        )
    }
    fn open_with_anchor(path: &Path, anchor: Option<p::AnchorClient>, at: u64) -> Result<Self> {
        let policy_store = sdk(path)?;
        let context = context(path, &policy_store, at)?;
        let role = role(path)?;
        let device = context.device(role);
        let service = match array::<1>(path, "owner-mode")? {
            [1] => {
                let key = key(path)?;
                let id = p::SigningKeyId::from_trusted_state(array(path, "signer-id")?)?;
                let signer = p::DeviceSigningKey::open(&path.join("signer.key"), &key, id)?;
                let owner = p::DeviceInstallation::open(
                    paths(path)?,
                    &key,
                    device,
                    context.current_policy().expect("fixture policy owner"),
                    at,
                )?;
                let service = owner.activate(
                    key,
                    device,
                    context.current_policy().expect("fixture policy owner"),
                    at,
                    anchor,
                )?;
                enrollment::DeviceOwner::installed(service, signer)
            }
            [2] => enrollment::open(
                path,
                context.current_policy().expect("fixture policy owner"),
                device,
                at,
                anchor,
            )?,
            _ => return Err("unknown configured device owner".into()),
        };
        Ok(Self {
            service,
            context,
            policy_store,
            certificate: read(path, "tls-cert", 8192)?,
            tls_key: Zeroizing::new(read(path, "tls-key", 8192)?),
            peer_certificate: read(path, "tls-peer", 8192)?,
            peer_name: String::from_utf8(read(path, "tls-peer-name", 128)?)?,
        })
    }
    pub(crate) fn credentials(&self) -> Credentials<'_> {
        Credentials {
            certificate: &self.certificate,
            private_key: &self.tls_key,
            peer_certificate: &self.peer_certificate,
        }
    }
    pub(crate) fn actor(&mut self) -> Result<Actor<'_>> {
        let (service, signer) = self.service.parts()?;
        let (journal, archives) = service.stores()?;
        Ok(Actor {
            journal,
            archives,
            context: &self.context,
            signer,
        })
    }
    pub(crate) fn close(&mut self) {
        self.service.close();
        self.context
            .current_policy()
            .expect("fixture policy owner")
            .close();
        self.policy_store.close();
    }
}

pub(crate) struct Setup {
    _directory: Option<FixtureDirectory>,
    pub(crate) initiator: PathBuf,
    pub(crate) responder: PathBuf,
    pub(crate) issuer: SdkIssuer,
    /// Independent test control-plane owner, transferable for later policy authorization.
    /// Device runtimes receive only its public pin and signed documents.
    pub(crate) policy_issuer: Option<p::PolicySigningKey>,
    /// Independent test control-plane owner; device runtimes receive only signed public data.
    pub(crate) responder_issuer: Option<p::RootSigningKey>,
}
impl Drop for Setup {
    fn drop(&mut self) {
        if let Some(issuer) = self.policy_issuer.as_mut() {
            issuer.close();
        }
        if let Some(issuer) = self.responder_issuer.as_mut() {
            issuer.close();
        }
    }
}
pub(crate) fn setup(kind: enrollment::SetupKind) -> Result<Setup> {
    match kind {
        enrollment::SetupKind::Installed => setup_with_witness(None),
        enrollment::SetupKind::EnrolledExpiringPolicy(seconds) => {
            setup_expiring_policy(None, seconds)
        }
        enrollment::SetupKind::Enrolled => setup_enrolled_with_witness(None),
        enrollment::SetupKind::DeviceReplacement => {
            Ok(setup_devices_for(None, None, None, false, false, true, kind)?.0)
        }
        enrollment::SetupKind::DeviceRetirement => {
            Err("device retirement requires its explicit witness".into())
        }
        enrollment::SetupKind::RosterRenewal => {
            Err("roster renewal requires its explicit witness and clock".into())
        }
    }
}
/// Qualification-only explicit real witness store and socket, not incoming trust.
pub(crate) struct WitnessFixture {
    pub(crate) store: Arc<std::sync::Mutex<p::AnchorStore>>,
    pub(crate) address: SocketAddr,
}
impl WitnessFixture {
    fn pin(&self) -> Result<p::AnchorPin> {
        Ok(self
            .store
            .lock()
            .map_err(|_| "witness store poisoned")?
            .pin()?)
    }
    pub(crate) fn client(&self, path: &Path) -> Result<p::AnchorClient> {
        let key = key(path)?;
        let signer = p::DeviceSigningKey::open(
            &path.join("signer.key"),
            &key,
            p::SigningKeyId::from_trusted_state(array(path, "signer-id")?)?,
        )?;
        Ok(p::AnchorClient::new(
            self.pin()?,
            signer,
            Box::new(p::AnchorTcpTransport::new(self.address)),
            Duration::from_secs(3),
        )?)
    }
}
/// Explicit real-clock window for a foreign consumer's setup. Old traces retain 60 seconds.
pub(crate) fn setup_expiring_policy(
    witness: Option<&WitnessFixture>,
    seconds: u64,
) -> Result<Setup> {
    if seconds == 0 || seconds > 3600 {
        return Err("policy lifetime exceeds fixture credential".into());
    }
    Ok(setup_devices_for(
        witness,
        None,
        None,
        false,
        false,
        true,
        enrollment::SetupKind::EnrolledExpiringPolicy(seconds),
    )?
    .0)
}
pub(crate) fn setup_with_witness(witness: Option<&WitnessFixture>) -> Result<Setup> {
    setup_with_advertisement(witness, None)
}
/// Keep the original enrollment for both endpoints so each can renew its credential.
pub(crate) fn setup_enrolled_with_witness(witness: Option<&WitnessFixture>) -> Result<Setup> {
    Ok(setup_devices_for(
        witness,
        None,
        None,
        false,
        false,
        true,
        enrollment::SetupKind::Enrolled,
    )?
    .0)
}
fn setup_with_advertisement(
    witness: Option<&WitnessFixture>,
    advertisement_seconds: Option<u64>,
) -> Result<Setup> {
    setup_with_time(witness, advertisement_seconds, None)
}
pub(crate) fn setup_with_time(
    witness: Option<&WitnessFixture>,
    advertisement_seconds: Option<u64>,
    at: Option<u64>,
) -> Result<Setup> {
    Ok(setup_devices(witness, advertisement_seconds, at, false, false, true)?.0)
}

/// Build a pair or three devices, with an explicit shared or separate account root.
pub(crate) fn setup_devices(
    witness: Option<&WitnessFixture>,
    advertisement_seconds: Option<u64>,
    at: Option<u64>,
    multi: bool,
    same_account: bool,
    operational: bool,
) -> Result<(Setup, Option<PathBuf>)> {
    setup_devices_for(
        witness,
        advertisement_seconds,
        at,
        multi,
        same_account,
        operational,
        enrollment::SetupKind::Installed,
    )
}
fn setup_devices_for(
    witness: Option<&WitnessFixture>,
    advertisement_seconds: Option<u64>,
    at: Option<u64>,
    multi: bool,
    same_account: bool,
    operational: bool,
    kind: enrollment::SetupKind,
) -> Result<(Setup, Option<PathBuf>)> {
    let roster_renewal = kind == enrollment::SetupKind::RosterRenewal;
    let replacement = kind == enrollment::SetupKind::DeviceReplacement;
    let retirement = kind == enrollment::SetupKind::DeviceRetirement;
    let enrolled = matches!(
        kind,
        enrollment::SetupKind::Enrolled
            | enrollment::SetupKind::EnrolledExpiringPolicy(_)
            | enrollment::SetupKind::DeviceReplacement
            | enrollment::SetupKind::DeviceRetirement
    );
    if enrolled && (!operational || multi || roster_renewal) {
        return Err("enrollment reference requires its explicit initial-connection profile".into());
    }
    // Retirement exports only its public records. Its device state always
    // stays under a fresh directory owned for the lifetime of this setup.
    let evidence = if retirement {
        None
    } else {
        std::env::var_os("QPERIAPT_PUBLIC_SERVICE_EVIDENCE")
    };
    let (dir, root) = if let Some(path) = evidence {
        let mut path = PathBuf::from(path);
        if advertisement_seconds.is_some() || multi || roster_renewal || replacement {
            let mut name = path.file_name().ok_or("evidence filename")?.to_os_string();
            name.push(if replacement {
                "-device-replacement"
            } else if roster_renewal {
                "-roster-renewal"
            } else if multi {
                "-account"
            } else {
                "-session-reopen"
            });
            path.set_file_name(name);
        }
        if !path.is_absolute() {
            return Err("reference evidence path must be absolute".into());
        }
        OwnedPrivateDirectory::open(path.parent().ok_or("evidence parent")?)?;
        create_private_directory(&path)?;
        (None, path.canonicalize()?)
    } else {
        let dir = temporary_directory("continuity-public-service-")?;
        let path = dir.path().canonicalize()?;
        (Some(dir), path)
    };
    let left = root.join("initiator");
    let right = root.join("responder");
    let extra = multi.then(|| root.join("responder-2"));
    let mut all_paths = vec![&left, &right];
    all_paths.extend(extra.iter());
    for path in &all_paths {
        create_private_directory(path)?;
    }
    let issuer = SdkIssuer::new()?;
    let (policy, signature) = issuer.policy(1, true)?;
    let mut stores = Vec::new();
    let mut pending = Vec::new();
    for (index, path) in all_paths.iter().enumerate() {
        let role = if index == 0 { 1u8 } else { 2u8 };
        store(path, "sdk-policy", &policy)?;
        store(path, "sdk-signature", &signature)?;
        store(path, "sdk-root", &issuer.public)?;
        store(path, "role", &[role])?;
        stores.push(PolicyStore::provision(
            &path.join("sdk.redb"),
            &policy,
            &signature,
            &issuer.public,
            q_periapt_sdk::Limits::default(),
        )?);
        p::JournalKey::provision(&path.join("wrap.key"))?;
        store(path, "owner-mode", &[if enrolled { 2 } else { 1 }])?;
    }
    let time = match at {
        Some(value) => value,
        None => now()?,
    };
    let validity = p::Validity::new(
        time.saturating_sub(1),
        time.checked_add(3600).ok_or("clock overflow")?,
    )?;
    let effective_advertisement_seconds =
        if let enrollment::SetupKind::EnrolledExpiringPolicy(seconds) = kind {
            Some(advertisement_seconds.unwrap_or(seconds).min(seconds))
        } else {
            advertisement_seconds
        };
    let advertisement = match effective_advertisement_seconds {
        Some(seconds) => p::Validity::new(
            validity.from(),
            time.checked_add(seconds).ok_or("advertisement overflow")?,
        )?,
        None => validity,
    };
    if advertisement.until() > validity.until() {
        return Err("advertisement exceeds credential".into());
    }
    let authority = p::PolicySigningKey::generate()?;
    let sdk = stores.first().ok_or("SDK owner")?.runtime()?;
    let issued = authority.issue_session_policy(
        &sdk,
        p::SessionPolicyParameters::new(
            1,
            if let enrollment::SetupKind::EnrolledExpiringPolicy(seconds) = kind {
                p::Validity::new(
                    validity.from(),
                    time.checked_add(seconds).ok_or("policy expiry")?,
                )?
            } else {
                validity
            },
            p::AllowedPrekeyModes::new(&[p::PrekeyQuality::OneTimeBoth])?,
            match witness {
                Some(witness) => p::AnchorRequirement::required(&witness.pin()?),
                None => p::AnchorRequirement::local_only(),
            },
            p::ApplicationSendBudget::new(1024)?,
        )?,
    )?;
    let family = authority.policy_family()?;
    for path in &all_paths {
        if let Some(witness) = witness {
            let pin = witness.pin()?;
            store(path, "witness-id", pin.identity().as_bytes())?;
            store(path, "witness-public", &pin.public_key().encode())?;
        }
        for (name, bytes) in [
            ("family", family.to_vec()),
            ("policy-root", authority.public_key()?.encode()),
            (
                "policy-version",
                issued.checkpoint().version().to_be_bytes().to_vec(),
            ),
            ("policy-digest", issued.checkpoint().digest().to_vec()),
            ("protocol-policy", issued.as_bytes().to_vec()),
            ("directory", vec![99; 32]),
        ] {
            store(path, name, &bytes)?;
        }
    }
    let mut responder_issuer = None;
    let mut devices = Vec::new();
    let mut credentials = Vec::new();
    let mut rosters = Vec::new();
    let first_account_end = if same_account { all_paths.len() } else { 1 };
    let groups = std::iter::once(0..first_account_end)
        .chain((!same_account).then_some(first_account_end..all_paths.len()));
    for group in groups {
        let owns_responder = group.contains(&1);
        let mut root = p::RootSigningKey::generate()?;
        let mut certificates = Vec::new();
        for ordinal in group.clone() {
            let path = all_paths.get(ordinal).ok_or("enrollment path")?;
            let description =
                p::DeviceDescription::new([u8::try_from(ordinal + 1)?; 16], 1, family, validity)?;
            if enrolled {
                let intent = p::EnrollmentIntent::new(root.public_key()?, description);
                let mut owner =
                    p::DeviceEnrollment::provision(enrollment::paths(path)?, intent.clone())?;
                let request = owner.request(time)?;
                let verified = p::VerifiedEnrollmentRequest::verify(&request, &intent, time)?;
                assert_eq!(owner.identity()?, verified.identity());
                store(path, "signer-id", verified.identity().as_bytes())?;
                store(path, "request", &request)?;
                store(path, "public-key", &verified.public_key().encode())?;
                store(
                    path,
                    "enrollment-validity",
                    &[
                        validity.from().to_be_bytes(),
                        validity.until().to_be_bytes(),
                    ]
                    .concat(),
                )?;
                certificates.push(root.issue_enrollment(&verified, time)?);
                pending.push(enrollment::PendingOwner::Enrolling(Box::new(owner)));
            } else {
                let id = p::SigningKeyId::generate()?;
                store(path, "signer-id", id.as_bytes())?;
                let signer =
                    p::DeviceSigningKey::provision(&path.join("signer.key"), &key(path)?, id)?;
                certificates.push(root.issue_device(description, signer.public_key()?)?);
                pending.push(enrollment::PendingOwner::Installed(Box::new(signer)));
            }
        }
        let entries = certificates
            .iter()
            .map(|certificate| root.roster_entry(certificate))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let roster = root.issue_roster(
            1,
            if enrolled && advertisement_seconds.is_some() {
                advertisement
            } else {
                validity
            },
            &entries,
        )?;
        if enrolled && advertisement_seconds.is_some() {
            let next = root.issue_roster(2, validity, &entries)?;
            for ordinal in group.clone() {
                let path = all_paths.get(ordinal).ok_or("renewal path")?;
                store(path, "renewal-roster-2", next.as_bytes())?;
                store(path, "renewal-digest-2", &next.checkpoint().digest())?;
            }
        }
        // Qualification inputs are signed while the original account owner is
        // alive. The runtime never derives trust from a received witness reply.
        if roster_renewal {
            for (version, seconds, members) in [
                (2, 60, entries.as_slice()),
                (3, 600, entries.as_slice()),
                (4, 600, &[]),
            ] {
                let update = root.issue_roster(
                    version,
                    p::Validity::new(
                        validity.from(),
                        time.checked_add(seconds).ok_or("roster clock overflow")?,
                    )?,
                    members,
                )?;
                for ordinal in group.clone() {
                    let path = all_paths.get(ordinal).ok_or("roster path")?;
                    store(
                        path,
                        &format!("renewal-roster-{version}"),
                        update.as_bytes(),
                    )?;
                    store(
                        path,
                        &format!("renewal-digest-{version}"),
                        &update.checkpoint().digest(),
                    )?;
                }
            }
        }
        let pin = p::AccountPin::new(
            root.account_id()?,
            root.public_key()?,
            roster.checkpoint(),
            family,
        )?;
        for (ordinal, certificate) in group.zip(certificates) {
            let path = all_paths.get(ordinal).ok_or("local path")?;
            let device_id = [u8::try_from(ordinal + 1)?; 16];
            devices.push(pin.verify_device(&certificate, roster.as_bytes(), time)?);
            for (name, bytes) in [
                ("account", root.account_id()?.to_vec()),
                ("root", root.public_key()?.encode()),
                (
                    "roster-version",
                    roster.checkpoint().version().to_be_bytes().to_vec(),
                ),
                ("roster-digest", roster.checkpoint().digest().to_vec()),
                ("device", device_id.to_vec()),
                ("generation", 1u64.to_be_bytes().to_vec()),
                ("certificate", certificate.clone()),
                ("roster", roster.as_bytes().to_vec()),
            ] {
                store(path, &format!("local-{name}"), &bytes)?;
            }
            if let enrollment::PendingOwner::Enrolling(owner) =
                pending.get_mut(ordinal).ok_or("enrollment owner")?
            {
                let policy = protocol_policy(path, stores.get(ordinal).ok_or("SDK owner")?)?;
                let journal = owner.accept(&certificate, roster.as_bytes(), &pin, &policy, time)?;
                store(path, "accepted-journal", journal.as_bytes())?;
            }
            credentials.push(certificate);
            rosters.push(roster.as_bytes().to_vec());
        }
        if owns_responder {
            responder_issuer = Some(root);
        } else {
            root.close();
        }
    }
    let mut peers = Vec::new();
    for index in 1..all_paths.len() {
        let peer = if multi {
            let path = left.join(format!("peer-{}", index - 1));
            create_private_directory(&path)?;
            path
        } else {
            left.clone()
        };
        let responder = all_paths.get(index).ok_or("responder path")?;
        for (label, source) in [("initiator", &left), ("responder", *responder)] {
            for name in [
                "account",
                "root",
                "roster-version",
                "roster-digest",
                "device",
                "generation",
            ] {
                let bytes = read(source, &format!("local-{name}"), 8192)?;
                for destination in [&peer, *responder] {
                    store(destination, &format!("{label}-{name}"), &bytes)?;
                }
            }
        }
        if multi {
            store(&peer, "directory", &[99; 32])?;
        }
        peers.push(peer);
    }
    let mut identities = Vec::new();
    for (index, path) in all_paths.iter().enumerate() {
        let name = if index == 0 {
            "initiator.test"
        } else {
            "responder.test"
        };
        let tls = rcgen::generate_simple_self_signed(vec![name.into()])?;
        store(path, "tls-cert", tls.cert.der())?;
        store(
            path,
            "tls-key",
            &Zeroizing::new(tls.signing_key.serialize_der()),
        )?;
        identities.push(tls);
    }
    if !operational {
        for owner in &mut pending {
            owner.close();
        }
        for policy in &mut stores {
            policy.close();
        }
        return Ok((
            Setup {
                _directory: dir,
                initiator: left,
                responder: right,
                issuer,
                policy_issuer: Some(authority),
                responder_issuer,
            },
            extra,
        ));
    }
    let mut services = Vec::new();
    for ((index, path), owner) in all_paths.iter().enumerate().zip(pending) {
        let policy = protocol_policy(path, stores.get(index).ok_or("SDK owner")?)?;
        let device = devices.get(index).ok_or("device")?;
        services.push(enrollment::activate_pending(
            owner, path, device, &policy, time, witness,
        )?);
    }
    if advertisement_seconds.is_some() {
        for path in &all_paths {
            store(
                path,
                "reopen-test-time",
                &advertisement.until().to_be_bytes(),
            )?;
        }
    }
    for (index, responder) in all_paths.iter().enumerate().skip(1) {
        let peer = peers.get(index - 1).ok_or("sender peer")?;
        let server_device = devices.get(index).ok_or("responder")?;
        let server_policy = protocol_policy(responder, stores.get(index).ok_or("responder SDK")?)?;
        let mut leaves = Vec::new();
        for (leaf_index, kind) in [
            p::LeafKind::SignedClassical,
            p::LeafKind::OneTimeClassical,
            p::LeafKind::LastResortPq,
            p::LeafKind::OneTimePq,
        ]
        .into_iter()
        .enumerate()
        {
            let request = p::PrekeyId::from_trusted_state([u8::try_from(leaf_index + 1)?; 32])?;
            leaves.push(
                services
                    .get_mut(index)
                    .ok_or("server service")?
                    .stores()?
                    .0
                    .generate_prekey(
                        &server_policy,
                        server_device,
                        request,
                        kind,
                        advertisement,
                        time,
                    )?,
            );
        }
        let manifest = services
            .get_mut(index)
            .ok_or("responder owner")?
            .parts()?
            .1
            .issue_manifest(
                server_device,
                p::ManifestContext::new(
                    1,
                    sdk.trusted_state().digest(),
                    p::bootstrap_suite_digest(),
                    [99; 32],
                    advertisement,
                )?,
                &leaves,
            )?;
        let verified = server_device.verify_manifest(manifest.as_bytes(), time)?;
        let mut proofs = BTreeMap::new();
        for index in 0..manifest.leaf_count() {
            let proof = manifest.proof(index)?;
            proofs.insert(
                verified.verify_leaf(&proof, time)?.kind() as u8,
                proof.encode()?,
            );
        }
        let proof = |kind: p::LeafKind| -> Result<&[u8]> {
            Ok(proofs.get(&(kind as u8)).ok_or("required proof")?)
        };
        let bundle = p::BootstrapBundle::from_materials(
            p::PrekeyQuality::OneTimeBoth,
            p::BootstrapMaterials {
                initiator_credential: credentials.first().ok_or("initiator credential")?,
                initiator_roster: rosters.first().ok_or("initiator roster")?.as_slice(),
                responder_credential: credentials.get(index).ok_or("responder credential")?,
                responder_roster: rosters.get(index).ok_or("responder roster")?.as_slice(),
                responder_manifest: manifest.as_bytes(),
                signed_classical: proof(p::LeafKind::SignedClassical)?,
                last_resort_pq: proof(p::LeafKind::LastResortPq)?,
                one_time_classical: Some(proof(p::LeafKind::OneTimeClassical)?),
                one_time_pq: Some(proof(p::LeafKind::OneTimePq)?),
            },
        )?;
        let left_tls = identities.first().ok_or("sender TLS")?;
        let right_tls = identities.get(index).ok_or("receiver TLS")?;
        for (path, remote, name) in [
            (peer, right_tls, "responder.test"),
            (*responder, left_tls, "initiator.test"),
        ] {
            store(path, "bootstrap.bundle", bundle.as_bytes())?;
            store(path, "tls-peer", remote.cert.der())?;
            store(path, "tls-peer-name", name.as_bytes())?;
        }
    }
    for service in &mut services {
        service.close();
    }
    for policy in &mut stores {
        policy.close();
    }
    Ok((
        Setup {
            _directory: dir,
            initiator: left,
            responder: right,
            issuer,
            policy_issuer: Some(authority),
            responder_issuer,
        },
        extra,
    ))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn effect(
    path: &Path,
    session: [u8; 32],
    id: p::MessageId,
    plaintext: &[u8],
) -> Result<()> {
    let mut expected = session.to_vec();
    expected.extend_from_slice(id.as_bytes());
    expected.extend_from_slice(plaintext);
    assert_eq!(
        read(path, &format!("application-{}", hex(id.as_bytes())), 65536)?,
        expected
    );
    Ok(())
}
struct Application {
    path: PathBuf,
    mode: String,
}
impl Consumer for Application {
    fn commit(&mut self, session: [u8; 32], delivery: &p::CommittedPlaintext) -> io::Result<()> {
        let name = format!("application-{}", hex(delivery.message_id().as_bytes()));
        let mut bytes = session.to_vec();
        bytes.extend_from_slice(delivery.message_id().as_bytes());
        bytes.extend_from_slice(delivery.as_bytes());
        match fs::symlink_metadata(self.path.join(&name)) {
            Ok(_) => {
                let parent = OwnedPrivateDirectory::open(&self.path).map_err(io::Error::other)?;
                let mut file = parent
                    .open_state_file(std::ffi::OsStr::new(&name))
                    .map_err(io::Error::other)?;
                let mut existing = Vec::new();
                Read::by_ref(&mut file)
                    .take(65537)
                    .read_to_end(&mut existing)?;
                if existing != bytes {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                file.sync_all()?;
                parent.sync_entries().map_err(io::Error::other)?;
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        publish_private_bytes(&self.path.join(&name), &bytes)
            .map_err(|error| io::Error::new(error.operation().kind(), error))?;
        if self.mode == "crash-after-application" {
            std::process::exit(77);
        }
        Ok(())
    }
}
pub(crate) fn peer_result<T, E: std::fmt::Debug>(
    result: std::result::Result<T, E>,
    child: &mut OwnedChild,
    stage: &str,
    started: Instant,
    logs: &[PathBuf],
) -> std::result::Result<T, E> {
    if let Err(error) = &result {
        eprintln!(
            "PUBLIC_SERVICE_PEER_FAILURE stage={stage} elapsed_ms={} parent_error={error:?} peer_status={:?}",
            started.elapsed().as_millis(),
            child.0.try_wait()
        );
        for path in logs {
            let captured = (|| -> io::Result<(Vec<u8>, bool)> {
                let file = fs::File::open(path)?;
                if !file.metadata()?.is_file() {
                    return Err(io::Error::other("peer diagnostic is not a regular file"));
                }
                let mut bytes = Vec::new();
                file.take(65537).read_to_end(&mut bytes)?;
                let truncated = bytes.len() > 65536;
                bytes.truncate(65536);
                Ok((bytes, truncated))
            })();
            match captured {
                Ok((bytes, truncated)) => eprintln!(
                    "PUBLIC_SERVICE_PEER_LOG stage={stage} path={} truncated={truncated}: {}",
                    path.display(),
                    String::from_utf8_lossy(&bytes)
                ),
                Err(error) => eprintln!(
                    "PUBLIC_SERVICE_PEER_LOG stage={stage} path={} read_error={error}",
                    path.display()
                ),
            }
        }
    }
    // Diagnostics must retain the original transport error and its retry count.
    // Child ownership and the existing process deadline remain unchanged.
    result
}
fn child(path: &Path, attempt: u8, mode: &str) -> Result<OwnedChild> {
    Ok(start_peer(path, attempt, mode)?.0)
}
fn start_peer(path: &Path, attempt: u8, mode: &str) -> Result<(OwnedChild, fs::File)> {
    let log = open_private_file(&path.join(format!("peer-{attempt}.log")), true)?;
    // The same archive-shipped workload can be included as a consumer fixture
    // module. Derive the real harness name rather than running an empty filter.
    let process_test = module_path!().split_once("::").map_or_else(
        || "service_peer_process".to_owned(),
        |(_, module)| format!("{module}::service_peer_process"),
    );
    let process = OwnedChild(
        Command::new(std::env::current_exe()?)
            .args(["--exact", &process_test, "--nocapture"])
            .env(
                "QPERIAPT_PUBLIC_SERVICE_PARENT_PID",
                std::process::id().to_string(),
            )
            .env("QPERIAPT_PUBLIC_SERVICE_ROOT", path)
            .env("QPERIAPT_PUBLIC_SERVICE_ATTEMPT", attempt.to_string())
            .env("QPERIAPT_PUBLIC_SERVICE_MODE", mode)
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log.try_clone()?))
            .spawn()?,
    );
    Ok((process, log))
}
pub(crate) fn spawn(path: &Path, attempt: u8, mode: &str) -> Result<(OwnedChild, SocketAddr)> {
    let (mut child, log) = start_peer(path, attempt, mode)?;
    let name = format!("ready-{attempt}");
    let marker = path.join(&name);
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        // Publication is atomic. Only absence allows another poll. A present
        // marker must be a bounded, nonempty private file in this fixture.
        if marker.try_exists()? {
            let address = String::from_utf8(read(path, &name, 128)?)?;
            return Ok((child, address.parse()?));
        }
        if child.0.try_wait()?.is_some() || Instant::now() >= deadline {
            return Err(format!(
                "peer readiness failed (attempt={attempt}, mode={mode}): {}",
                String::from_utf8_lossy(&read_live_log(
                    path,
                    &format!("peer-{attempt}.log"),
                    &log,
                    65_536
                )?)
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
pub(crate) fn accept(listener: &TcpListener) -> io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(e) => return Err(e),
        }
    }
}

#[test]
fn service_peer_process() -> Result<()> {
    let Some(root) = std::env::var_os("QPERIAPT_PUBLIC_SERVICE_ROOT") else {
        return Ok(());
    };
    let root = Path::new(&root);
    let attempt: u8 = std::env::var("QPERIAPT_PUBLIC_SERVICE_ATTEMPT")?.parse()?;
    let mode = std::env::var("QPERIAPT_PUBLIC_SERVICE_MODE")?;
    if let Some(mode) = mode.strip_prefix("retirement-") {
        return retirement::device_process(root, attempt, mode);
    }
    if let Some(mode) = mode.strip_prefix("roster-renewal-") {
        return roster_renewal::device_process(root, mode);
    }
    if mode == "contender" || mode == "recovery-contender" {
        let files: &[&str] = if mode == "contender" {
            &[
                "sdk.redb",
                "installation.redb",
                "journal.redb",
                "archives.redb",
            ]
        } else {
            &["installation.redb", "journal.redb", "archives.redb"]
        };
        if mode == "contender" && array::<1>(root, "owner-mode")? == [2] {
            assert!(matches!(
                open_private_database(&root.join("enrollment.redb")),
                Err(PrivateDatabaseError::Busy)
            ));
            store(
                root,
                "lease-observation",
                &[
                    u64::from(std::process::id()).to_be_bytes(),
                    std::env::var("QPERIAPT_PUBLIC_SERVICE_PARENT_PID")?
                        .parse::<u64>()?
                        .to_be_bytes(),
                ]
                .concat(),
            )?;
        }
        for name in files {
            assert!(
                matches!(
                    open_private_database(&root.join(name)),
                    Err(PrivateDatabaseError::Busy)
                ),
                "lease {name}"
            );
        }
        return Ok(());
    }
    if mode == "cleanup-freeze" || mode == "cleanup-finish" || mode == "cleanup-verify" {
        let session = array(root, "session")?;
        let mut recovery = p::InstallationRecovery::open(paths(root)?, key(root)?)?;
        if mode == "cleanup-verify" {
            assert!(recovery.session_ids()?.is_empty());
            let archive =
                p::SessionClosureArchive::from_bytes(&read(root, "closure-archive", 1024)?)?;
            let mut owner = recovery.open_session_from_archive(&archive, None)?;
            let report = p::SessionClosureId::from_trusted_state(array(root, "closure-id")?)?;
            assert_eq!(
                owner.stores()?.0.status()?,
                p::SessionClosureStatus::Closed(report)
            );
            store(root, "cleanup-verified", report.as_bytes())?;
            return Ok(());
        }
        assert_eq!(recovery.session_ids()?, vec![session]);
        let mut owner = recovery.open_session(session, None)?;
        if mode == "cleanup-freeze" {
            let mut contender = child(root, 91, "recovery-contender")?;
            assert!(wait(&mut contender)?.success());
        }
        let (journal, index) = owner.stores()?;
        if mode == "cleanup-freeze" {
            store(root, "closure-archive", index.get(session)?.as_bytes())?;
        }
        let report = journal.begin()?;
        assert_eq!(report.session, session);
        let accounting = format!("{report:?}\n").into_bytes();
        if mode == "cleanup-freeze" {
            store(root, "closure-report", &accounting)?;
            store(root, "closure-id", report.report.as_bytes())?;
            std::process::exit(77);
        }
        assert_eq!(read(root, "closure-report", 65536)?, accounting);
        assert_eq!(array::<32>(root, "closure-id")?, *report.report.as_bytes());
        journal.acknowledge(report.report)?;
        assert_eq!(
            journal.status()?,
            p::SessionClosureStatus::Closed(report.report)
        );
        assert!(index.retire_closed(journal, report.report)?);
        assert!(!index.retire_closed(journal, report.report)?);
        assert!(index.session_ids()?.is_empty());
        owner.close();
        assert!(matches!(owner.stores(), Err(p::DurableError::Closed)));
        store(root, "cleanup-complete", report.report.as_bytes())?;
        return Ok(());
    }
    if mode == "reopen-application" {
        return reopen::serve_reopened(root, attempt);
    }
    if let Some(application_mode) = mode.strip_prefix("restore-current-") {
        if !matches!(application_mode, "application" | "crash-after-application") {
            return Err("unknown current-clock restore scenario".into());
        }
        return reopen::serve_restored_current(root, attempt, application_mode);
    }
    serve_peer(root, attempt, mode, Peer::open(root)?)
}
fn serve_peer(root: &Path, attempt: u8, mode: String, mut peer: Peer) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let endpoint = ConnectionEndpoint::server(&peer.context, peer.credentials(), tls_limits())?;
    publish_ready(root, &format!("ready-{attempt}"), listener.local_addr()?)?;
    #[cfg(feature = "control-tls")]
    if mode == "rekey" {
        let session = array(root, "session")?;
        let control = p::control_transport::ControlEndpoint::server(
            &peer.context,
            session,
            peer.credentials(),
            tls_limits(),
        )?;
        let (service, signer) = peer.service.parts()?;
        let (journal, _) = service.stores()?;
        control.serve(
            accept(&listener)?,
            p::control_transport::Session {
                journal,
                context: &peer.context,
                signer,
            },
            limits(),
            &Cancellation::default(),
            now,
        )?;
        return Ok(());
    }
    if !matches!(
        mode.as_str(),
        "bootstrap" | "application" | "crash-after-application"
    ) {
        return Err("unknown peer operation".into());
    }
    let mut app = Application {
        path: root.into(),
        mode,
    };
    let result = endpoint.serve(
        accept(&listener)?,
        peer.actor()?,
        &mut app,
        limits(),
        &Cancellation::default(),
        now,
    )?;
    if let Served::Established(session) = result {
        store(root, "session", &session)?;
    }
    peer.close();
    Ok(())
}

pub(crate) fn send(
    peer: &mut Peer,
    endpoint: &ConnectionEndpoint,
    address: SocketAddr,
    session: [u8; 32],
    id: p::MessageId,
    bytes: &[u8],
) -> Result<p::connection_transport::Delivered> {
    let name = peer.peer_name.clone();
    Ok(endpoint.send(
        peer.actor()?,
        Submission {
            session,
            message: id,
            plaintext: bytes,
            associated_data: b"owned-service",
        },
        Run {
            address,
            server_name: &name,
            limits: limits(),
            cancel: &Cancellation::default(),
        },
        now,
    )?)
}

// The negative control changes exactly one byte of an existing private record.
// Missing, oversized or unexpected state must never be created or truncated.
fn change_fixture_role(path: &Path, expected: u8, replacement: u8) -> Result<()> {
    use std::io::Seek;
    let mut file = open_private_file(&path.join("role"), false)?;
    let mut role = [0];
    file.read_exact(&mut role)?;
    if role != [expected] || file.metadata()?.len() != 1 {
        return Err("unexpected role before fixture transition".into());
    }
    file.rewind()?;
    file.write_all(&[replacement])?;
    file.sync_all()?;
    Ok(())
}

fn live_log_polling_preserves_the_writer_and_requires_the_same_file() -> Result<()> {
    use std::io::Seek;
    let fixture = temporary_directory("continuity-live-log-")?;
    let path = fixture.path().canonicalize()?;
    let mut original = open_private_file(&path.join("live"), true)?;
    let mut writer = original.try_clone()?;
    assert!(read_live_log(&path, "live", &original, 8192)?.is_empty());
    writer.write_all(b"listening:1\n")?;
    assert_eq!(
        read_live_log(&path, "live", &original, 8192)?,
        b"listening:1\n"
    );
    assert_eq!(writer.stream_position()?, 12);
    store(&path, "other", b"listening:1\n")?;
    assert!(read_live_log(&path, "other", &original, 8192).is_err());
    writer.write_all(&[b'x'; 8180])?;
    let complete = read_live_log(&path, "live", &original, 8192)?;
    assert!(complete.starts_with(b"listening:1\n"));
    assert_eq!(complete.len(), 8192);
    writer.write_all(b"x")?;
    assert!(read_live_log(&path, "live", &original, 8192).is_err());
    assert_eq!(writer.stream_position()?, 8193);
    drop(writer);
    assert!(read_completed_log(&mut original, 8192).is_err());
    Ok(())
}

fn role_control_requires_an_existing_exact_single_byte() -> Result<()> {
    let fixture = temporary_directory("continuity-role-")?;
    let path = fixture.path().canonicalize()?;
    assert!(change_fixture_role(&path, 1, 2).is_err());
    store(&path, "role", &[1])?;
    assert!(change_fixture_role(&path, 2, 1).is_err());
    assert_eq!(read(&path, "role", 1)?, [1]);
    change_fixture_role(&path, 1, 2)?;
    assert_eq!(read(&path, "role", 1)?, [2]);
    change_fixture_role(&path, 2, 1)?;
    assert_eq!(read(&path, "role", 1)?, [1]);
    let mut role = open_private_file(&path.join("role"), false)?;
    role.write_all(&[1, 2])?;
    drop(role);
    assert!(change_fixture_role(&path, 1, 2).is_err());
    assert_eq!(read(&path, "role", 2)?, [1, 2]);
    Ok(())
}

#[test]
fn owned_services_connect_restart_rekey_and_reconcile_unknown_delivery() -> Result<()> {
    live_log_polling_preserves_the_writer_and_requires_the_same_file()?;
    role_control_requires_an_existing_exact_single_byte()?;
    replacement::exercise()?;
    retirement::exercise(None)?;
    roster_renewal::public_roster_refresh_recovers_original_intent_over_signed_tcp()?;
    let s = setup(enrollment::SetupKind::Enrolled)?;
    marker_publication_control(&s.initiator)?;
    enrollment::missing_record_control(&s.initiator)?;
    eprintln!("PUBLIC_SERVICE_STAGE enrollment_complete");
    change_fixture_role(&s.initiator, 1, 2)?;
    let wrong_role = match Peer::open(&s.initiator) {
        Ok(_) => return Err("peer device metadata granted the local installation".into()),
        Err(error) => error,
    };
    assert!(matches!(
        wrong_role.downcast_ref::<p::DurableError>(),
        Some(p::DurableError::Conflict)
    ));
    change_fixture_role(&s.initiator, 2, 1)?;
    let mut client = Peer::open(&s.initiator)?;
    let endpoint = ConnectionEndpoint::client(&client.context, client.credentials(), tls_limits())?;
    let (mut server, address) = spawn(&s.responder, 0, "bootstrap")?;
    for path in [&s.initiator, &s.responder] {
        let mut contender = child(path, 90, "contender")?;
        assert!(
            wait(&mut contender)?.success(),
            "{}",
            String::from_utf8(read(path, "peer-90.log", 65536)?)?
        );
    }
    let name = client.peer_name.clone();
    let request = p::InitiationId::generate()?;
    store(&s.initiator, "initiation", request.as_bytes())?;
    let established = endpoint.establish(
        client.actor()?,
        request,
        Run {
            address,
            server_name: &name,
            limits: limits(),
            cancel: &Cancellation::default(),
        },
        now,
    )?;
    assert!(wait(&mut server)?.success());
    assert_eq!(array::<32>(&s.responder, "session")?, established.session);
    store(&s.initiator, "session", &established.session)?;
    eprintln!("PUBLIC_SERVICE_STAGE bootstrap_complete");
    let context = Arc::clone(&client.context);
    let id = client
        .service
        .stores()?
        .0
        .next_message_id(&context, established.session, now()?)?;
    store(&s.initiator, "uncertain-message", id.as_bytes())?;
    let (mut server, address) = spawn(&s.responder, 1, "crash-after-application")?;
    assert!(send(
        &mut client,
        &endpoint,
        address,
        established.session,
        id,
        b"persisted before process exit"
    )
    .is_err());
    assert_eq!(wait(&mut server)?.code(), Some(77));
    effect(
        &s.responder,
        established.session,
        id,
        b"persisted before process exit",
    )?;
    assert_eq!(
        client
            .service
            .stores()?
            .0
            .message_status(&context, established.session, id)?,
        p::MessageStatus::Committed
    );
    client.close();
    client = Peer::open(&s.initiator)?;
    let endpoint = ConnectionEndpoint::client(&client.context, client.credentials(), tls_limits())?;
    let saved = p::MessageId::from_trusted_state(array(&s.initiator, "uncertain-message")?)?;
    assert_eq!(saved, id);
    let (mut server, address) = spawn(&s.responder, 2, "application")?;
    let delivered = send(
        &mut client,
        &endpoint,
        address,
        established.session,
        saved,
        b"persisted before process exit",
    )?;
    assert_eq!(delivered.consumption, Consumption::Confirmed);
    assert!(wait(&mut server)?.success());
    effect(
        &s.responder,
        established.session,
        saved,
        b"persisted before process exit",
    )?;
    assert_eq!(
        client
            .service
            .stores()?
            .0
            .message_status(&client.context, established.session, saved)?,
        p::MessageStatus::Acknowledged
    );
    eprintln!("PUBLIC_SERVICE_STAGE unknown_delivery_reconciled");
    #[cfg(feature = "control-tls")]
    {
        let (mut server, address) = spawn(&s.responder, 3, "rekey")?;
        let control = p::control_transport::ControlEndpoint::client(
            &client.context,
            established.session,
            client.credentials(),
            tls_limits(),
        )?;
        let (service, signer) = client.service.parts()?;
        let (journal, _) = service.stores()?;
        let result = control.run(
            p::control_transport::Session {
                journal,
                context: &client.context,
                signer,
            },
            p::control_transport::Run {
                target: 1,
                address,
                server_name: &client.peer_name,
                limits: limits(),
                cancel: &Cancellation::default(),
            },
            now,
        )?;
        assert_eq!(result.epoch, 1);
        assert!(wait(&mut server)?.success());
    }
    client.close();
    let network_rekeys = u8::from(cfg!(feature = "control-tls"));
    eprintln!("PUBLIC_SERVICE_STAGE restart_complete network_rekeys={network_rekeys}");
    let (mut receiver, address) = spawn(&s.initiator, 4, "application")?;
    let mut sender = Peer::open(&s.responder)?;
    let reverse = ConnectionEndpoint::client(&sender.context, sender.credentials(), tls_limits())?;
    let id =
        sender
            .service
            .stores()?
            .0
            .next_message_id(&sender.context, established.session, now()?)?;
    let delivered = send(
        &mut sender,
        &reverse,
        address,
        established.session,
        id,
        b"reverse after original installation restart",
    )?;
    assert_eq!(delivered.consumption, Consumption::Confirmed);
    assert!(wait(&mut receiver)?.success());
    effect(
        &s.initiator,
        established.session,
        id,
        b"reverse after original installation restart",
    )?;
    let cancelled = Cancellation::default();
    cancelled.cancel();
    let next =
        sender
            .service
            .stores()?
            .0
            .next_message_id(&sender.context, established.session, now()?)?;
    assert!(matches!(
        reverse.send(
            sender.actor()?,
            Submission {
                session: established.session,
                message: next,
                plaintext: b"cancelled",
                associated_data: b"owned-service"
            },
            Run {
                address,
                server_name: "initiator.test",
                limits: limits(),
                cancel: &cancelled
            },
            now
        ),
        Err(p::connection_transport::Error::Cancelled)
    ));
    assert_eq!(
        sender
            .service
            .stores()?
            .0
            .message_status(&sender.context, established.session, next)?,
        p::MessageStatus::Absent
    );
    let prior = sender.policy_store.runtime()?.trusted_state();
    eprintln!("PUBLIC_SERVICE_STAGE reverse_delivery_and_cancellation_complete");
    let (revoked, signature) = s.issuer.policy(2, false)?;
    sender
        .policy_store
        .replace_policy(prior, &revoked, &signature)?;
    assert!(!sender.policy_store.runtime()?.is_enabled()?);
    assert!(matches!(
        sender
            .service
            .stores()?
            .0
            .next_message_id(&sender.context, established.session, now()?),
        Err(p::DurableError::Protocol(p::Error::Runtime(
            q_periapt_sdk::Error::Closed
        )))
    ));
    sender.close();
    assert!(matches!(
        sender
            .context
            .current_policy()
            .expect("fixture policy owner")
            .check_mode(p::PrekeyQuality::OneTimeBoth, now()?),
        Err(p::Error::Closed)
    ));
    let reopened = match Peer::open(&s.responder) {
        Ok(_) => return Err("old policy config reopened a revoked service".into()),
        Err(error) => error,
    };
    assert!(matches!(
        reopened.downcast_ref::<q_periapt_host_store::StoreError>(),
        Some(q_periapt_host_store::StoreError::Policy(
            q_periapt_sdk::Error::PolicyDenied
        ))
    ));
    let mut cleanup = child(&s.responder, 5, "cleanup-freeze")?;
    assert_eq!(wait(&mut cleanup)?.code(), Some(77));
    let retained_report = array::<32>(&s.responder, "closure-id")?;
    let mut cleanup = child(&s.responder, 6, "cleanup-finish")?;
    assert!(wait(&mut cleanup)?.success());
    assert_eq!(
        array::<32>(&s.responder, "cleanup-complete")?,
        retained_report
    );
    let mut cleanup = child(&s.responder, 7, "cleanup-verify")?;
    assert!(wait(&mut cleanup)?.success());
    assert_eq!(
        array::<32>(&s.responder, "cleanup-verified")?,
        retained_report
    );
    assert!(
        p::InstallationRecovery::open(paths(&s.responder)?, key(&s.responder)?)?
            .session_ids()?
            .is_empty()
    );
    enrollment::export(&s, established.session, saved, id)?;
    let receipt = format!("{{\"session\":\"{}\",\"forward_message\":\"{}\",\"reverse_message\":\"{}\",\"network_rekeys\":{network_rekeys},\"independent_readbacks\":3,\"exclusive_leases_checked\":10,\"unknown_delivery_reconciled\":true,\"durable_sdk_revocation\":true,\"cleanup_after_revocation\":true,\"cleanup_exclusive_leases_checked\":3}}\n",
        hex(&established.session),hex(saved.as_bytes()),hex(id.as_bytes()));
    store(
        s.initiator.parent().ok_or("reference root")?,
        "public-result.json",
        receipt.as_bytes(),
    )?;
    eprintln!("OWNED_SERVICE_PUBLIC_REFERENCE processes=true local_private_signers=true persistent_sdk_policy=true unknown_commit_reconciled=true independent_readbacks=3 bidirectional=true network_rekeys={network_rekeys} exclusive_leases_checked=10 pre_cancel_refused=true durable_revocation=true");
    Ok(())
}
