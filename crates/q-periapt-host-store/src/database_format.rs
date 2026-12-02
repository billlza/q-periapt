// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Shared redb recovery-format rule, independent of a platform's file admission.
//!
//! Callers must separately establish their storage lease, extent and ownership.
//! The header must be eligible for recovery by the exclusive, two-phase writer.

/// Refuse recovery flags outside the protected redb v3 writer's contract.
///
/// Call this on the already-owned backend before redb opens the image. The
/// caller must establish exclusive ownership and storage bounds independently.
/// This reads only the recovery flags; redb must still validate the complete
/// header, including truncated input. No bytes are changed by this check.
///
/// # Errors
///
/// Returns the backend's original length/read error, or `InvalidData` for an
/// unclean image without the two-phase flag or a pending multi-process publication.
/// Success does not authenticate the
/// image or establish that a platform's persistence and recovery are supported.
pub fn refuse_unclean_foreign_redb(backend: &impl redb::StorageBackend) -> std::io::Result<()> {
    const GOD_BYTE_OFFSET: u64 = 9;
    const RECOVERY_REQUIRED: u8 = 2;
    const TWO_PHASE_COMMIT: u8 = 4;
    const PRIMARY_UNFLUSHED: u8 = 8;

    if backend.len()? <= GOD_BYTE_OFFSET {
        return Ok(()); // The complete redb parser rejects truncated headers.
    }
    let mut header = [0u8; 1];
    backend.read(GOD_BYTE_OFFSET, &mut header)?;
    let [god] = header;
    // redb 5 only sets this while publishing a multi-process writer's primary
    // slot. Recovery would flush and publish it. Our exclusive writer never
    // enters that state, including when an immediate commit is interrupted.
    if god & PRIMARY_UNFLUSHED != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "protected redb image has a pending multi-process publication",
        ));
    }
    if god & RECOVERY_REQUIRED != 0 && god & TWO_PHASE_COMMIT == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unclean redb image was not committed in two phases",
        ));
    }
    Ok(())
}
