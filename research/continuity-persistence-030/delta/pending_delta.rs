//! Isolated native study. Encode only an ordinary pending intent as a splice
//! against its authenticated predecessor. The committed image and Witness
//! messages keep the release encoding.
use super::*;

const MAGIC: &[u8; 8] = b"QPCDL001";
const DELTA_HEADER: usize = 8 + 32 + 32 + 24;

fn delta_key(key: &JournalKey) -> Result<ZeroizingBytes<32>, DurableError> {
    let mut result = ZeroizingBytes::zeroed();
    hkdf::Hkdf::<sha2::Sha256>::new(None, key.0.as_bytes())
        .expand(b"Q-PERIAPT-CONTINUITY-RESEARCH-DELTA/v1", result.as_mut_bytes())
        .map_err(|_| Error::Provider)?;
    Ok(result)
}

fn decrypt(key: &[u8], wire: &[u8], header_len: usize) -> Result<Zeroizing<Vec<u8>>, DurableError> {
    if wire.len() < header_len + 16 || wire.len() > MAX_TARGET + INTENT_HEADER + 32 {
        return Err(DurableError::Corrupt);
    }
    let (header, body) = wire.split_at(header_len);
    let (ciphertext, tag) = body.split_at(body.len() - 16);
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| DurableError::Corrupt)?
        .decrypt_inout_detached(
            &XNonce::from(<[u8; 24]>::try_from(&header[header_len - 24..]).map_err(|_| DurableError::Corrupt)?),
            header, plain.as_mut_slice().into(),
            &Tag::from(<[u8; 16]>::try_from(tag).map_err(|_| DurableError::Corrupt)?),
        ).map_err(|_| DurableError::Authentication)?;
    Ok(plain)
}

fn encrypt(key: &[u8], header: &[u8], mut plain: Zeroizing<Vec<u8>>) -> Result<Vec<u8>, DurableError> {
    let nonce = header.last_chunk::<24>().ok_or(DurableError::Corrupt)?;
    let tag = XChaCha20Poly1305::new_from_slice(key).map_err(|_| DurableError::Corrupt)?
        .encrypt_inout_detached(&XNonce::from(*nonce), header, plain.as_mut_slice().into())
        .map_err(|_| DurableError::Authentication)?;
    let mut wire = Vec::with_capacity(header.len() + plain.len() + tag.len());
    wire.extend_from_slice(header);
    wire.extend_from_slice(&plain);
    wire.extend_from_slice(&tag);
    Ok(wire)
}

pub(super) fn compact(active: &Active, pending: &mut PendingWrite) -> Result<(), DurableError> {
    if !pending.wire.starts_with(b"QPWINT01") || active.anchor_client().is_some_and(crate::AnchorClient::is_transferred) {
        return Ok(());
    }
    let tx = active.db.begin_read().map_err(storage)?;
    let table = image_table(&tx)?;
    let current = table.get("image").map_err(storage)?.ok_or(DurableError::Corrupt)?;
    if image_hash(current.value()) != pending.expected_digest { return Err(DurableError::Conflict); }
    let old = decrypt(active.key.0.as_bytes(), current.value(), HEADER)?;
    let new = decrypt(active.key.0.as_bytes(), &pending.target, HEADER)?;
    let prefix = old.iter().zip(new.iter()).take_while(|(a,b)| a == b).count();
    let suffix = old[prefix..].iter().rev().zip(new[prefix..].iter().rev()).take_while(|(a,b)| a == b).count();
    let changed = &new[prefix..new.len() - suffix];
    let encoded_len = DELTA_HEADER + 16 + INTENT_HEADER + HEADER + 32 + 32 + 8 + changed.len();
    if encoded_len >= pending.wire.len() { return Ok(()); }

    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&pending.expected_digest);
    header.extend_from_slice(&pending.next_digest);
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;
    header.extend_from_slice(&nonce);
    let mut delta = Zeroizing::new(Vec::with_capacity(encoded_len - DELTA_HEADER - 16));
    delta.extend_from_slice(&pending.wire[..INTENT_HEADER]);
    delta.extend_from_slice(&pending.target[..HEADER]);
    delta.extend_from_slice(pending.wire.last_chunk::<32>().ok_or(DurableError::Corrupt)?);
    delta.extend_from_slice(&digest(b"QPC-RESEARCH-DELTA-PLAINTEXT/v1", &new));
    for n in [prefix, suffix] {
        delta.extend_from_slice(&u32::try_from(n).map_err(|_| DurableError::Capacity)?.to_be_bytes());
    }
    delta.extend_from_slice(changed);
    pending.wire = encrypt(delta_key(&active.key)?.as_bytes(), &header, delta)?;
    Ok(())
}

pub(super) fn restore(key: &JournalKey, owner: [u8;32], id: [u8;32], current: &[u8], stored: &[u8])
    -> Result<PendingWrite, DurableError> {
    if !stored.starts_with(MAGIC) { return PendingWrite::decode(key, owner, id, stored); }
    let decoded = decrypt(delta_key(key)?.as_bytes(), stored, DELTA_HEADER)?;
    let mut envelope = Decoder::new(&stored[..DELTA_HEADER]);
    envelope.take(8)?;
    let prior = envelope.array::<32>()?;
    let next = envelope.array::<32>()?;
    let mut fields = Decoder::new(&decoded);
    let intent = fields.take(INTENT_HEADER)?;
    if !intent.starts_with(b"QPWINT01") { return Err(DurableError::Corrupt); }
    let header = fields.take(HEADER)?;
    let mac = fields.array::<32>()?;
    let expected_plain = fields.array::<32>()?;
    let prefix = u32::from_be_bytes(fields.array()?) as usize;
    let suffix = u32::from_be_bytes(fields.array()?) as usize;
    let middle = fields.take(fields.remaining())?;
    let current_digest = image_hash(current);
    let target = if current_digest == next {
        current.to_vec()
    } else {
        if current_digest != prior { return Err(DurableError::Conflict); }
        let old = decrypt(key.0.as_bytes(), current, HEADER)?;
        let retained = prefix.checked_add(suffix).ok_or(DurableError::Corrupt)?;
        let length = retained.checked_add(middle.len()).ok_or(DurableError::Corrupt)?;
        if retained > old.len() || length > MAX_IMAGE { return Err(DurableError::Corrupt); }
        let mut plain = Zeroizing::new(Vec::with_capacity(length));
        plain.extend_from_slice(&old[..prefix]);
        plain.extend_from_slice(middle);
        plain.extend_from_slice(&old[old.len()-suffix..]);
        if digest(b"QPC-RESEARCH-DELTA-PLAINTEXT/v1", &plain) != expected_plain {
            return Err(DurableError::Authentication);
        }
        encrypt(key.0.as_bytes(), header, plain)?
    };
    if image_hash(&target) != next { return Err(DurableError::Authentication); }
    let mut original = intent.to_vec();
    original.extend_from_slice(&target);
    original.extend_from_slice(&mac);
    let mut result = PendingWrite::decode(key, owner, id, &original)?;
    if result.expected_digest != prior || result.next_digest != next { return Err(DurableError::Conflict); }
    result.wire = stored.to_vec();
    Ok(result)
}
