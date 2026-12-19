//! The facade's saved-state envelope: an object id and save counter (and,
//! for prekey stores, the rotation history) around the core's encrypted
//! blob, authenticated with a key derived from the storage key.
//!
//! ```text
//! "PQE" | kind (1) | version (1) | id (16) | generation (u64 BE) | meta_len (u32 BE) | meta | core blob | HMAC-SHA256 (32)
//! ```
//!
//! The id is random, set when the session or store is created, and never
//! changes; together with the counter it is the object's save marker. The
//! core blob is already encrypted and authenticated (SPEC §17); the
//! envelope MAC binds the id, counter and metadata to it, so neither can be
//! changed on an old blob to slip past the staleness check.

use cryptarch::StorageKey;
use cryptarch::primitives::kdf::{Hash, hkdf};
use cryptarch::primitives::mac::hmac_sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{PqError, Result, STORAGE_KEY_LEN, SecretBytes};

const MAGIC: &[u8; 3] = b"PQE";
const VERSION: u8 = 1;
const TAG_LEN: usize = 32;
const HEADER_LEN: usize = 3 + 1 + 1 + ID_LEN + 8 + 4;
/// Length of an object id.
pub(crate) const ID_LEN: usize = 16;
const MAC_INFO: &[u8] = b"cryptarch-embed envelope MAC v1";

/// What an envelope holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Kind {
    Session = b'S',
    PreKeys = b'P',
}

/// The core storage key and the envelope MAC key, both from one 32-byte
/// storage key.
pub(crate) struct Keys {
    pub(crate) core: StorageKey,
    mac: Zeroizing<[u8; 32]>,
}

impl Keys {
    pub(crate) fn new(bytes: SecretBytes) -> Result<Self> {
        let arr: Zeroizing<[u8; STORAGE_KEY_LEN]> =
            Zeroizing::new(bytes.as_slice().try_into().map_err(|_| PqError::InvalidStorageKey)?);
        let mut mac = Zeroizing::new([0u8; 32]);
        hkdf(Hash::Sha256, None, arr.as_ref(), MAC_INFO, mac.as_mut())?;
        Ok(Keys { core: StorageKey::from_bytes(*arr), mac })
    }
}

/// Wrap a core blob.
pub(crate) fn seal(
    keys: &Keys,
    kind: Kind,
    id: &[u8; ID_LEN],
    generation: u64,
    meta: &[u8],
    core: &[u8],
) -> Result<Vec<u8>> {
    let meta_len = u32::try_from(meta.len()).map_err(|_| PqError::MessageTooLarge)?;
    let mut out = Vec::with_capacity(HEADER_LEN + meta.len() + core.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.push(kind as u8);
    out.push(VERSION);
    out.extend_from_slice(id);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(meta);
    out.extend_from_slice(core);
    let tag = hmac_sha256(keys.mac.as_ref(), &out);
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}

/// An opened envelope.
pub(crate) struct Opened<'a> {
    pub(crate) id: [u8; ID_LEN],
    pub(crate) generation: u64,
    pub(crate) meta: &'a [u8],
    pub(crate) core: &'a [u8],
}

/// Check and unwrap an envelope. A wrong storage key or any modification
/// gives [`PqError::Decrypt`], as for the core blob inside.
pub(crate) fn open<'a>(keys: &Keys, kind: Kind, blob: &'a [u8]) -> Result<Opened<'a>> {
    if blob.len() < HEADER_LEN + TAG_LEN || &blob[..3] != MAGIC || blob[3] != kind as u8 {
        return Err(PqError::Malformed);
    }
    if blob[4] != VERSION {
        return Err(PqError::UnsupportedVersion);
    }
    let (body, tag) = blob.split_at(blob.len() - TAG_LEN);
    let expected = hmac_sha256(keys.mac.as_ref(), body);
    if !bool::from(expected.as_ref().ct_eq(tag)) {
        return Err(PqError::Decrypt);
    }
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&body[5..5 + ID_LEN]);
    let mut generation = [0u8; 8];
    generation.copy_from_slice(&body[5 + ID_LEN..13 + ID_LEN]);
    let mut meta_len = [0u8; 4];
    meta_len.copy_from_slice(&body[13 + ID_LEN..HEADER_LEN]);
    let meta_len = usize::try_from(u32::from_be_bytes(meta_len)).map_err(|_| PqError::Malformed)?;
    let rest = &body[HEADER_LEN..];
    if meta_len > rest.len() {
        return Err(PqError::Malformed);
    }
    let (meta, core) = rest.split_at(meta_len);
    Ok(Opened { id, generation: u64::from_be_bytes(generation), meta, core })
}
