//! ML-KEM-768 half of the hybrid peer key exchange (`tcp::KX_VERSION_HYBRID`).
//!
//! The X25519 `box_` exchange still runs unchanged; its key is then mixed with an ML-KEM-768
//! shared secret, so the session key holds as long as either primitive does.

use crate::ResultType;
use anyhow::anyhow;
use ml_kem::{
    array::Array,
    kem::{Decapsulate, Encapsulate},
    Ciphertext, EncodedSizeUser, KemCore, MlKem768,
};
use rand::rngs::OsRng;
use std::convert::TryFrom;
use sodiumoxide::crypto::{
    generichash,
    secretbox::{self, Key},
};

pub const EK_BYTES: usize = 1184;
pub const CT_BYTES: usize = 1088;
const SS_BYTES: usize = 32;
const HYBRID_CONTEXT: &[u8] = b"rdkx-pq-mlkem768";

pub type DecapsulationKey = <MlKem768 as KemCore>::DecapsulationKey;
type EncapsulationKey = <MlKem768 as KemCore>::EncapsulationKey;

/// A fresh keypair for one handshake: the secret half and the encoded public half.
pub fn generate() -> (DecapsulationKey, Vec<u8>) {
    let (dk, ek) = MlKem768::generate(&mut OsRng);
    (dk, ek.as_bytes().to_vec())
}

/// Encapsulate to the peer's encoded key: the ciphertext to send, and the shared secret.
pub fn encapsulate(ek: &[u8]) -> ResultType<(Vec<u8>, [u8; SS_BYTES])> {
    if ek.len() != EK_BYTES {
        crate::bail!("Handshake failed: ML-KEM public key length {}", ek.len());
    }
    let encoded = Array::try_from(ek).map_err(|_| anyhow!("Handshake failed: bad ML-KEM key"))?;
    let ek = EncapsulationKey::from_bytes(&encoded);
    let (ct, ss) = ek
        .encapsulate(&mut OsRng)
        .map_err(|_| anyhow!("Handshake failed: ML-KEM encapsulation"))?;
    Ok((ct.as_slice().to_vec(), to_secret(ss.as_slice())))
}

/// The shared secret for a ciphertext sent to `dk`.
pub fn decapsulate(dk: &DecapsulationKey, ct: &[u8]) -> ResultType<[u8; SS_BYTES]> {
    if ct.len() != CT_BYTES {
        crate::bail!("Handshake failed: ML-KEM ciphertext length {}", ct.len());
    }
    let ct: Ciphertext<MlKem768> =
        Array::try_from(ct).map_err(|_| anyhow!("Handshake failed: bad ML-KEM ciphertext"))?;
    let ss = dk
        .decapsulate(&ct)
        .map_err(|_| anyhow!("Handshake failed: ML-KEM decapsulation"))?;
    Ok(to_secret(ss.as_slice()))
}

/// The hybrid key: keyed BLAKE2b over the X25519-sealed key, binding the ML-KEM secret, the
/// public key it was sent to and the ciphertext.
pub fn combine(key: &Key, ss: &[u8; SS_BYTES], ek: &[u8], ct: &[u8]) -> ResultType<Key> {
    let failed = |_| anyhow!("key derivation failed");
    let mut h =
        generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0)).map_err(failed)?;
    for part in [HYBRID_CONTEXT, &ss[..], ek, ct] {
        h.update(part).map_err(failed)?;
    }
    let mut out = [0u8; secretbox::KEYBYTES];
    out.copy_from_slice(h.finalize().map_err(failed)?.as_ref());
    Ok(Key(out))
}

fn to_secret(bytes: &[u8]) -> [u8; SS_BYTES] {
    let mut out = [0u8; SS_BYTES];
    out.copy_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_both_sides_derive_the_same_key() {
        let base = secretbox::gen_key();
        let (dk, ek) = generate();
        assert_eq!(ek.len(), EK_BYTES);
        let (ct, ss_a) = encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), CT_BYTES);
        let ss_b = decapsulate(&dk, &ct).unwrap();
        assert_eq!(ss_a, ss_b);
        let a = combine(&base, &ss_a, &ek, &ct).unwrap();
        let b = combine(&base, &ss_b, &ek, &ct).unwrap();
        assert_eq!(a.0, b.0);
        assert_ne!(a.0, base.0);
    }

    #[test]
    fn test_hybrid_is_picked_only_with_a_key_and_never_for_rendezvous() {
        use crate::tcp::{kx_version_for, kx_version_peer_for, KX_VERSION_HYBRID};
        assert_eq!(kx_version_peer_for(KX_VERSION_HYBRID, true), KX_VERSION_HYBRID);
        assert_eq!(kx_version_peer_for(KX_VERSION_HYBRID, false), 1);
        assert_eq!(kx_version_peer_for(1, true), 1);
        assert_eq!(kx_version_peer_for(0, true), 0);
        assert_eq!(kx_version_for(KX_VERSION_HYBRID), 1);
    }

    #[test]
    fn test_wrong_lengths_are_refused() {
        let (dk, ek) = generate();
        assert!(encapsulate(&ek[..EK_BYTES - 1]).is_err());
        assert!(encapsulate(&[]).is_err());
        assert!(decapsulate(&dk, &[0u8; CT_BYTES - 1]).is_err());
    }

    #[test]
    fn test_a_different_ciphertext_changes_the_key() {
        let base = secretbox::gen_key();
        let (dk, ek) = generate();
        let (ct, ss) = encapsulate(&ek).unwrap();
        let mut forged = ct.clone();
        forged[0] ^= 1;
        let ss_forged = decapsulate(&dk, &forged).unwrap();
        assert_ne!(ss, ss_forged);
        assert_ne!(
            combine(&base, &ss, &ek, &ct).unwrap().0,
            combine(&base, &ss_forged, &ek, &forged).unwrap().0
        );
    }
}
