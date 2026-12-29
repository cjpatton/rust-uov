//! Low-level UOV operations for protocols that define their own targets.
//!
//! For ordinary signatures, use [`SecretKey::sign`] instead.

use crate::{DefaultXof, Error, SecretKey, Xof};

/// Deterministically derives a preimage of `target` under the public map.
///
/// Returns [`Error::InvalidLength`] if `target` has the wrong length or `domain` is empty.
///
/// # Warning
///
/// Anyone who can request preimages of arbitrary targets can obtain signatures on arbitrary
/// messages. The protocol will usually need to verify something about the message from which the
/// target was derived, e.g., via a zero-knowledge proof. In any case, users should use a separate
/// key for each `domain` and never use a key for this and the standard signing API.
pub fn derive_preimage(sk: &SecretKey, target: &[u8], domain: &[u8]) -> Result<Vec<u8>, Error> {
    if target.len() != sk.params.target_len() || domain.is_empty() {
        return Err(Error::InvalidLength);
    }
    let mut h = DefaultXof::default();
    h.update(target);
    h.update(sk.seed());
    h.update(domain);
    sk.solve_preimage(target, h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UOV_III, UOV_IP, UOV_IS, UOV_V};

    #[test]
    fn preimages() {
        for p in [&UOV_IS, &UOV_IP, &UOV_III, &UOV_V] {
            let (pk, sk) = p.keypair_from_seed(&[42; 32]);
            let target = vec![0xab; p.target_len()];
            let w = derive_preimage(&sk, &target, b"test").unwrap();
            assert_eq!(w.len(), p.preimage_len());
            assert_eq!(pk.eval(&w).unwrap(), target);
            assert_eq!(pk.eval(&w[1..]), Err(Error::InvalidLength));
            assert_eq!(pk.eval(&vec![0; p.signature_len()]), Err(Error::InvalidLength));
            assert_ne!(
                w,
                derive_preimage(&sk, &target, b"UOV-derive-preimage").unwrap()
            );
            assert_eq!(
                derive_preimage(&sk, &target, b""),
                Err(Error::InvalidLength)
            );
            assert_eq!(
                derive_preimage(&sk, &target[1..], b"test"),
                Err(Error::InvalidLength)
            );
        }
    }
}
