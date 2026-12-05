use zeroize::Zeroizing;

use crate::{keys, Error};

pub(crate) const MAGIC: &str = "m521.app/signed-encrypted/v1";
const DOMAIN: &[u8] = b"mobi-521-signed-encryption-v1\0";
// Fixed-width base64 encoding of a 132-byte P-521 signature.
const SIGNATURE_LEN: usize = 176;

fn transcript(recipient: &str, plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut message = Zeroizing::new(Vec::new());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(recipient.as_bytes());
    message.push(0);
    message.extend_from_slice(plaintext);
    message
}

/// Sign and encrypt for one recipient. The signature is encrypted with the data.
/// Uses a distinct format that ordinary `decrypt` rejects.
pub fn encrypt_signed(
    recipient_pubkey: &str,
    signer_secret: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let recipient = keys::encode_public_key(&keys::decode_public_key(recipient_pubkey)?);
    let signature = crate::sign(signer_secret, &transcript(&recipient, plaintext))?;
    let mut envelope = Zeroizing::new(signature.into_bytes());
    envelope.extend_from_slice(plaintext);
    crate::encrypt_with_magic(&recipient, &envelope, MAGIC)
}

/// Decrypt and verify against a caller-supplied trusted sender key.
/// Rejects unsigned ciphertext and returns no plaintext on verification failure.
pub fn decrypt_verified(
    recipient_secret: &str,
    signer_pubkey: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let envelope = Zeroizing::new(crate::decrypt_with_magic(
        recipient_secret,
        ciphertext,
        MAGIC,
    )?);
    if envelope.len() < SIGNATURE_LEN {
        return Err(Error::InvalidSignature("truncated signed payload".into()));
    }
    let (signature, plaintext) = envelope.split_at(SIGNATURE_LEN);
    let signature = std::str::from_utf8(signature)
        .map_err(|_| Error::InvalidSignature("invalid signature encoding".into()))?;
    let recipient =
        keys::encode_public_key(&keys::decode_secret_key(recipient_secret)?.public_key());
    crate::verify(signer_pubkey, &transcript(&recipient, plaintext), signature)?;
    Ok(plaintext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (String, String) {
        let kp = keys::KeyPair::generate();
        (
            keys::encode_public_key(&kp.public),
            keys::encode_secret_key(&kp.secret),
        )
    }

    #[test]
    fn roundtrip_binary_empty_and_multichunk() {
        let (recipient, secret) = pair();
        let (sender, signing_secret) = pair();
        for data in [vec![], vec![0, 255, 10], vec![42; 150_000]] {
            let ciphertext = encrypt_signed(&recipient, &signing_secret, &data).unwrap();
            assert_eq!(
                decrypt_verified(&secret, &sender, &ciphertext).unwrap(),
                data
            );
            let armored = crate::armor::armor(&ciphertext);
            assert_eq!(
                decrypt_verified(&secret, &sender, armored.as_bytes()).unwrap(),
                data
            );
            assert!(crate::decrypt(&secret, &ciphertext).is_err());
        }
    }

    #[test]
    fn rejects_wrong_keys_unsigned_and_tampered_ciphertext() {
        let (recipient, secret) = pair();
        let (sender, signing_secret) = pair();
        let mut ciphertext = encrypt_signed(&recipient, &signing_secret, b"secret").unwrap();
        assert!(decrypt_verified(&secret, &recipient, &ciphertext).is_err());
        assert!(decrypt_verified(&signing_secret, &sender, &ciphertext).is_err());
        let unsigned = crate::encrypt(&recipient, b"secret").unwrap();
        assert!(decrypt_verified(&secret, &sender, &unsigned).is_err());
        *ciphertext.last_mut().unwrap() ^= 1;
        assert!(decrypt_verified(&secret, &sender, &ciphertext).is_err());
    }

    #[test]
    fn rejects_forgery_truncation_and_forwarding_to_another_recipient() {
        let (recipient, secret) = pair();
        let (sender, signing_secret) = pair();
        let (other, other_secret) = pair();
        let ciphertext = encrypt_signed(&recipient, &signing_secret, b"secret").unwrap();
        let mut envelope = crate::decrypt_with_magic(&secret, &ciphertext, MAGIC).unwrap();
        let forwarded = crate::encrypt_with_magic(&other, &envelope, MAGIC).unwrap();
        assert!(decrypt_verified(&other_secret, &sender, &forwarded).is_err());
        *envelope.last_mut().unwrap() ^= 1;
        let forged = crate::encrypt_with_magic(&recipient, &envelope, MAGIC).unwrap();
        assert!(decrypt_verified(&secret, &sender, &forged).is_err());
        let truncated = crate::encrypt_with_magic(&recipient, b"short", MAGIC).unwrap();
        assert!(decrypt_verified(&secret, &sender, &truncated).is_err());
    }
}
