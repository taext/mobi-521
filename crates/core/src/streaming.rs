use std::io::{BufRead, Read, Write};

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{crypto, format, keys, signed_encryption, Error};

/// Encrypt to the existing unsigned binary format using bounded memory.
pub fn encrypt_to(
    recipient_pubkey: &str,
    input: impl Read,
    mut output: impl Write,
) -> Result<(), Error> {
    let recipient = keys::decode_public_key(recipient_pubkey)?;
    let mut file_key = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(file_key.as_mut());
    let wrapped = crypto::wrap_file_key(&file_key, &recipient);
    format::write_encrypted(&mut output, &wrapped, &[])?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*file_key));
    let mut base_nonce = [0; 12];
    OsRng.fill_bytes(&mut base_nonce);
    output.write_all(&base_nonce)?;
    process_chunks(input, crypto::CHUNK_SIZE, |block, counter, last| {
        let nonce = crypto::chunk_nonce(&base_nonce, counter, last);
        let encrypted = cipher
            .encrypt(&nonce, block)
            .map_err(|_| Error::Encryption("STREAM block encryption failed".into()))?;
        output.write_all(&encrypted)?;
        Ok(())
    })
}

/// Decrypt unsigned binary input using bounded memory.
///
/// Each block is authenticated before writing. Stage output when the caller
/// needs to publish plaintext only after the entire file has been verified.
pub fn decrypt_from(
    secret_key: &str,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), Error> {
    const MAX_HEADER: usize = 8192;
    let secret = keys::decode_secret_key(secret_key)?;
    let mut header = Vec::new();
    loop {
        let start = header.len();
        let count = (&mut input)
            .take((MAX_HEADER - start) as u64)
            .read_until(b'\n', &mut header)?;
        if count == 0 || !header.ends_with(b"\n") {
            return Err(Error::Format(
                "missing separator or oversized header".into(),
            ));
        }
        if start == 0 && header.starts_with(signed_encryption::MAGIC.as_bytes()) {
            return Err(Error::InvalidSignature(
                "signed ciphertext requires decrypt --verify <PUBKEY> (decrypt_verified)".into(),
            ));
        }
        if &header[start..] == b"---\n" {
            break;
        }
    }

    let parsed = format::parse_encrypted(&header)?;
    let wrapped = crypto::WrappedKey {
        ephemeral_pub: keys::decode_public_key(&parsed.ephemeral_pub_encoded)?,
        encrypted_file_key: parsed.enc_file_key,
    };
    let file_key = Zeroizing::new(crypto::unwrap_file_key(&wrapped, &secret)?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*file_key));
    let mut base_nonce = [0; 12];
    input.read_exact(&mut base_nonce)?;
    process_chunks(input, crypto::CHUNK_SIZE + 16, |block, counter, last| {
        let nonce = crypto::chunk_nonce(&base_nonce, counter, last);
        let plaintext = Zeroizing::new(cipher.decrypt(&nonce, block).map_err(|_| {
            Error::Decryption(format!("STREAM block {counter} authentication failed"))
        })?);
        output.write_all(&plaintext)?;
        Ok(())
    })
}

// A full block can be final. Keep one byte of lookahead to distinguish it
// from a non-final block, even when the reader returns short reads.
fn process_chunks(
    mut input: impl Read,
    block_size: usize,
    mut process: impl FnMut(&[u8], u32, bool) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut buffer = Zeroizing::new(vec![0; block_size + 1]);
    let mut filled = 0;
    for counter in 0..u32::MAX {
        while filled < buffer.len() {
            match input.read(&mut buffer[filled..]) {
                Ok(0) => return process(&buffer[..filled], counter, true),
                Ok(count) => filled += count,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
        if counter == u32::MAX - 1 {
            break;
        }
        process(&buffer[..block_size], counter, false)?;
        buffer[0] = buffer[block_size];
        filled = 1;
    }
    Err(Error::Format("STREAM chunk limit exceeded".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn binary_stream_interoperates_with_slice_api_at_block_boundaries() {
        let pair = keys::KeyPair::generate();
        let public = keys::encode_public_key(&pair.public);
        let secret = keys::encode_secret_key(&pair.secret);

        for size in [0, crypto::CHUNK_SIZE, crypto::CHUNK_SIZE + 1] {
            let plaintext = vec![42; size];
            let mut streamed = Vec::new();
            encrypt_to(&public, plaintext.as_slice(), &mut streamed).unwrap();
            assert_eq!(crate::decrypt(&secret, &streamed).unwrap(), plaintext);

            let mut buffered = crate::encrypt(&public, &plaintext).unwrap();
            let mut recovered = Vec::new();
            decrypt_from(
                &secret,
                BufReader::with_capacity(7, buffered.as_slice()),
                &mut recovered,
            )
            .unwrap();
            assert_eq!(recovered, plaintext);

            buffered.pop();
            assert!(decrypt_from(&secret, buffered.as_slice(), std::io::sink()).is_err());
        }
    }
}
