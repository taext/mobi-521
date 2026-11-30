use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64ct::{Base64, Encoding};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use std::{error::Error, io::Write, path::Path};
use zeroize::Zeroizing;

#[cfg(unix)]
mod pinentry;

const MAGIC: &str = "mobi521-protected-identity/";
const HEADER: &str = "mobi521-protected-identity/v1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

pub fn is_protected(contents: &str) -> bool {
    contents.starts_with(MAGIC)
}

fn prompt(message: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    rpassword::prompt_password(message)
        .map(Zeroizing::new)
        .map_err(|err| format!("could not read passphrase from terminal: {err}").into())
}

pub fn protect(contents: &str) -> Result<String, Box<dyn Error>> {
    let passphrase = prompt("New identity passphrase: ")?;
    if passphrase.is_empty() {
        return Err("identity passphrase cannot be empty".into());
    }
    let confirmation = prompt("Confirm identity passphrase: ")?;
    if *passphrase != *confirmation {
        return Err("identity passphrases do not match".into());
    }
    seal(contents, &passphrase)
}

pub fn unlock(contents: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let body = decode(contents)?;
    #[cfg(unix)]
    if let Some(passphrase) = pinentry::prompt()? {
        return open(&body, &passphrase);
    }
    let passphrase = prompt("Identity passphrase: ")?;
    open(&body, &passphrase)
}

pub fn write_new(path: &Path, contents: &str) -> Result<(), Box<dyn Error>> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let mut file = tempfile::NamedTempFile::new_in(parent.unwrap_or(Path::new(".")))?;
    file.write_all(contents.as_bytes())?;
    file.persist_noclobber(path).map_err(|err| {
        format!(
            "could not write identity to '{}': {}",
            path.display(),
            err.error
        )
    })?;
    Ok(())
}

fn cipher(passphrase: &str, salt: &[u8]) -> Result<XChaCha20Poly1305, Box<dyn Error>> {
    // v1 uses the 64 MiB profile from RFC 9106. Parameters are fixed by the
    // format version so an input file cannot request more work.
    let params = Params::new(64 * 1024, 3, 4, Some(32)).expect("valid v1 parameters");
    let mut blocks = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase.as_bytes(), salt, &mut *key, &mut *blocks)
        .map_err(|err| format!("could not derive identity key: {err}"))?;
    Ok(XChaCha20Poly1305::new((&*key).into()))
}

fn seal(contents: &str, passphrase: &str) -> Result<String, Box<dyn Error>> {
    let mut salt = [0; SALT_LEN];
    let mut nonce = [0; NONCE_LEN];
    OsRng.try_fill_bytes(&mut salt)?;
    OsRng.try_fill_bytes(&mut nonce)?;
    let ciphertext = cipher(passphrase, &salt)?
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: contents.as_bytes(),
                aad: HEADER.as_bytes(),
            },
        )
        .map_err(|_| "could not encrypt identity")?;
    let body = [&salt[..], &nonce, &ciphertext].concat();
    Ok(format!("{HEADER}\n{}\n", Base64::encode_string(&body)))
}

fn decode(contents: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (header, encoded) = contents
        .split_once('\n')
        .ok_or("invalid protected identity file")?;
    if header.trim_end_matches('\r') != HEADER {
        return Err("unsupported protected identity version".into());
    }
    let body = Base64::decode_vec(encoded.trim_end_matches(['\r', '\n']))
        .map_err(|_| "invalid protected identity encoding")?;
    if body.len() < SALT_LEN + NONCE_LEN + TAG_LEN {
        return Err("truncated protected identity".into());
    }
    Ok(body)
}

fn open(body: &[u8], passphrase: &str) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let (salt, rest) = body.split_at(SALT_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    let plaintext = Zeroizing::new(
        cipher(passphrase, salt)?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: HEADER.as_bytes(),
                },
            )
            .map_err(|_| "could not unlock identity: wrong passphrase or damaged file")?,
    );
    Ok(Zeroizing::new(std::str::from_utf8(&plaintext)?.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_identity_authenticates_passphrase_and_ciphertext() {
        let contents = "# an identity file\nsecret\n";
        let passphrase = "test passphrase";
        let encoded = seal(contents, passphrase).unwrap();
        assert!(is_protected(&encoded));
        let mut body = decode(&encoded).unwrap();
        assert_eq!(*open(&body, passphrase).unwrap(), contents);
        assert!(open(&body, "wrong passphrase").is_err());
        body[SALT_LEN + NONCE_LEN] ^= 1;
        assert!(open(&body, passphrase).is_err());
    }
}
