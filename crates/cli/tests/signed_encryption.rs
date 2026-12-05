use assert_cmd::Command;
use mobi521_core::keys::{encode_public_key, encode_secret_key, KeyPair};
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

fn cli() -> Command {
    Command::cargo_bin("mobi521").unwrap()
}

#[test]
fn signed_encryption_verifies_before_writing_output() {
    let dir = tempdir().unwrap();
    let recipient = KeyPair::generate();
    let sender = KeyPair::generate();
    let recipient_pub = encode_public_key(&recipient.public);
    let recipient_secret = encode_secret_key(&recipient.secret);
    let sender_pub = encode_public_key(&sender.public);
    let identity = dir.path().join("sender.m521");
    fs::write(&identity, encode_secret_key(&sender.secret)).unwrap();
    let ciphertext = dir.path().join("message.m521");
    let output = dir.path().join("output.txt");

    for binary in [false, true] {
        let mut encrypt = cli();
        encrypt
            .args(["encrypt", "-r", &recipient_pub, "--sign"])
            .arg(&identity)
            .args(["-m", "signed secret", "-o"])
            .arg(&ciphertext);
        if binary {
            encrypt.arg("--no-armor");
        }
        encrypt.assert().success();

        cli()
            .args(["decrypt", "-i", &recipient_secret, "--verify", &sender_pub])
            .arg(&ciphertext)
            .assert()
            .success()
            .stdout("signed secret")
            .stderr(predicate::str::contains("Signature valid."));

        fs::write(&output, "keep existing data").unwrap();
        for verify in [None, Some(recipient_pub.as_str())] {
            let mut decrypt = cli();
            decrypt
                .args(["decrypt", "-i", &recipient_secret])
                .arg(&ciphertext)
                .arg("-o")
                .arg(&output);
            if let Some(key) = verify {
                decrypt.args(["--verify", key]);
            }
            decrypt.assert().failure().stdout("");
            assert_eq!(fs::read_to_string(&output).unwrap(), "keep existing data");
        }

        cli()
            .args([
                "decrypt",
                "-i",
                &recipient_secret,
                "--verify",
                &recipient_pub,
            ])
            .arg(&ciphertext)
            .assert()
            .failure()
            .stdout("");
    }

    let unsigned = mobi521_core::encrypt(&recipient_pub, b"unsigned").unwrap();
    cli()
        .args(["decrypt", "-i", &recipient_secret, "--verify", &sender_pub])
        .write_stdin(unsigned)
        .assert()
        .failure()
        .stdout("");
}
