# mobi-521 v0.7.6

<img src="web/mobi-521-logo-samurai.png" alt="mobi-521 logo" width="400" align="left" style="margin-right: 16px;">

**mobi-521** is a tin-foil-strength cryptography protocol and tool for encrypting and signing files with P-521 elliptic-curve cryptography. It comes with handy defaults and a few extras. Run `mobi521 encrypt` with no arguments to encrypt your clipboard in place once you’ve configured a default recipient, export printable PDF key cards, or use the Python bindings or optional HTTP API. Run the WebAssembly app fully locally or open it [online](https://159.89.109.4/).

**📚 [User Guide](https://v1d.dk/mobi-521/userguide.html) · 🌐 [Landing Page](https://v1d.dk/mobi-521/) · 🔗 [Try Web App](https://159.89.109.4/)**

<br clear="all">

## Contents

- [Crypto stack](#crypto-stack)
- [Quick Start](#quick-start)
  - [Installation](#installation)
  - [Basic Usage](#basic-usage)
    - [Command help](#command-help)
    - [Passphrase-protected identities](#passphrase-protected-identities)
  - [Default Recipient](#default-recipient)
  - [Default Identity](#default-identity)
  - [API Server](#api-server)
  - [WASM API](#wasm-api)
  - [Python API](#python-api)
- [File format](#file-format)
- [Workspace layout](#workspace-layout)
- [Divergences from the age spec](#divergences-from-the-age-spec)
- [Documentation](#documentation)
- [License](#license)

## Crypto stack

| Layer | Algorithm |
|-------|-----------|
| Key exchange | P-521 ECDH (ephemeral sender key + static recipient key) |
| Key derivation | HKDF-SHA512 |
| Symmetric encryption | ChaCha20-Poly1305 (STREAM construction, 64 KiB chunks) |
| Signing | ECDSA-P521-SHA512 (hedged nonce) |
| Key encoding | Bech32m (`mobi5211…` public · `MOBI521-SECRET-KEY1…` private) |

The STREAM chunked construction means truncated ciphertexts always fail authentication — a chopped-off file cannot be decrypted as if it were complete.

## Quick Start

### Installation

**Nix (easiest):**
```bash
nix shell github:taext/mobi-521
mobi521 --help
```

**Nix (development):**
```bash
nix develop
cargo build --release -p mobi521
```

**Docker:**
```bash
docker build -t mobi521 .
docker run --rm mobi521 --help
```

**From source:**
```bash
cargo build --release -p mobi521  # PNG QR codes and PDF key cards
./target/release/mobi521 --help

# Minimal build, with ASCII QR codes
cargo build --release -p mobi521 --no-default-features
```

The examples below use `mobi521` on `PATH`. After a source build, you can
also run `./target/release/mobi521` from the repository root or `./mobi521`
from `target/release`.

You can [try the Web UI online](https://159.89.109.4/). The current IP-based
HTTPS URL may show a browser certificate warning.

Build and run the Web UI locally with Docker.

```bash
docker build -f Dockerfile.web -t mobi521-web .
docker run --rm -p 127.0.0.1:8443:443 mobi521-web
```

Open `https://localhost:8443/`. The local image generates a self-signed TLS certificate.

### Basic Usage

```bash
# Generate a key pair
mobi521 keygen
mobi521 keygen -o identity.m521       # save to file
mobi521 keygen --qr                   # with QR codes (ASCII)
mobi521 keygen --qr --qr-png mykey    # with PNG QR codes
mobi521 keygen --card-pdf card.pdf    # printable key card (A4, 2 cards)
mobi521 keygen --card-pdf card.pdf --single-card   # single card
mobi521 keygen --card-pdf card.pdf --dual-keys     # 2 different keypairs

# Encrypt a file
mobi521 encrypt -r mobi521... plaintext.txt -o encrypted.m521

# Decrypt a file
mobi521 decrypt -i identity.m521 encrypted.m521 -o plaintext.txt

# Sign a file
mobi521 sign -i identity.m521 document.txt -o document.sig

# Verify a signature
mobi521 verify -p mobi521... -s document.sig document.txt

# Sign and encrypt in one step (CLI)
mobi521 encrypt -r mobi521... --sign sender.m521 document.txt -o document.m521

# Decrypt only after verifying against the sender's trusted public key
mobi521 decrypt -i recipient.m521 --verify mobi521... document.m521 -o document.txt
```

With `encrypt --sign`, the signature is encrypted along with the content. The
signing identity may be plain or passphrase-protected. `decrypt --verify` requires
the sender's public key obtained through a trusted channel; it rejects unsigned
files, wrong senders and invalid signatures before writing any plaintext.
Signed encrypted files require `--verify` and use a new format unsupported by
older clients. Ordinary encrypted files retain their existing format. These
combined operations are available in the CLI and Rust core API
(`encrypt_signed` / `decrypt_verified`).

Replace `mobi521...` with the recipient's public key for encryption or the
signer's public key for verification. You can derive the public key for your own
identity with `mobi521 public-key -i identity.m521`.

#### Command help

```bash
mobi521 --help
mobi521 decrypt --help
mobi521 help decrypt
```

From `target/release`, use `./mobi521 decrypt --help` or `./mobi521 help decrypt`.
In `mobi521 decrypt help`, the word `help` is treated as the input filename.

#### Passphrase-protected identities

```bash
# Generate a protected identity (omit -o to write it to stdout)
mobi521 keygen --passphrase -o new-identity.m521

# Protect an existing identity
mobi521 --passphrase identity.m521 -o identity-protected.m521

# Use the protected identity directly
mobi521 public-key -i identity-protected.m521
mobi521 sign -i identity-protected.m521 document.txt -o document.sig
mobi521 decrypt -i identity-protected.m521 encrypted.m521 -o plaintext.txt
```

The CLI unlocks the identity in memory. On a desktop, it opens a passphrase
dialog. On Linux, the Nix package and builds from `nix develop` use the
Pinentry supplied by the flake. Other builds can find a graphical Pinentry on
`PATH` (`pinentry-gnome3`, `pinentry-qt`, or `pinentry-gtk-2` on Linux,
`pinentry-mac` on macOS). If no dialog is available, the CLI prompts in the
terminal. The `public-key` command writes just the derived public key to stdout,
ready to use with `encrypt -r`.

The protected output must be a new file. Protecting an existing identity
leaves the source file in place. The format uses Argon2id and XChaCha20-Poly1305.
Use a strong passphrase, since someone holding the file can try guesses offline.
Passphrase-protected key generation cannot be combined with QR or PDF export
options, which include the private key in plaintext.

To export both keys as an ordinary identity file, run:

```bash
mobi521 export-keys --identity protected.m521 --output unlocked.m521
```

The CLI prompts for the passphrase and writes the unencrypted private key and
its public key to a new file. Use that file directly with `--identity` and
store it as securely as the private key itself.

For a printable PDF containing both keys, use:

```bash
mobi521 export-keys --identity protected.m521 --pdf
```

This creates `keycard.pdf`. Choose a different destination with `--output keys.pdf`.
PDF export requires a new destination file and includes the private key in plaintext.

**Features:**
- Clipboard integration (Wayland/X11/macOS/Windows)
- QR codes for keys (ASCII terminal + optional PNG export)
- Printable key cards (A4 PDF, bifold design with QR codes)
- Default recipient configuration (`~/.config/mobi521/default-recipient`)
- Stdin/stdout piping support

**📚 See the [User Guide](web/userguide.html) for more CLI and Web UI examples.**

### Default Recipient

When you omit `-r`, the CLI reads a public key from
`$XDG_CONFIG_HOME/mobi521/default-recipient` or, if `XDG_CONFIG_HOME` is unset,
`~/.config/mobi521/default-recipient`. To set your own key as the default, use
an existing plain or passphrase-protected identity.

```bash
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/mobi521"
mkdir -p "$config_dir"

# Use the path to your identity
pubkey=$(mobi521 public-key -i identity.m521) &&
  printf '%s\n' "$pubkey" > "$config_dir/default-recipient"

mobi521 encrypt diary.txt -o diary.txt.m521
```

Use `-r` to select a different recipient.

### Default Identity

Save your identity as `identity.m521` in the same configuration directory as
`default-recipient`. To create the default file from an existing plain identity
and protect it with a passphrase:

```bash
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/mobi521"
mkdir -p "$config_dir"
mobi521 --passphrase /path/to/identity.m521 -o "$config_dir/identity.m521"
```

In a terminal, copy the armored ciphertext and run `mobi521 decrypt`. After
unlocking the identity, the command puts the plaintext on your clipboard. With
piped input, it reads stdin and writes stdout. Use `-i` to override the default
identity.

### API Server

Build the optional API server with the `server` feature. It binds to
`127.0.0.1` by default.

```bash
cargo build --release -p mobi521 --features server

# HTTP
./target/release/mobi521 serve --port 8080

# HTTPS (alternative to the HTTP command above)
./target/release/mobi521 serve --port 8443 --cert cert.pem --key key.pem
```

**Endpoints:**

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |
| POST | `/api/keygen` | Generate keypair |
| POST | `/api/encrypt` | Encrypt UTF-8 text and return ASCII-armored ciphertext |
| POST | `/api/decrypt` | Decrypt ASCII-armored ciphertext and return UTF-8 text |
| POST | `/api/sign` | Sign message |
| POST | `/api/verify` | Verify signature |

**Example:**
```bash
curl -X POST http://localhost:8080/api/keygen
# Replace mobi521... with the publicKey from the keygen response
curl -X POST http://localhost:8080/api/encrypt \
  -H "Content-Type: application/json" \
  -d '{"recipient":"mobi521...", "plaintext":"Hello"}'
```

### WASM API

Use mobi-521 in the browser via WebAssembly. Build with:

```bash
wasm-pack build crates/wasm --target web --out-dir ../../web/pkg
```

**Functions:**

| Function | Parameters | Returns |
|----------|------------|---------|
| `keygen()` | — | `{ publicKey, privateKey }` |
| `encrypt(pubkey, data)` | Bech32m pubkey, `Uint8Array` | ASCII-armored string |
| `decrypt(privkey, data)` | Bech32m privkey, `Uint8Array` of armored or binary ciphertext | `Uint8Array` |
| `encrypt_signed(recipient_pubkey, signer_secret, data)` | Bech32m recipient public key, signer secret key, `Uint8Array` | ASCII-armored string |
| `decrypt_verified(recipient_secret, signer_pubkey, data)` | Bech32m recipient secret key, trusted signer public key, `Uint8Array` of armored or binary ciphertext | `Uint8Array` after signature verification, or throws |
| `sign(privkey, message)` | Bech32m privkey, `Uint8Array` | base64 signature |
| `verify(pubkey, message, sig)` | Bech32m pubkey, `Uint8Array`, base64 signature | `true` or throws |

**Example:**
```javascript
import init, { keygen, encrypt, decrypt, encrypt_signed, decrypt_verified, sign, verify } from './pkg/mobi521_wasm.js';

await init();

// Generate keypair
const { publicKey, privateKey } = keygen();

// Encrypt
const plaintext = new TextEncoder().encode("Hello, world!");
const ciphertext = encrypt(publicKey, plaintext);

// Decrypt
const decrypted = decrypt(privateKey, new TextEncoder().encode(ciphertext));
console.log(new TextDecoder().decode(decrypted));

// Sign and encrypt; return plaintext only after verifying the trusted signer
const signer = keygen();
const signedCiphertext = encrypt_signed(publicKey, signer.privateKey, plaintext);
const verified = decrypt_verified(
  privateKey, signer.publicKey, new TextEncoder().encode(signedCiphertext)
);
console.log(new TextDecoder().decode(verified));

// Sign & verify
const message = new TextEncoder().encode("Sign this");
const signature = sign(privateKey, message);
verify(publicKey, message, signature); // true or throws
```

### Python API

Build the native PyO3 bindings from the repository root with `maturin`
installed and a Python virtual environment active.

```bash
cd crates/python
maturin develop --release
```

**Core functions** (low-level, mirrors CLI):

```python
import mobi521

# Generate keypair
kp = mobi521.keygen()
print(kp.public_key)   # mobi5211q...
print(kp.private_key)  # MOBI521-SECRET-KEY1...

# Encrypt/decrypt
ciphertext = mobi521.encrypt(kp.public_key, b"secret message")
plaintext = mobi521.decrypt(kp.private_key, ciphertext)

# Sign/verify
signature = mobi521.sign(kp.private_key, b"document")
mobi521.verify(kp.public_key, b"document", signature)  # True or raises

# ASCII armor
armored = mobi521.armor(ciphertext)
raw = mobi521.dearmor(armored)
```

Run these examples from `crates/python`, which contains the `mobi521_ext` wrapper.

```python
from mobi521_ext import EncryptedPath, decrypt_from, encrypt_to, keygen, open as eopen

kp = keygen()

# Pathlib-style
p = EncryptedPath("diary.m521", pubkey=kp.public_key, privkey=kp.private_key)
p.write_text("Mine hemmeligheder")
print(p.read_text())

# Context managers
with eopen("config.m521", "w", pubkey=kp.public_key) as f:
    f.write("api_key=secret")

with eopen("config.m521", "r", privkey=kp.private_key) as f:
    print(f.read())

# One-liners
encrypt_to("note.m521", "quick encryption", pubkey=kp.public_key)
content = decrypt_from("note.m521", privkey=kp.private_key)
```

The Python wrapper checks its environment variables first. It then reads raw
Bech32m keys from the files below. A nonempty `XDG_CONFIG_HOME` replaces
`~/.config` in these paths.

| Function | Env var | Config file |
|----------|---------|-------------|
| `load_default_pubkey()` | `MOBI521_PUBKEY` | `~/.config/mobi521/default-recipient` |
| `load_default_privkey()` | `MOBI521_PRIVKEY` | `~/.config/mobi521/default-identity` |

## File format

The CLI writes ASCII armor by default. With `encrypt --no-armor`, it writes
the binary format below. `decrypt` accepts both.

```
m521.app/encrypted/v3\n
-> p521 <bech32m-ephemeral-pubkey>\n
<base64(encrypted-file-key)>\n
---\n
<binary STREAM payload>
```

Signed encryption uses `m521.app/signed-encrypted/v1` as the first header line,
with the same key wrapping and STREAM encryption. Its decrypted payload is a
176-byte base64 signature followed by the original plaintext. The signature
covers `mobi-521-signed-encryption-v1\0`, the canonical recipient public key,
a null byte, and the plaintext, using the existing signing domain and algorithm.
Binding the recipient prevents re-encryption to another recipient from retaining
a valid sender signature. Verification requires an externally trusted sender key.

The STREAM payload is:

```
base_nonce (12 bytes)
|| ChaCha20-Poly1305(chunk_0)     # 64 KiB + 16-byte tag
|| ChaCha20-Poly1305(chunk_1)
|| ...
|| ChaCha20-Poly1305(final_chunk) # ≤ 64 KiB + 16-byte tag, final nonce
```

The chunk nonce starts with `base_nonce`. XOR byte 7 with `0x01` for the
final chunk and XOR bytes 8–11 with the big-endian 32-bit chunk index,
starting at zero. Byte indices are zero-based.

## Workspace layout

```
crates/core/   — crypto library (also compiled to WASM)
crates/cli/    — mobi521 binary
crates/wasm/   — wasm-bindgen exports for the browser UI
crates/python/ — PyO3 bindings + pythonic wrapper (mobi521_ext)
web/           — single-page browser UI (keygen / encrypt / decrypt / sign / verify)
```

## Divergences from the age spec

1. **Curve**: P-521 (2^521 - 1, a Mersenne prime) instead of X25519 / Ed25519
2. **KDF**: HKDF-SHA512 instead of HKDF-SHA256
3. **Format**: Header stanza format is age-inspired but not spec-compliant
4. **STREAM**: Chunking matches the age approach (64 KiB, per-chunk AEAD) but nonce derivation differs

## Documentation

- **[User Guide](web/userguide.html)** — CLI and Web UI usage and troubleshooting
- **[Landing Page](web/landing.html)** — Project overview, features, installation methods
- **[Changelog](CHANGELOG.md)** — Version history and breaking changes
- **[Web App](https://159.89.109.4/)** — Try mobi-521 in your browser (runs locally via WebAssembly)

## License

MIT — see [LICENSE](LICENSE) for details.
