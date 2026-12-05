use mobi521_core::keys::{decode_secret_key, encode_public_key, encode_secret_key, KeyPair};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process,
};
use arboard::Clipboard;
use zeroize::Zeroizing;

mod protected_identity;
mod streaming;
mod qr;
mod pdf;
#[cfg(feature = "server")]
mod server;

#[derive(Parser)]
#[command(
    name = "mobi521",
    about = "P-521 ECC encryption (ECDH + ChaCha20-Poly1305)",
    version = concat!(env!("CARGO_PKG_VERSION"), "  -  by textdave.com 26-12-05"),
    args_conflicts_with_subcommands = true,
    help_template = "{name} {version}\n{about}\n\n{usage-heading} {usage}\n\n{all-args}"
)]
struct Cli {
    /// Protect an existing identity file with a passphrase
    #[arg(long, value_name = "IDENTITY", requires = "output")]
    passphrase: Option<PathBuf>,

    /// Write the protected identity to a new file
    #[arg(short, long, value_name = "FILE", requires = "passphrase")]
    output: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new P-521 key pair and print both keys
    Keygen {
        /// Write the identity (private key) to this file instead of stdout
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Protect the new identity with a passphrase
        #[arg(long, conflicts_with_all = ["qr", "card_pdf"])]
        passphrase: bool,

        /// Display QR codes as ASCII art in the terminal
        #[arg(long)]
        qr: bool,

        /// Save QR codes as PNG images. Creates {PREFIX}_public.png and {PREFIX}_secret.png
        #[arg(long, value_name = "PREFIX", requires = "qr")]
        qr_png: Option<String>,

        /// Generate a printable key card PDF (A4 portrait with bifold cards)
        #[arg(long, value_name = "FILE")]
        card_pdf: Option<PathBuf>,

        /// Generate only a single card instead of two (use with --card-pdf)
        #[arg(long, requires = "card_pdf")]
        single_card: bool,

        /// Generate two cards with different keypairs (use with --card-pdf)
        #[arg(long, requires = "card_pdf", conflicts_with = "single_card")]
        dual_keys: bool,
    },

    /// Encrypt a file, stdin, or the clipboard for a recipient
    ///
    /// Run `mobi521 encrypt` without arguments in a terminal to encrypt the
    /// clipboard in place using the default recipient. If the clipboard is
    /// unavailable, input and output fall back to stdin and stdout. Piped
    /// input uses stdin and stdout.
    Encrypt {
        /// Recipient's public key (mobi521...). If omitted, uses the key in
        /// ~/.config/mobi521/default-recipient (or $XDG_CONFIG_HOME/mobi521/default-recipient).
        #[arg(short = 'r', long, value_name = "PUBKEY")]
        recipient: Option<String>,

        /// Sign before encryption using an identity file or raw private key
        #[arg(long, value_name = "IDENTITY")]
        sign: Option<String>,

        /// Write ciphertext to FILE
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Output raw binary instead of ASCII-armored text
        #[arg(long)]
        no_armor: bool,

        /// Encrypt a string directly
        #[arg(short = 'm', long, value_name = "TEXT", conflicts_with = "input")]
        message: Option<String>,

        /// Input file
        #[arg(value_name = "FILE")]
        input: Option<PathBuf>,
    },

    /// Decrypt a file, stdin, or the clipboard using an identity (private key)
    ///
    /// Run `mobi521 decrypt` in a terminal to decrypt the clipboard in place
    /// using the default identity. Piped input uses stdin and stdout.
    Decrypt {
        /// Identity file or raw private key. Defaults to identity.m521 in
        /// $XDG_CONFIG_HOME/mobi521 (or ~/.config/mobi521).
        #[arg(short = 'i', long, value_name = "IDENTITY")]
        identity: Option<String>,

        /// Require signed ciphertext and verify against this trusted sender public key
        #[arg(long, value_name = "PUBKEY")]
        verify: Option<String>,

        /// Write plaintext to FILE
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Input file
        #[arg(value_name = "FILE")]
        input: Option<PathBuf>,
    },

    /// Sign a file or stdin with an identity (private key)
    Sign {
        /// Identity file (plain or passphrase-protected) or raw private key string
        #[arg(short = 'i', long, value_name = "IDENTITY")]
        identity: String,

        /// Write the base64 signature to FILE (default: stdout)
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Input file to sign (default: stdin)
        #[arg(value_name = "FILE")]
        input: Option<PathBuf>,
    },

    /// Verify a signature against a file or stdin
    Verify {
        /// Signer's public key (mobi521...)
        #[arg(short = 'p', long, value_name = "PUBKEY")]
        pubkey: String,

        /// Base64 signature string or path to a signature file
        #[arg(short = 's', long, value_name = "SIGNATURE")]
        signature: String,

        /// Input file that was signed (default: stdin)
        #[arg(value_name = "FILE")]
        input: Option<PathBuf>,
    },

    /// Print the public key for an identity
    PublicKey {
        /// Identity file (plain or passphrase-protected) or raw private key string
        #[arg(short = 'i', long, value_name = "IDENTITY")]
        identity: String,
    },

    /// Export both keys to a new unencrypted identity file or PDF
    ExportKeys {
        /// Identity file (plain or passphrase-protected)
        #[arg(short = 'i', long, value_name = "IDENTITY")]
        identity: PathBuf,

        /// Destination file (defaults to keycard.pdf with --pdf)
        #[arg(short = 'o', long, value_name = "FILE", required_unless_present = "pdf")]
        output: Option<PathBuf>,

        /// Export a printable PDF containing both unencrypted keys
        #[arg(long)]
        pdf: bool,
    },

    /// Export a printable key card PDF from an existing identity
    ExportPdf {
        /// Identity file or raw private key string
        #[arg(short = 'i', long, value_name = "IDENTITY")]
        identity: String,

        /// Output PDF file path
        #[arg(short = 'o', long, value_name = "FILE", default_value = "keycard.pdf")]
        output: PathBuf,

        /// Generate only a single card instead of two
        #[arg(long)]
        single_card: bool,

        /// Generate two cards with different keypairs (generates a second random keypair)
        #[arg(long, conflicts_with = "single_card")]
        dual_keys: bool,
    },

    /// Start an HTTP API server
    #[cfg(feature = "server")]
    Serve {
        /// Port to listen on
        #[arg(short, long, default_value = "8080")]
        port: u16,

        /// Address to bind to
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,

        /// TLS certificate file (PEM format) - enables HTTPS
        #[arg(long, value_name = "FILE", requires = "key")]
        cert: Option<PathBuf>,

        /// TLS private key file (PEM format)
        #[arg(long, value_name = "FILE", requires = "cert")]
        key: Option<PathBuf>,
    },

    /// Generate shell completion scripts
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {}", e);
        process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    if let (Some(input), Some(output)) = (cli.passphrase, cli.output) {
        let contents = Zeroizing::new(fs::read_to_string(&input)?);
        if protected_identity::is_protected(&contents) {
            return Err("identity file is already passphrase protected".into());
        }
        let key = identity_key(&contents).ok_or("no key found in identity file")?;
        decode_secret_key(key)?;
        let protected = protected_identity::protect(&contents)?;
        protected_identity::write_new(&output, &protected)?;
        return Ok(());
    }
    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            Cli::command().print_help()?;
            return Ok(());
        }
    };

    match command {
        Command::Keygen {
            output,
            passphrase,
            qr,
            qr_png,
            card_pdf,
            single_card,
            dual_keys,
        } => {
            let kp = KeyPair::generate();
            let pub_str = encode_public_key(&kp.public);
            let sec_str = Zeroizing::new(encode_secret_key(&kp.secret));

            let content = format_identity(&pub_str, &sec_str);

            if passphrase {
                let protected = protected_identity::protect(&content)?;
                if let Some(path) = output {
                    protected_identity::write_new(&path, &protected)?;
                    eprintln!("Identity written to: {}", path.display());
                } else {
                    io::stdout().write_all(protected.as_bytes())?;
                }
                eprintln!("Public key:  {}", pub_str);
                return Ok(());
            }

            match output {
                Some(path) => {
                    let actual_path = find_available_path(&path);
                    fs::write(&actual_path, content.as_bytes())?;
                    eprintln!("Public key:  {}", pub_str);
                    if actual_path != path {
                        eprintln!("Identity written to: {} (original existed)", actual_path.display());
                    } else {
                        eprintln!("Identity written to: {}", actual_path.display());
                    }
                }
                None => {
                    println!("{}", content.trim());
                }
            }

            // Generate QR codes if requested
            if qr || qr_png.is_some() {
                qr::generate_keygen_qrs(&pub_str, &sec_str, qr, qr_png.as_deref())?;
            }

            // Generate key card PDF if requested
            if let Some(pdf_path) = card_pdf {
                if single_card {
                    // Generate single card
                    pdf::generate_key_card_pdf_single(&pub_str, &sec_str, &pdf_path)?;
                } else if dual_keys {
                    // Generate two cards with different keypairs
                    let kp2 = KeyPair::generate();
                    let pub_str2 = encode_public_key(&kp2.public);
                    let sec_str2 = encode_secret_key(&kp2.secret);

                    // Print second keypair to stderr
                    eprintln!("\nSecond keypair generated:");
                    eprintln!("Public key:  {}", pub_str2);
                    eprintln!("Secret key:  {}", sec_str2);

                    pdf::generate_key_card_pdf_dual(
                        &pub_str, &sec_str,
                        &pub_str2, &sec_str2,
                        &pdf_path
                    )?;
                } else {
                    // Default: two identical cards
                    pdf::generate_key_card_pdf(&pub_str, &sec_str, &pdf_path)?;
                }
            }
        }

        Command::Encrypt {
            recipient,
            sign,
            output,
            no_armor,
            message,
            input,
        } => {
            let pubkey = match recipient {
                Some(r) => r,
                None => default_recipient()?,
            };
            if sign.is_none()
                && message.is_none()
                && (input.is_some() || !io::IsTerminal::is_terminal(&io::stdin()))
            {
                return streaming::encrypt(&pubkey, input.as_deref(), output.as_deref(), no_armor);
            }
            // Determine plaintext source: --message flag, input file, or clipboard/stdin
            let (plaintext, use_clipboard) = if let Some(msg) = message {
                (msg.into_bytes(), false)
            } else {
                // Only use clipboard if no input file AND stdin is a TTY (not piped)
                let use_clip = input.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin());
                (read_input(input)?, use_clip)
            };
            let ciphertext = match sign {
                Some(identity) => mobi521_core::encrypt_signed(
                    &pubkey,
                    &resolve_identity(&identity)?,
                    &plaintext,
                )?,
                None => mobi521_core::encrypt(&pubkey, &plaintext)?,
            };
            if no_armor {
                write_output(output, &ciphertext, use_clipboard)?;
            } else {
                let armored = mobi521_core::armor::armor(&ciphertext);
                write_output(output, armored.as_bytes(), use_clipboard)?;
            }
        }

        Command::Decrypt {
            identity,
            verify,
            output,
            input,
        } => {
            let secret_key = match identity {
                Some(identity) => resolve_identity(&identity)?,
                None => default_identity()?,
            };
            // Only use clipboard if no input file AND stdin is a TTY (not piped)
            let use_clipboard = input.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin());
            if verify.is_none() && !use_clipboard {
                return streaming::decrypt(&secret_key, input.as_deref(), output.as_deref());
            }
            let ciphertext = read_input(input)?;
            let plaintext = match verify {
                Some(pubkey) => {
                    let plaintext = mobi521_core::decrypt_verified(&secret_key, &pubkey, &ciphertext)?;
                    eprintln!("Signature valid.");
                    plaintext
                }
                None => mobi521_core::decrypt(&secret_key, &ciphertext)?,
            };
            write_output(output, &plaintext, use_clipboard)?;
        }

        Command::Sign {
            identity,
            output,
            input,
        } => {
            let secret_key = resolve_identity(&identity)?;
            // Only use clipboard if no input file AND stdin is a TTY (not piped)
            let use_clipboard = input.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin());
            let message = read_input(input)?;
            let sig = mobi521_core::sign(&secret_key, &message)?;
            let to_stdout = output.is_none() && !use_clipboard;
            write_output(output, sig.as_bytes(), use_clipboard)?;
            if to_stdout {
                io::stdout().write_all(b"\n")?;
            }
        }

        Command::Verify {
            pubkey,
            signature,
            input,
        } => {
            let message = read_input(input)?;
            // Accept either a path to a signature file or a raw base64 string
            let sig_b64 = resolve_sig(&signature)?;
            match mobi521_core::verify(&pubkey, &message, &sig_b64) {
                Ok(()) => {
                    eprintln!("Signature valid.");
                }
                Err(e) => {
                    eprintln!("Signature INVALID: {}", e);
                    process::exit(1);
                }
            }
        }

        Command::PublicKey { identity } => {
            let secret = decode_secret_key(&resolve_identity(&identity)?)?;
            writeln!(io::stdout(), "{}", encode_public_key(&secret.public_key()))?;
        }

        Command::ExportKeys { identity, output, pdf } => {
            let secret = decode_secret_key(&read_identity_file(&identity)?)?;
            let public_key = encode_public_key(&secret.public_key());
            let private_key = Zeroizing::new(encode_secret_key(&secret));
            if pdf {
                let output = output.unwrap_or_else(|| PathBuf::from("keycard.pdf"));
                pdf::generate_new_key_card_pdf(&public_key, &private_key, &output)?;
            } else {
                let output = output.ok_or("--output is required for identity export")?;
                let content = format_identity(&public_key, &private_key);
                protected_identity::write_new(&output, &content)?;
                eprintln!("Unencrypted identity written to: {}", output.display());
            }
        }

        Command::ExportPdf {
            identity,
            output,
            single_card,
            dual_keys,
        } => {
            // Resolve identity (file path or raw key string)
            let sec_str = resolve_identity(&identity)?;

            // Decode the secret key
            let secret_key = decode_secret_key(&sec_str)?;

            // Derive public key from secret key
            let public_key = secret_key.public_key();

            // Encode both keys as bech32 strings
            let pub_str = encode_public_key(&public_key);
            let sec_str_encoded = encode_secret_key(&secret_key);

            // Generate PDF
            if single_card {
                pdf::generate_key_card_pdf_single(&pub_str, &sec_str_encoded, &output)?;
            } else if dual_keys {
                // Generate second keypair
                let kp2 = KeyPair::generate();
                let pub_str2 = encode_public_key(&kp2.public);
                let sec_str2 = encode_secret_key(&kp2.secret);

                // Print second keypair to stderr
                eprintln!("\nSecond keypair generated:");
                eprintln!("Public key:  {}", pub_str2);
                eprintln!("Secret key:  {}", sec_str2);

                pdf::generate_key_card_pdf_dual(
                    &pub_str, &sec_str_encoded,
                    &pub_str2, &sec_str2,
                    &output
                )?;
            } else {
                // Default: two identical cards
                pdf::generate_key_card_pdf(&pub_str, &sec_str_encoded, &output)?;
            }
        }

        #[cfg(feature = "server")]
        Command::Serve { port, bind, cert, key } => {
            let tls = match (cert, key) {
                (Some(c), Some(k)) => Some((c, k)),
                _ => None,
            };
            tokio::runtime::Runtime::new()?
                .block_on(server::run_server(&bind, port, tls))?;
        }

        Command::Completions { shell } => {
            if shell == Shell::Fish {
                // Use hand-written Fish completions (clap's generated ones don't work)
                print!("{}", FISH_COMPLETIONS);
            } else {
                let mut cmd = Cli::command();
                generate(shell, &mut cmd, "mobi521", &mut io::stdout());
            }
        }
    }

    Ok(())
}

/// Find an available path, adding numeric suffix if file exists.
/// e.g., "key.m521" -> "key_1.m521" -> "key_2.m521" etc.
fn find_available_path(path: &PathBuf) -> PathBuf {
    if !path.exists() {
        return path.clone();
    }

    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let ext = path.extension().and_then(|e| e.to_str());
    let parent = path.parent();

    for i in 1..1000 {
        let new_name = match ext {
            Some(e) => format!("{}_{}.{}", stem, i, e),
            None => format!("{}_{}", stem, i),
        };
        let new_path = match parent {
            Some(p) => p.join(&new_name),
            None => PathBuf::from(&new_name),
        };
        if !new_path.exists() {
            return new_path;
        }
    }

    // Fallback (unlikely): just return original
    path.clone()
}

/// Read all bytes from a file, clipboard, or stdin.
fn read_input(path: Option<PathBuf>) -> io::Result<Vec<u8>> {
    match path {
        Some(p) => fs::read(p),
        None => read_from_clipboard_or_stdin(),
    }
}

/// Write bytes to a file, clipboard (if no input file), or stdout.
/// use_clipboard: true if clipboard should be tried (when no input file was given)
fn write_output(path: Option<PathBuf>, data: &[u8], use_clipboard: bool) -> io::Result<()> {
    match path {
        Some(p) => fs::write(p, data),
        None => {
            if use_clipboard {
                write_to_clipboard_or_stdout(data)
            } else {
                io::stdout().write_all(data)
            }
        }
    }
}

/// Resolve a signature argument: either a path to a signature file or a raw base64 string.
fn resolve_sig(s: &str) -> Result<String, Box<dyn std::error::Error>> {
    let path = PathBuf::from(s);
    if path.exists() {
        let contents = fs::read_to_string(&path)?;
        Ok(contents.trim().to_string())
    } else {
        Ok(s.to_string())
    }
}

fn config_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|p| !p.is_empty()) {
        PathBuf::from(xdg)
    } else {
        let home = std::env::var_os("HOME").ok_or("HOME environment variable not set")?;
        PathBuf::from(home).join(".config")
    };
    Ok(base.join("mobi521"))
}

fn default_recipient() -> Result<String, Box<dyn std::error::Error>> {
    let path = config_dir()?.join("default-recipient");
    if !path.exists() {
        return Err(format!(
            "no --recipient given and no default recipient found\n\
             hint: put your public key in {}",
            path.display()
        )
        .into());
    }
    let contents = fs::read_to_string(&path)?;
    let key = contents.trim().to_string();
    if key.is_empty() {
        return Err(format!("default-recipient file is empty: {}", path.display()).into());
    }
    Ok(key)
}

fn default_identity() -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let path = config_dir()?.join("identity.m521");
    read_identity_file(&path).map_err(|err| {
        if err
            .downcast_ref::<io::Error>()
            .is_some_and(|err| err.kind() == io::ErrorKind::NotFound)
        {
            format!(
                "no --identity given and no default identity found at '{}'",
                path.display()
            )
            .into()
        } else {
            err
        }
    })
}

/// Resolve an identity argument: either a path to a key file or a raw key string.
fn resolve_identity(s: &str) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let path = Path::new(s);
    if path.exists() {
        read_identity_file(path)
    } else {
        // Treat as a raw key string
        Ok(Zeroizing::new(s.to_owned()))
    }
}

fn read_identity_file(path: &Path) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let contents = Zeroizing::new(fs::read_to_string(path)?);
    let contents = if protected_identity::is_protected(&contents) {
        protected_identity::unlock(&contents)?
    } else {
        contents
    };
    identity_key(&contents)
        .map(|key| Zeroizing::new(key.to_owned()))
        .ok_or_else(|| format!("no key found in identity file '{}'", path.display()).into())
}

fn format_identity(public_key: &str, private_key: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "# mobi-521 identity file\n# public key: {public_key}\n{private_key}\n"
    ))
}

fn identity_key(contents: &str) -> Option<&str> {
    contents
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
}

/// Try to read from clipboard using wl-paste (Wayland).
fn try_wl_paste() -> io::Result<Vec<u8>> {
    match process::Command::new("wl-paste").output() {
        Ok(output) if output.status.success() && !output.stdout.is_empty() => {
            eprintln!("reading from clipboard via wl-paste ({} bytes)", output.stdout.len());
            Ok(output.stdout)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Other,
            "wl-paste failed or clipboard empty",
        )),
    }
}

/// Try to read from clipboard, fall back to stdin if clipboard unavailable.
/// If stdin is not a TTY (i.e., data is being piped), read from stdin directly.
fn read_from_clipboard_or_stdin() -> io::Result<Vec<u8>> {
    // If stdin is not a TTY, data is being piped — read from stdin directly
    if !std::io::IsTerminal::is_terminal(&io::stdin()) {
        return read_from_stdin();
    }

    // stdin is a TTY, try clipboard first
    match Clipboard::new() {
        Ok(mut clipboard) => {
            match clipboard.get_text() {
                Ok(text) => {
                    if text.is_empty() {
                        // Try wl-paste on Wayland
                        if std::env::var("WAYLAND_DISPLAY").is_ok() {
                            if let Ok(data) = try_wl_paste() {
                                return Ok(data);
                            }
                        }
                        eprintln!("clipboard is empty, falling back to stdin");
                        read_from_stdin()
                    } else {
                        eprintln!("reading from clipboard ({} bytes)", text.len());
                        Ok(text.into_bytes())
                    }
                }
                Err(_) => {
                    // arboard failed, try wl-paste on Wayland
                    if std::env::var("WAYLAND_DISPLAY").is_ok() {
                        if let Ok(data) = try_wl_paste() {
                            return Ok(data);
                        }
                    }
                    eprintln!("clipboard doesn't contain text (may be image/binary data), falling back to stdin");
                    read_from_stdin()
                }
            }
        }
        Err(_) => {
            // arboard failed to initialize, try wl-paste on Wayland
            if std::env::var("WAYLAND_DISPLAY").is_ok() {
                if let Ok(data) = try_wl_paste() {
                    return Ok(data);
                }
            }
            eprintln!("failed to access clipboard, falling back to stdin");
            read_from_stdin()
        }
    }
}

/// Read from stdin.
fn read_from_stdin() -> io::Result<Vec<u8>> {
    if std::io::IsTerminal::is_terminal(&io::stdin()) {
        eprintln!("reading from stdin — paste input then press Ctrl+D");
    }
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf)?;
    Ok(buf)
}

/// Try to write to clipboard using wl-copy (Wayland).
fn try_wl_copy(data: &[u8]) -> io::Result<()> {
    use std::io::Write;

    let mut child = process::Command::new("wl-copy")
        .stdin(process::Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data)?;
    }

    let status = child.wait()?;
    if status.success() {
        eprintln!("written to clipboard via wl-copy");
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::Other, "wl-copy failed"))
    }
}

/// Try to write to clipboard, fall back to stdout if clipboard unavailable.
fn write_to_clipboard_or_stdout(data: &[u8]) -> io::Result<()> {
    // On Wayland, prefer wl-copy since arboard doesn't work reliably
    if std::env::var("WAYLAND_DISPLAY").is_ok() {
        if try_wl_copy(data).is_ok() {
            return Ok(());
        }
    }

    // Fall back to arboard (for X11, macOS, Windows)
    match Clipboard::new() {
        Ok(mut clipboard) => {
            // Convert bytes to string for clipboard
            match std::str::from_utf8(data) {
                Ok(text) => {
                    match clipboard.set_text(text) {
                        Ok(_) => {
                            eprintln!("written to clipboard");
                            Ok(())
                        }
                        Err(_) => {
                            eprintln!("clipboard write failed, falling back to stdout");
                            io::stdout().write_all(data)
                        }
                    }
                }
                Err(_) => {
                    eprintln!("output is not valid UTF-8, falling back to stdout");
                    io::stdout().write_all(data)
                }
            }
        }
        Err(_) => {
            eprintln!("clipboard unavailable, falling back to stdout");
            io::stdout().write_all(data)
        }
    }
}

/// Hand-written Fish completions (clap_complete's generated ones don't work with Fish 4.x)
const FISH_COMPLETIONS: &str = r#"# mobi521 completions for Fish shell
# Disable file completions by default
complete -c mobi521 -f

# Subcommands
complete -c mobi521 -n "__fish_use_subcommand" -a keygen -d "Generate a new P-521 key pair"
complete -c mobi521 -n "__fish_use_subcommand" -a encrypt -d "Encrypt a file or stdin"
complete -c mobi521 -n "__fish_use_subcommand" -a decrypt -d "Decrypt a file, stdin, or the clipboard"
complete -c mobi521 -n "__fish_use_subcommand" -a sign -d "Sign a file or stdin"
complete -c mobi521 -n "__fish_use_subcommand" -a verify -d "Verify a signature"
complete -c mobi521 -n "__fish_use_subcommand" -a export-keys -d "Export both keys to an unencrypted identity file"
complete -c mobi521 -n "__fish_use_subcommand" -a export-pdf -d "Export printable key card PDF"
complete -c mobi521 -n "__fish_use_subcommand" -a completions -d "Generate shell completions"
complete -c mobi521 -n "__fish_use_subcommand" -a help -d "Print help"
complete -c mobi521 -n "__fish_use_subcommand" -s v -l version -d "Print version"
complete -c mobi521 -n "__fish_use_subcommand" -s h -l help -d "Print help"

# keygen options
complete -c mobi521 -n "__fish_seen_subcommand_from keygen" -s o -l output -rF -d "Write identity to file"
complete -c mobi521 -n "__fish_seen_subcommand_from keygen" -l qr -d "Display QR codes in terminal"
complete -c mobi521 -n "__fish_seen_subcommand_from keygen" -l qr-png -r -d "Save QR codes as PNG"
complete -c mobi521 -n "__fish_seen_subcommand_from keygen" -l card-pdf -rF -d "Generate key card PDF"
complete -c mobi521 -n "__fish_seen_subcommand_from keygen" -l single-card -d "Generate single card"
complete -c mobi521 -n "__fish_seen_subcommand_from keygen" -l dual-keys -d "Generate two keypairs"
complete -c mobi521 -n "__fish_seen_subcommand_from keygen" -s h -l help -d "Print help"

# encrypt options
complete -c mobi521 -n "__fish_seen_subcommand_from encrypt" -s r -l recipient -r -d "Recipient's public key"
complete -c mobi521 -n "__fish_seen_subcommand_from encrypt" -l sign -r -d "Signing identity"
complete -c mobi521 -n "__fish_seen_subcommand_from encrypt" -s o -l output -rF -d "Write ciphertext to file"
complete -c mobi521 -n "__fish_seen_subcommand_from encrypt" -l no-armor -d "Output raw binary"
complete -c mobi521 -n "__fish_seen_subcommand_from encrypt" -s m -l message -r -d "Encrypt string directly"
complete -c mobi521 -n "__fish_seen_subcommand_from encrypt" -s h -l help -d "Print help"
complete -c mobi521 -n "__fish_seen_subcommand_from encrypt" -F -d "Input file"

# decrypt options
complete -c mobi521 -n "__fish_seen_subcommand_from decrypt" -l verify -r -d "Trusted sender public key"
complete -c mobi521 -n "__fish_seen_subcommand_from decrypt" -s i -l identity -rF -d "Identity file or key"
complete -c mobi521 -n "__fish_seen_subcommand_from decrypt" -s o -l output -rF -d "Write plaintext to file"
complete -c mobi521 -n "__fish_seen_subcommand_from decrypt" -s h -l help -d "Print help"
complete -c mobi521 -n "__fish_seen_subcommand_from decrypt" -F -d "Input file"

# sign options
complete -c mobi521 -n "__fish_seen_subcommand_from sign" -s i -l identity -rF -d "Identity file or key"
complete -c mobi521 -n "__fish_seen_subcommand_from sign" -s o -l output -rF -d "Write signature to file"
complete -c mobi521 -n "__fish_seen_subcommand_from sign" -s h -l help -d "Print help"
complete -c mobi521 -n "__fish_seen_subcommand_from sign" -F -d "Input file"

# verify options
complete -c mobi521 -n "__fish_seen_subcommand_from verify" -s p -l pubkey -r -d "Signer's public key"
complete -c mobi521 -n "__fish_seen_subcommand_from verify" -s s -l signature -r -d "Signature string or file"
complete -c mobi521 -n "__fish_seen_subcommand_from verify" -s h -l help -d "Print help"
complete -c mobi521 -n "__fish_seen_subcommand_from verify" -F -d "Input file"

# export-keys options
complete -c mobi521 -n "__fish_seen_subcommand_from export-keys" -l pdf -d "Export a PDF (default keycard.pdf)"
complete -c mobi521 -n "__fish_seen_subcommand_from export-keys" -s i -l identity -rF -d "Identity file"
complete -c mobi521 -n "__fish_seen_subcommand_from export-keys" -s o -l output -rF -d "New unencrypted identity file"
complete -c mobi521 -n "__fish_seen_subcommand_from export-keys" -s h -l help -d "Print help"

# export-pdf options
complete -c mobi521 -n "__fish_seen_subcommand_from export-pdf" -s i -l identity -rF -d "Identity file or key"
complete -c mobi521 -n "__fish_seen_subcommand_from export-pdf" -s o -l output -rF -d "Output PDF path"
complete -c mobi521 -n "__fish_seen_subcommand_from export-pdf" -l single-card -d "Generate single card"
complete -c mobi521 -n "__fish_seen_subcommand_from export-pdf" -l dual-keys -d "Generate two keypairs"
complete -c mobi521 -n "__fish_seen_subcommand_from export-pdf" -s h -l help -d "Print help"

# completions options
complete -c mobi521 -n "__fish_seen_subcommand_from completions" -a "bash zsh fish elvish powershell" -d "Shell type"
complete -c mobi521 -n "__fish_seen_subcommand_from completions" -s h -l help -d "Print help"

# help subcommand
complete -c mobi521 -n "__fish_seen_subcommand_from help" -a "keygen encrypt decrypt sign verify export-keys export-pdf completions" -d "Subcommand"
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    // ========================================================================
    // find_available_path tests
    // ========================================================================

    #[test]
    fn find_available_path_returns_original_if_not_exists() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("nonexistent.txt");

        let result = find_available_path(&path);
        assert_eq!(result, path);
    }

    #[test]
    fn find_available_path_increments_if_exists() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("file.txt");

        // Create the original file
        fs::write(&path, "original").unwrap();

        let result = find_available_path(&path);
        assert_eq!(result, tmp.path().join("file_1.txt"));
    }

    #[test]
    fn find_available_path_increments_multiple_times() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("file.txt");

        // Create file.txt, file_1.txt, file_2.txt
        fs::write(&path, "").unwrap();
        fs::write(tmp.path().join("file_1.txt"), "").unwrap();
        fs::write(tmp.path().join("file_2.txt"), "").unwrap();

        let result = find_available_path(&path);
        assert_eq!(result, tmp.path().join("file_3.txt"));
    }

    #[test]
    fn find_available_path_handles_no_extension() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("myfile");

        fs::write(&path, "").unwrap();

        let result = find_available_path(&path);
        assert_eq!(result, tmp.path().join("myfile_1"));
    }

    #[test]
    fn find_available_path_handles_dotfiles() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(".hidden");

        fs::write(&path, "").unwrap();

        let result = find_available_path(&path);
        // .hidden has no stem, so it becomes "_1" with no extension
        assert!(result.to_string_lossy().contains("_1"));
    }

    // ========================================================================
    // resolve_identity tests
    // ========================================================================

    #[test]
    fn resolve_identity_returns_raw_key_if_not_file() {
        let key = "MOBI521-SECRET-KEY1notafile";
        let result = resolve_identity(key).unwrap();
        assert_eq!(*result, key);
    }

    #[test]
    fn resolve_identity_reads_key_from_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("identity");

        let content = "# comment\n# another comment\nMOBI521-SECRET-KEY1abc123\n";
        fs::write(&path, content).unwrap();

        let result = resolve_identity(path.to_str().unwrap()).unwrap();
        assert_eq!(*result, "MOBI521-SECRET-KEY1abc123");
    }

    #[test]
    fn resolve_identity_skips_comments_and_blank_lines() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("identity");

        let content = "# mobi-521 identity file\n\n# public key: mobi5211xxx\n\nMOBI521-SECRET-KEY1abc\n";
        fs::write(&path, content).unwrap();

        let result = resolve_identity(path.to_str().unwrap()).unwrap();
        assert_eq!(*result, "MOBI521-SECRET-KEY1abc");
    }

    #[test]
    fn resolve_identity_fails_on_empty_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("empty");

        fs::write(&path, "# only comments\n# no key\n").unwrap();

        let result = resolve_identity(path.to_str().unwrap());
        assert!(result.is_err());
    }

    // ========================================================================
    // resolve_sig tests
    // ========================================================================

    #[test]
    fn resolve_sig_returns_raw_string_if_not_file() {
        let sig = "base64signaturestring==";
        let result = resolve_sig(sig).unwrap();
        assert_eq!(result, sig);
    }

    #[test]
    fn resolve_sig_reads_from_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("signature.sig");

        fs::write(&path, "  base64sig==  \n").unwrap();

        let result = resolve_sig(path.to_str().unwrap()).unwrap();
        assert_eq!(result, "base64sig==");
    }

    // ========================================================================
    // default_recipient tests
    // ========================================================================

    #[test]
    fn default_recipient_uses_xdg_config_home() {
        let tmp = TempDir::new().unwrap();
        let config_dir = tmp.path().join("mobi521");
        fs::create_dir_all(&config_dir).unwrap();

        let pubkey = "mobi5211qtest";
        fs::write(config_dir.join("default-recipient"), pubkey).unwrap();

        // Set XDG_CONFIG_HOME temporarily
        std::env::set_var("XDG_CONFIG_HOME", tmp.path());
        let result = default_recipient();
        std::env::remove_var("XDG_CONFIG_HOME");

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), pubkey);
    }

    #[test]
    fn default_recipient_fails_if_file_missing() {
        let tmp = TempDir::new().unwrap();

        std::env::set_var("XDG_CONFIG_HOME", tmp.path());
        let result = default_recipient();
        std::env::remove_var("XDG_CONFIG_HOME");

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("no --recipient given"));
    }

    #[test]
    fn default_recipient_fails_if_file_empty() {
        let tmp = TempDir::new().unwrap();
        let config_dir = tmp.path().join("mobi521");
        fs::create_dir_all(&config_dir).unwrap();

        fs::write(config_dir.join("default-recipient"), "   \n").unwrap();

        std::env::set_var("XDG_CONFIG_HOME", tmp.path());
        let result = default_recipient();
        std::env::remove_var("XDG_CONFIG_HOME");

        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("empty"));
    }
}
