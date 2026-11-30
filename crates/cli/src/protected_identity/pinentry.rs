use std::{
    env,
    io::Write,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

const CANCELED: &str = "identity passphrase entry canceled";

pub(super) fn prompt() -> Result<Option<Zeroizing<String>>, &'static str> {
    let programs: &[&str] = if cfg!(target_os = "macos") {
        &["pinentry-mac"]
    } else if ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|name| env::var_os(name).is_some_and(|value| !value.is_empty()))
    {
        &["pinentry-gnome3", "pinentry-qt", "pinentry-gtk-2"]
    } else {
        return Ok(None);
    };

    let packaged_program = option_env!("MOBI521_PINENTRY_PROGRAM");
    for program in packaged_program.into_iter().chain(programs.iter().copied()) {
        if let Some(response) = request_passphrase(program) {
            if let Some(passphrase) = parse_response(&response)? {
                return Ok(Some(passphrase));
            }
        }
    }
    Ok(None)
}

fn request_passphrase(program: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut child = Command::new(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let request = b"SETTITLE mobi521\nSETDESC Enter the passphrase for your identity file.\n\
                    SETPROMPT Identity passphrase:\nGETPIN\nBYE\n";
    let written = child.stdin.take().unwrap().write_all(request);
    let output = child.wait_with_output().ok()?;
    let response = Zeroizing::new(output.stdout);
    written.ok()?;
    Some(response)
}

fn parse_response(response: &[u8]) -> Result<Option<Zeroizing<String>>, &'static str> {
    let mut passphrase = Zeroizing::new(Vec::with_capacity(response.len()));
    let mut acknowledged = 0;
    for line in response.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(error) = line.strip_prefix(b"ERR ") {
            let code = error.split(|&byte| byte == b' ').next().unwrap_or_default();
            let code = std::str::from_utf8(code)
                .ok()
                .and_then(|code| code.parse::<u32>().ok());
            // Libgpg-error puts the source above the low 16 bits.
            if matches!(code.map(|code| code & 0xffff), Some(99 | 198)) {
                return Err(CANCELED);
            }
            return Ok(None);
        }
        if line == b"OK" || line.starts_with(b"OK ") {
            acknowledged += 1;
            // The greeting and three setup commands precede GETPIN.
            if acknowledged == 5 {
                return Ok(std::str::from_utf8(&passphrase)
                    .ok()
                    .map(|value| Zeroizing::new(value.to_owned())));
            }
        } else if let Some(data) = line.strip_prefix(b"D ").filter(|_| acknowledged == 4) {
            let mut bytes = data.iter().copied();
            while let Some(byte) = bytes.next() {
                if byte == b'%' {
                    let hex = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
                    let Some((high, low)) =
                        bytes.next().and_then(hex).zip(bytes.next().and_then(hex))
                    else {
                        return Ok(None);
                    };
                    passphrase.push(high * 16 + low);
                } else {
                    passphrase.push(byte);
                }
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_assuan_data_and_preserves_whitespace() {
        let response = "OK greeting\r\nOK\nOK\nOK\nD  blå%25\nS INFO\nD %0A+ \r\nOK\n";
        assert_eq!(
            parse_response(response.as_bytes())
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(" blå%\n+ ")
        );
    }

    #[test]
    fn cancellation_does_not_fall_back_to_the_terminal() {
        let response = b"OK greeting\nOK\nOK\nOK\nERR 83886179 Operation cancelled\nOK\n";
        assert_eq!(parse_response(response).unwrap_err(), CANCELED);
    }
}
