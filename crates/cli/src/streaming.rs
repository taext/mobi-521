use std::{
    error::Error,
    fs::{self, File},
    io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write},
    path::Path,
};

use base64ct::{Base64, Encoding};
use mobi521_core::armor::{FOOTER, HEADER};
use tempfile::{tempfile, NamedTempFile};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn source(path: Option<&Path>) -> io::Result<impl BufRead + '_> {
    let reader: Box<dyn Read> = match path {
        Some(path) => Box::new(File::open(path)?),
        None => Box::new(io::stdin().lock()),
    };
    Ok(BufReader::new(reader))
}

pub fn encrypt(key: &str, input: Option<&Path>, output: Option<&Path>, raw: bool) -> Result<()> {
    let total = input.and_then(|path| fs::metadata(path).ok().map(|metadata| metadata.len()));
    let progress = Progress::new(total);
    let input = ProgressReader {
        inner: source(input)?,
        progress: &progress,
    };
    let write = |destination: &mut dyn Write| -> Result<()> {
        let mut destination = BufWriter::new(destination);
        if raw {
            mobi521_core::encrypt_to(key, input, &mut destination)?;
        } else {
            writeln!(destination, "{HEADER}")?;
            let mut armor = ArmorWriter {
                output: &mut destination,
                pending: Vec::with_capacity(48),
            };
            mobi521_core::encrypt_to(key, input, &mut armor)?;
            armor.write_line()?;
            writeln!(destination, "{FOOTER}")?;
        }
        destination.flush()?;
        progress.finish()?;
        Ok(())
    };
    publish(output, write)
}

struct ProgressReader<'a, R> {
    inner: R,
    progress: &'a Progress,
}

struct Progress {
    total: Option<u64>,
    read: std::cell::Cell<u64>,
    last_drawn: std::cell::Cell<std::time::Instant>,
}

impl Progress {
    fn new(total: Option<u64>) -> Self {
        Self {
            total,
            read: std::cell::Cell::new(0),
            last_drawn: std::cell::Cell::new(std::time::Instant::now()),
        }
    }

    fn increment(&self, amount: u64) {
        let current = self.read.get().saturating_add(amount);
        self.read.set(current);
        if self.last_drawn.get().elapsed() >= std::time::Duration::from_millis(100) {
            self.draw(false);
        }
    }

    fn draw(&self, done: bool) {
        let count = self.read.get();
        let message = if let Some(total) = self.total {
            if total == 0 {
                format!("{count} bytes")
            } else {
                let percent = count.saturating_mul(100).checked_div(total).unwrap_or(100).min(100);
                format!("{percent:3}% {count}/{total} bytes")
            }
        } else {
            format!("{count} bytes encrypted")
        };
        eprint!("\r{message}{}", if done { "\n" } else { "" });
        let _ = io::stderr().flush();
        self.last_drawn.set(std::time::Instant::now());
    }

    fn finish(&self) -> io::Result<()> {
        self.draw(true);
        Ok(())
    }
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.progress.increment(count as u64);
        Ok(count)
    }
}

pub fn decrypt(key: &str, input: Option<&Path>, output: Option<&Path>) -> Result<()> {
    let mut input = source(input)?;
    // Read up to the marker length even on pipes that return short reads.
    let mut prefix = Vec::new();
    (&mut input)
        .take(HEADER.len() as u64)
        .read_to_end(&mut prefix)?;
    let armored = prefix == HEADER.as_bytes();
    let input = prefix.as_slice().chain(input);
    let decode = |destination: &mut dyn Write| -> Result<()> {
        if armored {
            let mut armor = ArmorReader::new(input)?;
            mobi521_core::decrypt_from(key, BufReader::new(&mut armor), destination)?;
        } else {
            mobi521_core::decrypt_from(key, input, destination)?;
        }
        Ok(())
    };
    if output.is_some() {
        publish(output, decode)
    } else {
        let mut staged = tempfile()?;
        decode(&mut staged)?;
        staged.rewind()?;
        let mut stdout = io::stdout().lock();
        io::copy(&mut staged, &mut stdout)?;
        stdout.flush()?;
        Ok(())
    }
}

// Use a sibling temporary file so success can replace a regular destination
// atomically, including when input and output name the same file.
fn publish(path: Option<&Path>, write: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
    let Some(path) = path else {
        return write(&mut io::stdout().lock());
    };
    let resolved;
    let path = if path.is_symlink() {
        resolved = fs::canonicalize(path)?;
        &resolved
    } else {
        path
    };
    let metadata = match fs::metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if metadata.is_some_and(|metadata| !metadata.is_file()) {
        let mut staged = tempfile()?;
        write(&mut staged)?;
        staged.rewind()?;
        io::copy(&mut staged, &mut File::create(path)?)?;
        return Ok(());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = NamedTempFile::new_in(parent)?;
    write(staged.as_file_mut())?;
    staged.persist(path)?;
    Ok(())
}

struct ArmorWriter<W> {
    output: W,
    pending: Vec<u8>,
}

impl<W: Write> ArmorWriter<W> {
    fn write_line(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            let mut line = [0; 65];
            let length = Base64::encode(&self.pending, &mut line[..64])
                .map_err(|_| invalid_armor("could not encode base64 line"))?
                .len();
            line[length] = b'\n';
            self.output.write_all(&line[..=length])?;
            self.pending.clear();
        }
        Ok(())
    }
}

impl<W: Write> Write for ArmorWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let count = data.len().min(48 - self.pending.len());
        self.pending.extend_from_slice(&data[..count]);
        if self.pending.len() == 48 {
            self.write_line()?;
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

struct ArmorReader<R> {
    input: R,
    decoded: [u8; 3],
    pending: std::ops::Range<usize>,
    line_has_data: bool,
    trailing_space: bool,
    padded: bool,
    done: bool,
}

impl<R: BufRead> ArmorReader<R> {
    fn new(input: R) -> io::Result<Self> {
        let mut reader = Self {
            input,
            decoded: [0; 3],
            pending: 0..0,
            line_has_data: false,
            trailing_space: false,
            padded: false,
            done: false,
        };
        reader.marker(HEADER.as_bytes(), false)?;
        Ok(reader)
    }

    fn next_char(&mut self) -> io::Result<Option<char>> {
        let first = loop {
            match self.input.fill_buf() {
                Ok(bytes) => break bytes.first().copied(),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        };
        let Some(first) = first else {
            return Ok(None);
        };
        self.input.consume(1);
        if first.is_ascii() {
            return Ok(Some(char::from(first)));
        }
        let length = match first {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return Err(invalid_armor("invalid UTF-8")),
        };
        let mut bytes = [first, 0, 0, 0];
        self.input.read_exact(&mut bytes[1..length])?;
        let text =
            std::str::from_utf8(&bytes[..length]).map_err(|_| invalid_armor("invalid UTF-8"))?;
        Ok(text.chars().next())
    }

    fn marker(&mut self, marker: &[u8], allow_eof: bool) -> io::Result<()> {
        for &byte in marker {
            if self.next_char()? != Some(char::from(byte)) {
                return Err(invalid_armor("invalid marker"));
            }
        }
        loop {
            match self.next_char()? {
                Some('\n') => return Ok(()),
                Some(ch) if ch.is_whitespace() => {}
                None if allow_eof => return Ok(()),
                _ => return Err(invalid_armor("invalid marker line")),
            }
        }
    }

    fn next_symbol(&mut self) -> io::Result<Option<u8>> {
        loop {
            match self.next_char()? {
                Some('\n') => {
                    self.line_has_data = false;
                    self.trailing_space = false;
                }
                Some(ch) if ch.is_whitespace() => self.trailing_space = self.line_has_data,
                Some('-') if !self.line_has_data => {
                    self.marker(&FOOTER.as_bytes()[1..], true)?;
                    // The slice API ignores text after the footer but requires UTF-8.
                    while self.next_char()?.is_some() {}
                    return Ok(None);
                }
                Some(ch) if ch.is_ascii() && !self.trailing_space && !self.padded => {
                    self.line_has_data = true;
                    return Ok(Some(ch as u8));
                }
                Some(_) => return Err(invalid_armor("invalid base64 body")),
                None => return Err(invalid_armor("missing footer")),
            }
        }
    }

    fn decode_group(&mut self) -> io::Result<()> {
        let mut group = [0; 4];
        for (index, symbol) in group.iter_mut().enumerate() {
            match self.next_symbol()? {
                Some(byte) => *symbol = byte,
                None if index == 0 => {
                    self.done = true;
                    return Ok(());
                }
                None => return Err(invalid_armor("incomplete base64 group")),
            }
        }
        let length = Base64::decode(&group, &mut self.decoded)
            .map_err(|_| invalid_armor("invalid base64 group"))?
            .len();
        self.padded = length < 3;
        self.pending = 0..length;
        Ok(())
    }
}

impl<R: BufRead> Read for ArmorReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let mut written = 0;
        while written < output.len() && !self.done {
            if self.pending.is_empty() {
                self.decode_group()?;
            }
            let count = self.pending.len().min(output.len() - written);
            let end = self.pending.start + count;
            output[written..written + count]
                .copy_from_slice(&self.decoded[self.pending.start..end]);
            self.pending.start = end;
            written += count;
        }
        Ok(written)
    }
}

fn invalid_armor(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("armor: {reason}"))
}
