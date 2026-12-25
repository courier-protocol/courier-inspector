//! Key log: the keys of context sets, written by a test server. SECRET. Section 3 of the design.
//!
//! A line lets its holder read and forge all messages of one context set and follow the device
//! by its EIDs. The reader is always present. The writer needs the feature `keylog`.

use crate::hex;
use crate::lines::{Line, Lines};
use std::io::{self, BufRead};

pub(crate) const LABEL: &str = "COURIER_CONTEXT_SET_V1";
const MAX_LINE: usize = 1024;
const MAX_ENTRIES: usize = 65_536;

/// One context set.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// SHA-256(`message_1`) of the handshake.
    pub message_1_hash: [u8; 32],
    /// `C_I` as OSCORE identifier, 1 byte.
    pub c_i: Vec<u8>,
    /// `C_R`, 4 bytes.
    pub c_r: Vec<u8>,
    /// `kid` of the device credential, 1 to 16 bytes.
    pub kid_i: Vec<u8>,
    /// `ContextSet::to_bytes` of the core.
    pub keys: [u8; 56],
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Entry {{ c_r: {}, .. }}", hex::encode(&self.c_r))
    }
}

#[derive(Clone, Debug, Default)]
pub struct KeyLog {
    pub entries: Vec<Entry>,
    /// Lines with the known label and a wrong field, and lines above 1024 bytes.
    pub bad_lines: u32,
    /// The file has more than 65536 entries. The rest is missing.
    pub truncated: bool,
}

/// Reads a key log. A line with an unknown label is ignored.
pub fn read(input: impl BufRead) -> io::Result<KeyLog> {
    let mut lines = Lines::new(input, MAX_LINE);
    let mut log = KeyLog::default();
    loop {
        let (line, last) = match lines.next()? {
            Line::Text(b) => (b, false),
            Line::TooLong => {
                log.bad_lines = log.bad_lines.saturating_add(1);
                continue;
            }
            Line::End { rest, .. } => (rest, true),
        };
        let mut words = line
            .split(u8::is_ascii_whitespace)
            .filter(|w| !w.is_empty());
        if words.next() == Some(LABEL.as_bytes()) {
            match entry(words) {
                Some(_) if log.entries.len() == MAX_ENTRIES => {
                    log.truncated = true;
                    return Ok(log);
                }
                Some(e) => log.entries.push(e),
                None => log.bad_lines = log.bad_lines.saturating_add(1),
            }
        }
        if last {
            return Ok(log);
        }
    }
}

fn entry<'a>(mut words: impl Iterator<Item = &'a [u8]>) -> Option<Entry> {
    let mut field = |min: usize, max: usize| {
        let b = hex::decode(std::str::from_utf8(words.next()?).ok()?)?;
        (min..=max).contains(&b.len()).then_some(b)
    };
    let e = Entry {
        message_1_hash: field(32, 32)?.try_into().ok()?,
        c_i: field(1, 1)?,
        c_r: field(4, 4)?,
        kid_i: field(1, 16)?,
        keys: field(56, 56)?.try_into().ok()?,
    };
    words.next().is_none().then_some(e)
}

/// Writes a key log. Test builds only.
#[cfg(feature = "keylog")]
pub struct KeyLogWriter {
    file: std::fs::File,
}

#[cfg(feature = "keylog")]
impl KeyLogWriter {
    /// Creates the file with the mode 0600 and writes the comment lines. It refuses an existing
    /// path and a symbolic link.
    pub fn create(path: &std::path::Path) -> io::Result<KeyLogWriter> {
        use std::io::Write;
        let mut file = crate::write::create_private(path)?;
        file.write_all(
            b"# Courier key log, version 1. SECRET. Test use only.\n\
              # A line lets its holder read and forge all messages of one context set.\n",
        )?;
        Ok(KeyLogWriter { file })
    }

    /// Appends one line with one call.
    pub fn write(&mut self, e: &Entry) -> io::Result<()> {
        use std::io::Write;
        let fields = [
            &e.message_1_hash[..],
            &e.c_i[..],
            &e.c_r[..],
            &e.kid_i[..],
            &e.keys[..],
        ];
        let mut line = String::from(LABEL);
        for f in fields {
            line.push(' ');
            hex::push(&mut line, f);
        }
        line.push('\n');
        self.file.write_all(line.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(keys: usize) -> String {
        format!(
            "{LABEL} {} 00 01020304 {} {}",
            "aa".repeat(32),
            "bb".repeat(8),
            "cc".repeat(keys)
        )
    }

    #[test]
    fn reader() {
        let good = line(56);
        let short = line(55);
        let text = format!(
            "# comment\n\nOTHER_LABEL 00\n{good}\n{short}\n{good} 00\n{LABEL}\n{}\n{good}",
            "x".repeat(2000)
        );
        let log = read(text.as_bytes()).unwrap();
        assert_eq!((log.entries.len(), log.bad_lines), (2, 4));
        let e = &log.entries[0];
        assert_eq!((&e.c_i[..], &e.c_r[..]), (&[0][..], &[1, 2, 3, 4][..]));
        assert_eq!((e.kid_i.len(), e.keys), (8, [0xcc; 56]));
        assert!(!format!("{log:?}").contains("cc"));
        // A line that the writer did not finish.
        let log = read(&good.as_bytes()[..200]).unwrap();
        assert_eq!((log.entries.len(), log.bad_lines), (0, 1));
        assert_eq!(read(&[0xff; 5000][..]).unwrap().bad_lines, 0);
    }

    #[test]
    fn most_entries() {
        let text = format!("{}\n", line(56)).repeat(MAX_ENTRIES + 1);
        let log = read(text.as_bytes()).unwrap();
        assert_eq!((log.entries.len(), log.truncated), (MAX_ENTRIES, true));
    }
}
