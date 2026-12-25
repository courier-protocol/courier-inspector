//! Lines of an untrusted stream with a limit on their length.

use std::io::{self, BufRead, ErrorKind};

pub(crate) enum Line<'a> {
    /// A complete line without its LF.
    Text(&'a [u8]),
    /// A complete line above the limit. Its bytes are gone.
    TooLong,
    /// The stream has no complete line now. The bytes of the cut line stay in the buffer.
    End { rest: &'a [u8], pending: bool },
}

pub(crate) struct Lines<R> {
    input: R,
    max: usize,
    buf: Vec<u8>,
    /// The buffer holds a line that the caller got.
    taken: bool,
    /// The present line is above the limit.
    skipping: bool,
    /// Number of complete lines.
    pub count: u64,
    /// Bytes read.
    pub bytes: u64,
}

impl<R: BufRead> Lines<R> {
    pub fn new(input: R, max: usize) -> Self {
        Lines {
            input,
            max,
            buf: Vec::new(),
            taken: false,
            skipping: false,
            count: 0,
            bytes: 0,
        }
    }

    pub fn next(&mut self) -> io::Result<Line<'_>> {
        if std::mem::take(&mut self.taken) {
            self.buf.clear();
        }
        loop {
            let chunk = match self.input.fill_buf() {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                r => r?,
            };
            if chunk.is_empty() {
                return Ok(Line::End {
                    rest: &self.buf,
                    pending: self.skipping || !self.buf.is_empty(),
                });
            }
            let lf = chunk.iter().position(|b| *b == b'\n');
            let part = &chunk[..lf.unwrap_or(chunk.len())];
            if self.skipping || part.len() > self.max - self.buf.len() {
                self.skipping = true;
                self.buf.clear();
            } else {
                self.buf.extend_from_slice(part);
            }
            let used = part.len() + usize::from(lf.is_some());
            self.input.consume(used);
            self.bytes = self.bytes.saturating_add(used as u64);
            if lf.is_some() {
                self.count += 1;
                if std::mem::take(&mut self.skipping) {
                    return Ok(Line::TooLong);
                }
                self.taken = true;
                return Ok(Line::Text(&self.buf));
            }
        }
    }
}
