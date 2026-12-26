//! Reader of a recording. The input is untrusted.

use crate::lines::{Line, Lines};
use crate::{
    hex, Bytes, Clock, EndReason, Event, Failure, Header, Record, Request, Response, Role,
    FAILURES, MAX_ADV, MAX_BAD_LINES, MAX_BODY, MAX_FILE, MAX_FRAME, MAX_LINE, MAX_MARK, MAX_NAME,
    MAX_NODE, MAX_NUMBER, MAX_RECORDS, VERSION,
};
use serde_json::{Map, Value};
use std::io::{self, BufRead};

#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    /// The first line is not the header of a recording.
    NoHeader,
    /// The file has another format version.
    Version(u64),
    /// More than [`MAX_BAD_LINES`] bad lines.
    Damaged,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Io(e) => e.fmt(f),
            ReadError::NoHeader => f.write_str("the file is not a Courier recording"),
            ReadError::Version(v) => write!(f, "format version {v} is not supported"),
            ReadError::Damaged => write!(f, "more than {MAX_BAD_LINES} bad lines"),
        }
    }
}

impl std::error::Error for ReadError {}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        ReadError::Io(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    Record(Record),
    /// A line that is not a valid record. The reader skipped it.
    Bad,
    /// No complete line is available now. `pending` is true if bytes of a cut line wait.
    End {
        pending: bool,
    },
}

/// Reads one recording from a stream. It holds one line in memory. It can continue after
/// [`Next::End`] when the file grew.
pub struct Reader<R: BufRead> {
    lines: Lines<R>,
    header: Header,
    bad: u32,
}

impl<R: BufRead> Reader<R> {
    /// Reads the header line.
    pub fn new(input: R) -> Result<Reader<R>, ReadError> {
        let mut lines = Lines::new(input, MAX_LINE);
        let header = match lines.next()? {
            Line::Text(line) => parse_header(line)?,
            _ => return Err(ReadError::NoHeader),
        };
        Ok(Reader {
            lines,
            header,
            bad: 0,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The next record. A record of an unknown kind is skipped without a report.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Next, ReadError> {
        loop {
            let record = match self.lines.next()? {
                Line::Text(line) => parse_record(line),
                Line::TooLong => None,
                Line::End { pending, .. } => return Ok(Next::End { pending }),
            };
            match record {
                Some(Some(r)) => return Ok(Next::Record(r)),
                Some(None) => {}
                None => {
                    self.bad += 1;
                    if self.bad > MAX_BAD_LINES {
                        return Err(ReadError::Damaged);
                    }
                    return Ok(Next::Bad);
                }
            }
        }
    }

    /// Line number of the last result, counted from 1.
    pub fn line(&self) -> u64 {
        self.lines.count
    }
}

/// A complete recording in memory.
#[derive(Clone, Debug)]
pub struct Recording {
    pub header: Header,
    /// Records with their line numbers.
    pub records: Vec<(u64, Record)>,
    /// The last line is incomplete. The reader dropped it.
    pub cut: bool,
    /// The last record is `end`.
    pub closed: bool,
    /// The file is longer than [`MAX_RECORDS`] or [`MAX_FILE`]. The rest is missing.
    pub truncated: bool,
    pub bad_lines: u32,
}

/// Reads all records up to the limits.
pub fn read_all(input: impl BufRead) -> Result<Recording, ReadError> {
    read_up_to(input, MAX_RECORDS, MAX_FILE)
}

fn read_up_to(
    input: impl BufRead,
    max_records: usize,
    max_bytes: u64,
) -> Result<Recording, ReadError> {
    let mut reader = Reader::new(input)?;
    let mut all = Recording {
        header: reader.header().clone(),
        records: Vec::new(),
        cut: false,
        closed: false,
        truncated: false,
        bad_lines: 0,
    };
    loop {
        match reader.next()? {
            // The limit is reached only if one more record exists.
            Next::Record(_)
                if all.records.len() == max_records || reader.lines.bytes > max_bytes =>
            {
                all.truncated = true;
                break;
            }
            Next::Record(r) => all.records.push((reader.line(), r)),
            Next::Bad => all.bad_lines = reader.bad,
            Next::End { pending } => {
                all.cut = pending;
                break;
            }
        }
    }
    all.closed = matches!(
        all.records.last(),
        Some((
            _,
            Record {
                event: Event::End { .. },
                ..
            }
        ))
    );
    Ok(all)
}

/// The fields of one line. A function returns `None` for a missing or malformed field.
struct Fields(Map<String, Value>);

impl Fields {
    fn parse(line: &[u8]) -> Option<Fields> {
        match serde_json::from_slice(line) {
            Ok(Value::Object(m)) => Some(Fields(m)),
            _ => None,
        }
    }
    fn uint(&self, key: &str) -> Option<u64> {
        self.0.get(key)?.as_u64().filter(|n| *n <= MAX_NUMBER)
    }
    fn number<T: TryFrom<u64>>(&self, key: &str) -> Option<T> {
        self.uint(key)?.try_into().ok()
    }
    /// The outer `None` stands for a malformed value, the inner one for an absent field.
    fn optional<T>(&self, key: &str, f: impl FnOnce(&Self) -> Option<T>) -> Option<Option<T>> {
        if self.0.contains_key(key) {
            f(self).map(Some)
        } else {
            Some(None)
        }
    }
    fn truth(&self, key: &str) -> Option<bool> {
        self.0.get(key)?.as_bool()
    }
    fn text(&self, key: &str, max: usize) -> Option<&str> {
        self.0.get(key)?.as_str().filter(|s| s.len() <= max)
    }
    fn array<const N: usize>(&self, key: &str) -> Option<[u8; N]> {
        hex::decode_array(self.text(key, 2 * N)?)
    }
    fn bytes(&self, key: &str, len_key: &str, max: usize) -> Option<Bytes> {
        let data = hex::decode(self.text(key, 2 * max)?)?;
        let len = self.optional(len_key, |f| f.number::<u32>(len_key))?;
        let len = len.map_or(data.len(), |n| n as usize);
        (len >= data.len()).then_some(Bytes { data, len })
    }
}

fn parse_header(line: &[u8]) -> Result<Header, ReadError> {
    let f = Fields::parse(line).ok_or(ReadError::NoHeader)?;
    let version = f.uint("courier-recording").ok_or(ReadError::NoHeader)?;
    if version != u64::from(VERSION) {
        return Err(ReadError::Version(version));
    }
    header_fields(&f).ok_or(ReadError::NoHeader)
}

fn header_fields(f: &Fields) -> Option<Header> {
    Some(Header {
        role: match f.text("role", MAX_NAME)? {
            "gateway" => Role::Gateway,
            "server" => Role::Server,
            _ => return None,
        },
        clock: match f.text("clock", MAX_NAME)? {
            "unix" => Clock::Unix {
                start_ms: f.uint("start_ms")?,
            },
            "sim" => Clock::Sim,
            _ => return None,
        },
        node: f.text("node", MAX_NODE)?.into(),
        tool: f.text("tool", MAX_NODE)?.into(),
        keylog: f
            .optional("keylog", |f| f.truth("keylog"))?
            .unwrap_or(false),
    })
}

/// `None` for a bad line, `Some(None)` for an unknown kind.
fn parse_record(line: &[u8]) -> Option<Option<Record>> {
    let f = Fields::parse(line)?;
    let t = f.uint("t")?;
    let kind = f.text("k", MAX_NAME)?;
    let conn = || f.uint("conn");
    let retry_s = || f.optional("retry_s", |f| f.number("retry_s"));
    let body = || f.bytes("body", "len", MAX_BODY);
    let event = match kind {
        "adv" => Event::Adv {
            addr: f.array("addr")?,
            data: f.bytes("data", "len", MAX_ADV)?,
            rssi: f.optional("rssi", |f| f.0.get("rssi")?.as_i64()?.try_into().ok())?,
            connectable: f.truth("conn")?,
            repeats: f.number("rep")?,
        },
        "connect" => Event::Connect {
            addr: f.array("addr")?,
        },
        "connected" => Event::Connected {
            addr: f.array("addr")?,
            conn: conn()?,
            att_mtu: f.number("mtu")?,
        },
        "connect-failed" => Event::ConnectFailed {
            addr: f.array("addr")?,
        },
        "mtu" => Event::Mtu {
            conn: conn()?,
            att_mtu: f.number("mtu")?,
        },
        "rx" => Event::Rx {
            conn: conn()?,
            frame: f.bytes("data", "len", MAX_FRAME)?,
        },
        "tx" => Event::Tx {
            conn: conn()?,
            frame: f.bytes("data", "len", MAX_FRAME)?,
        },
        "disconnect" => Event::Disconnect { conn: conn()? },
        "disconnected" => Event::Disconnected { conn: conn()? },
        "online" => Event::Online { on: f.truth("on")? },
        "prepare-offline" => Event::PrepareOffline {
            carry_s: f.number("carry_s")?,
        },
        "req" => Event::Request {
            id: f.uint("id")?,
            name: f.text("name", MAX_NAME)?.into(),
            request: match f.text("res", MAX_NAME)? {
                "consent" => Request::Consent,
                "sync" => Request::Sync { body: body()? },
                "blob-map" => Request::BlobMap {
                    blob: f.array("blob")?,
                },
                "blob-data" => Request::BlobData {
                    blob: f.array("blob")?,
                    offset: f.number("offset")?,
                    count: f.number("count")?,
                },
                _ => return None,
            },
        },
        "res" => Event::Response {
            id: f.uint("id")?,
            result: if f.0.contains_key("err") {
                let name = f.text("err", MAX_NAME)?;
                Err(Failure {
                    kind: FAILURES.iter().find(|(_, n)| *n == name)?.0,
                    retry_s: retry_s()?,
                })
            } else {
                Ok(match f.text("ok", MAX_NAME)? {
                    "consent" => Response::Consent { body: body()? },
                    "sync" => Response::Sync { body: body()? },
                    "blob" => Response::Blob {
                        size: f.number::<u32>("size")? as usize,
                    },
                    _ => return None,
                })
            },
        },
        "sync" => Event::Sync {
            source: f.text("src", MAX_NODE)?.into(),
            body: body()?,
            status: f.number("status")?,
            reply: f.optional("reply", |f| f.bytes("reply", "reply_len", MAX_BODY))?,
            retry_s: retry_s()?,
        },
        "mark" => Event::Mark {
            text: f.text("text", MAX_MARK)?.into(),
        },
        "end" => Event::End {
            why: match f.text("why", MAX_NAME)? {
                "closed" => EndReason::Closed,
                "limit" => EndReason::Limit,
                _ => return None,
            },
        },
        _ => return Some(None),
    };
    Some(Some(Record { t, event }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_of_read_all() {
        let mut file =
            br#"{"courier-recording":1,"role":"gateway","clock":"sim","node":"","tool":""}"#
                .to_vec();
        let header = file.len() as u64 + 1;
        for t in 0..4 {
            file.extend(format!("\n{{\"t\":{t},\"k\":\"online\",\"on\":true}}").as_bytes());
        }
        file.push(b'\n');
        let read = |records, bytes| {
            let r = read_up_to(&file[..], records, bytes).unwrap();
            (r.records.len(), r.truncated)
        };
        assert_eq!(read(4, u64::MAX), (4, false));
        assert_eq!(read(3, u64::MAX), (3, true));
        assert_eq!(read(4, file.len() as u64), (4, false));
        assert_eq!(read(4, header + 40), (1, true));
    }
}
