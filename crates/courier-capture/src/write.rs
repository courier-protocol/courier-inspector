//! Writer of a recording.

use crate::{
    hex, Bytes, Clock, EndReason, Event, Header, Record, Request, Response, Role, FAILURES,
    MAX_ADV, MAX_BODY, MAX_FRAME, MAX_MARK, MAX_NAME, MAX_NODE, VERSION,
};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

/// Space that the writer keeps for the `end` record.
const END_ROOM: u64 = 64;

/// Creates a file that did not exist. On Unix only its owner can read it.
pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

/// Writes one recording. It passes each record to the operating system with one call and keeps
/// no record in memory. No function panics.
pub struct Writer {
    /// `None` after the end.
    out: Option<Box<dyn Write + Send>>,
    /// Bytes until the limit.
    left: u64,
    last_t: u64,
}

impl Writer {
    /// Creates the file and writes the header. It refuses an existing path. On Unix the mode is
    /// 0600.
    pub fn create(path: &Path, header: &Header, limit_bytes: u64) -> io::Result<Writer> {
        Writer::start(Box::new(create_private(path)?), header, limit_bytes)
    }

    fn start(mut out: Box<dyn Write + Send>, header: &Header, limit: u64) -> io::Result<Writer> {
        let line = header_line(header);
        out.write_all(line.as_bytes())?;
        Ok(Writer {
            out: Some(out),
            left: limit.saturating_sub(line.len() as u64),
            last_t: 0,
        })
    }

    /// Appends one record. A time before the time of the last record counts as that time.
    ///
    /// At the size limit the writer writes `end` with the reason `limit` and closes. A failed
    /// write closes the writer and is the only error. Calls after the end do nothing.
    pub fn write(&mut self, record: &Record) -> io::Result<()> {
        let Some(out) = &mut self.out else {
            return Ok(());
        };
        self.last_t = self.last_t.max(record.t);
        let mut line = record_line(self.last_t, &record.event);
        let mut last = matches!(record.event, Event::End { .. });
        if !last && line.len() as u64 + END_ROOM > self.left {
            let why = EndReason::Limit;
            line = record_line(self.last_t, &Event::End { why });
            last = true;
        }
        self.left = self.left.saturating_sub(line.len() as u64);
        let result = out.write_all(line.as_bytes());
        if last || result.is_err() {
            self.out = None;
        }
        result
    }

    pub fn is_open(&self) -> bool {
        self.out.is_some()
    }

    /// Writes the `end` record with the time of the last record.
    pub fn close(mut self) -> io::Result<()> {
        self.write(&Record {
            t: self.last_t,
            event: Event::End {
                why: EndReason::Closed,
            },
        })
    }
}

/// JSON string with quotes and escapes.
fn string(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    serde_json::Value::from(&text[..end]).to_string()
}

fn header_line(h: &Header) -> String {
    let (role, keylog) = match h.role {
        Role::Gateway => ("gateway", String::new()),
        Role::Server => ("server", format!(r#","keylog":{}"#, h.keylog)),
    };
    let (clock, start) = match h.clock {
        Clock::Unix { start_ms } => ("unix", start_ms.to_string()),
        Clock::Sim => ("sim", "null".into()),
    };
    format!(
        "{{\"courier-recording\":{VERSION},\"role\":\"{role}\",\"clock\":\"{clock}\",\
         \"start_ms\":{start},\"node\":{},\"tool\":{}{keylog}}}\n",
        string(&h.node, MAX_NODE),
        string(&h.tool, MAX_NODE),
    )
}

/// One line. The keys are fixed text and need no escape.
struct Line(String);

impl Line {
    fn kind(&mut self, kind: &str) -> &mut Self {
        let _ = write!(self.0, r#","k":"{kind}""#);
        self
    }
    /// A number or a truth value.
    fn value(&mut self, key: &str, v: impl std::fmt::Display) -> &mut Self {
        let _ = write!(self.0, r#","{key}":{v}"#);
        self
    }
    fn option(&mut self, key: &str, v: Option<impl std::fmt::Display>) -> &mut Self {
        if let Some(v) = v {
            self.value(key, v);
        }
        self
    }
    fn hex(&mut self, key: &str, v: &[u8]) -> &mut Self {
        let _ = write!(self.0, r#","{key}":""#);
        hex::push(&mut self.0, v);
        self.0.push('"');
        self
    }
    /// Bytes, and their full length if they are cut.
    fn bytes(&mut self, key: &str, len_key: &str, v: &Bytes, max: usize) -> &mut Self {
        let data = &v.data[..v.data.len().min(max)];
        self.hex(key, data);
        if v.len > data.len() {
            self.value(len_key, v.len);
        }
        self
    }
    fn text(&mut self, key: &str, v: &str, max: usize) -> &mut Self {
        self.value(key, string(v, max))
    }
}

fn record_line(t: u64, event: &Event) -> String {
    let mut line = Line(format!(r#"{{"t":{t}"#));
    let l = &mut line;
    match event {
        Event::Adv {
            addr,
            data,
            rssi,
            connectable,
            repeats,
        } => l
            .kind("adv")
            .hex("addr", addr)
            .bytes("data", "len", data, MAX_ADV)
            .option("rssi", *rssi)
            .value("conn", connectable)
            .value("rep", repeats),
        Event::Connect { addr } => l.kind("connect").hex("addr", addr),
        Event::Connected {
            addr,
            conn,
            att_mtu,
        } => l
            .kind("connected")
            .hex("addr", addr)
            .value("conn", conn)
            .value("mtu", att_mtu),
        Event::ConnectFailed { addr } => l.kind("connect-failed").hex("addr", addr),
        Event::Mtu { conn, att_mtu } => l.kind("mtu").value("conn", conn).value("mtu", att_mtu),
        Event::Rx { conn, frame } => l
            .kind("rx")
            .value("conn", conn)
            .bytes("data", "len", frame, MAX_FRAME),
        Event::Tx { conn, frame } => l
            .kind("tx")
            .value("conn", conn)
            .bytes("data", "len", frame, MAX_FRAME),
        Event::Disconnect { conn } => l.kind("disconnect").value("conn", conn),
        Event::Disconnected { conn } => l.kind("disconnected").value("conn", conn),
        Event::Online { on } => l.kind("online").value("on", on),
        Event::PrepareOffline { carry_s } => l.kind("prepare-offline").value("carry_s", carry_s),
        Event::Request { id, name, request } => {
            l.kind("req").value("id", id).text("name", name, MAX_NAME);
            match request {
                Request::Consent => l.text("res", "consent", MAX_NAME),
                Request::Sync { body } => l
                    .text("res", "sync", MAX_NAME)
                    .bytes("body", "len", body, MAX_BODY),
                Request::BlobMap { blob } => l.text("res", "blob-map", MAX_NAME).hex("blob", blob),
                Request::BlobData {
                    blob,
                    offset,
                    count,
                } => l
                    .text("res", "blob-data", MAX_NAME)
                    .hex("blob", blob)
                    .value("offset", offset)
                    .value("count", count),
            }
        }
        Event::Response { id, result } => {
            l.kind("res").value("id", id);
            match result {
                Ok(Response::Consent { body }) => l
                    .text("ok", "consent", MAX_NAME)
                    .bytes("body", "len", body, MAX_BODY),
                Ok(Response::Sync { body }) => l
                    .text("ok", "sync", MAX_NAME)
                    .bytes("body", "len", body, MAX_BODY),
                Ok(Response::Blob { size }) => l.text("ok", "blob", MAX_NAME).value("size", size),
                Err(f) => {
                    let name = FAILURES.iter().find(|(k, _)| *k == f.kind);
                    l.text("err", name.map_or("failed", |(_, n)| n), MAX_NAME)
                        .option("retry_s", f.retry_s)
                }
            }
        }
        Event::Sync {
            source,
            body,
            status,
            reply,
            retry_s,
        } => {
            l.kind("sync")
                .text("src", source, MAX_NODE)
                .bytes("body", "len", body, MAX_BODY)
                .value("status", status);
            if let Some(r) = reply {
                l.bytes("reply", "reply_len", r, MAX_BODY);
            }
            l.option("retry_s", *retry_s)
        }
        Event::Mark { text } => l.kind("mark").text("text", text, MAX_MARK),
        Event::End { why } => l.kind("end").text(
            "why",
            match why {
                EndReason::Closed => "closed",
                EndReason::Limit => "limit",
            },
            MAX_NAME,
        ),
    };
    line.0.push_str("}\n");
    line.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Accepts some write calls, then fails.
    struct Sink {
        calls: Arc<Mutex<Vec<Vec<u8>>>>,
        good: usize,
    }
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let mut calls = self.calls.lock().unwrap();
            if calls.len() == self.good {
                return Err(io::Error::other("disk full"));
            }
            calls.push(b.to_vec());
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn header() -> Header {
        Header {
            role: Role::Gateway,
            clock: Clock::Sim,
            node: "gw".into(),
            tool: "test".into(),
            keylog: false,
        }
    }
    fn online(t: u64) -> Record {
        Record {
            t,
            event: Event::Online { on: true },
        }
    }

    #[test]
    fn one_call_per_record_and_one_error() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let sink = Sink {
            calls: calls.clone(),
            good: 3,
        };
        let mut w = Writer::start(Box::new(sink), &header(), 10_000).unwrap();
        w.write(&online(5)).unwrap();
        // The time does not go back.
        w.write(&online(3)).unwrap();
        assert!(w.is_open());
        assert!(w.write(&online(6)).is_err());
        assert!(!w.is_open());
        w.write(&online(7)).unwrap();
        w.close().unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls.iter().all(|c| c.ends_with(b"}\n")));
        assert_eq!(calls[1], b"{\"t\":5,\"k\":\"online\",\"on\":true}\n");
        assert_eq!(calls[1], calls[2]);
    }

    #[test]
    fn the_end_record_fits_in_its_room() {
        let why = EndReason::Closed;
        assert!(record_line(u64::MAX, &Event::End { why }).len() as u64 <= END_ROOM);
    }
}
