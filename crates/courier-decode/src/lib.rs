//! Decoder of the Courier Inspector. It turns the records of one or more recordings into items:
//! the rows of one timeline.
//!
//! State: skeleton. Each record gives one item without decoded content. `docs/design.md`,
//! Section 5, describes the layers that follow.
#![forbid(unsafe_code)]

mod shape;

pub use shape::check_shape;

use courier_capture::keylog::Entry;
use courier_capture::{Clock, Event, Header, Record, Recording, Request, Response, Role};
use serde_json::{json, Value};

/// Version of the JSON output.
pub const VERSION: u32 = 1;
/// Longest summary of an item in characters.
pub const MAX_SUMMARY: usize = 200;
/// Most levels and nodes of the tree of an item.
pub const MAX_DEPTH: usize = 6;
pub const MAX_NODES: usize = 2000;

pub struct Input {
    /// Name of the file, for the output.
    pub name: String,
    pub recording: Recording,
}

#[derive(Default)]
pub struct Options {
    pub keys: Vec<Entry>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// A file with the clock `unix` and a file with the clock `sim` have no common time.
    Clocks,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("recordings with real and with simulated time cannot be merged")
    }
}
impl std::error::Error for DecodeError {}

/// Facts about one input file.
#[derive(Clone, Debug)]
pub struct Source {
    pub name: String,
    pub header: Header,
    pub records: usize,
    pub closed: bool,
    pub cut: bool,
    pub truncated: bool,
    pub bad_lines: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ServerFacts {
    pub name: String,
    /// `ok`, `failed` or `unknown`.
    pub consent: String,
    pub syncs: u64,
    pub failed: u64,
}

#[derive(Clone, Debug, Default)]
pub struct DeviceFacts {
    pub kid_i: String,
    pub eids: u64,
    pub addresses: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub t_first_ms: u64,
    pub t_last_ms: u64,
    pub keys: usize,
    pub servers: Vec<ServerFacts>,
    pub devices_with_keys: Vec<DeviceFacts>,
    pub eids_without_keys: u64,
    pub connections: u64,
    pub failed_attempts: u64,
    pub messages_up: u64,
    pub messages_down: u64,
    pub messages_decrypted: u64,
    pub messages_nokey: u64,
    pub messages_plain: u64,
    /// Identifiers of the items with the flag `error`, at most 20.
    pub problems: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// From the device.
    Up,
    /// To the device.
    Down,
}

/// One node of the detail tree. The strings are escaped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    pub label: String,
    pub value: Option<String>,
    pub hex: Option<String>,
    pub children: Vec<Node>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub id: usize,
    /// One of [`RELATIONS`].
    pub rel: &'static str,
}

/// One row of the timeline. Section 9.4 of the design describes the fields.
#[derive(Clone, Debug)]
pub struct Item {
    pub id: usize,
    pub src: usize,
    pub line: u64,
    pub t_ms: u64,
    /// One of [`KINDS`].
    pub kind: &'static str,
    pub dir: Option<Dir>,
    pub conn: Option<u64>,
    pub eid: Option<String>,
    pub server: Option<String>,
    pub device: Option<String>,
    pub msg_id: Option<String>,
    pub len: Option<usize>,
    /// Some of [`FLAGS`].
    pub flags: Vec<&'static str>,
    pub summary: String,
    pub links: Vec<Link>,
    pub tree: Node,
}

pub const KINDS: [&str; 17] = [
    "adv",
    "connect",
    "connected",
    "connect-failed",
    "mtu",
    "frame",
    "message",
    "disconnect",
    "disconnected",
    "online",
    "prepare-offline",
    "request",
    "response",
    "sync",
    "mark",
    "end",
    "note",
];
pub const FLAGS: [&str; 7] = [
    "error",
    "decrypted",
    "nokey",
    "plain",
    "incomplete",
    "redacted",
    "cut",
];
pub const RELATIONS: [&str; 6] = [
    "request",
    "response",
    "same-bytes",
    "segment",
    "message",
    "handshake",
];

pub struct Decoded {
    pub sources: Vec<Source>,
    pub summary: Summary,
    pub items: Vec<Item>,
}

/// Makes a string from a file safe for a terminal and a page: characters outside printable
/// ASCII become `\u{..}`.
pub fn escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

/// Time of the clock that all files of a merge share.
fn time(header: &Header, t: u64) -> u64 {
    match header.clock {
        Clock::Unix { start_ms } => start_ms.saturating_add(t),
        Clock::Sim => t,
    }
}

/// Decodes complete recordings. Fails only if the clocks of the inputs differ.
pub fn decode(inputs: Vec<Input>, options: Options) -> Result<Decoded, DecodeError> {
    let sim = |i: &Input| i.recording.header.clock == Clock::Sim;
    if inputs.iter().any(sim) && !inputs.iter().all(sim) {
        return Err(DecodeError::Clocks);
    }
    let mut sources = Vec::new();
    let mut items = Vec::new();
    for (src, input) in inputs.into_iter().enumerate() {
        let r = input.recording;
        for (line, record) in &r.records {
            items.push(item(src, &r.header, *line, record));
        }
        sources.push(Source {
            name: escape(&input.name),
            records: r.records.len(),
            header: r.header,
            closed: r.closed,
            cut: r.cut,
            truncated: r.truncated,
            bad_lines: r.bad_lines,
        });
    }
    // The sort is stable: items of the same time keep the order of the files and lines.
    items.sort_by_key(|i| i.t_ms);
    for (id, item) in items.iter_mut().enumerate() {
        item.id = id;
    }
    let summary = Summary {
        t_first_ms: items.first().map_or(0, |i| i.t_ms),
        t_last_ms: items.last().map_or(0, |i| i.t_ms),
        keys: options.keys.len(),
        ..Summary::default()
    };
    Ok(Decoded {
        sources,
        summary,
        items,
    })
}

/// The item of a record, without decoded content.
fn item(src: usize, header: &Header, line: u64, record: &Record) -> Item {
    use Dir::{Down, Up};
    let mut server = None;
    let (kind, dir, conn, len) = match &record.event {
        Event::Adv { data, .. } => ("adv", Some(Up), None, Some(data.len)),
        Event::Connect { .. } => ("connect", None, None, None),
        Event::Connected { conn, .. } => ("connected", None, Some(*conn), None),
        Event::ConnectFailed { .. } => ("connect-failed", None, None, None),
        Event::Mtu { conn, .. } => ("mtu", None, Some(*conn), None),
        Event::Rx { conn, frame } => ("frame", Some(Up), Some(*conn), Some(frame.len)),
        Event::Tx { conn, frame } => ("frame", Some(Down), Some(*conn), Some(frame.len)),
        Event::Disconnect { conn } => ("disconnect", None, Some(*conn), None),
        Event::Disconnected { conn } => ("disconnected", None, Some(*conn), None),
        Event::Online { .. } => ("online", None, None, None),
        Event::PrepareOffline { .. } => ("prepare-offline", None, None, None),
        Event::Request { name, request, .. } => {
            server = Some(escape(name));
            let len = match request {
                Request::Sync { body } => Some(body.len),
                _ => None,
            };
            ("request", None, None, len)
        }
        Event::Response { result, .. } => {
            let len = match result {
                Ok(Response::Consent { body } | Response::Sync { body }) => Some(body.len),
                Ok(Response::Blob { size }) => Some(*size),
                Err(_) => None,
            };
            ("response", None, None, len)
        }
        Event::Sync { body, .. } => ("sync", None, None, Some(body.len)),
        Event::Mark { .. } => ("mark", None, None, None),
        Event::End { .. } => ("end", None, None, None),
    };
    Item {
        id: 0,
        src,
        line,
        t_ms: time(header, record.t),
        kind,
        dir,
        conn,
        eid: None,
        server,
        device: None,
        msg_id: None,
        len,
        flags: Vec::new(),
        summary: kind.into(),
        links: Vec::new(),
        tree: Node {
            label: kind.into(),
            ..Node::default()
        },
    }
}

/// Decoder of one growing file, for `follow`.
pub struct Stream {
    header: Header,
    next: usize,
    keys: Vec<Entry>,
}

impl Stream {
    pub fn new(_name: &str, header: &Header) -> Stream {
        Stream {
            header: header.clone(),
            next: 0,
            keys: Vec::new(),
        }
    }
    pub fn add_keys(&mut self, keys: Vec<Entry>) {
        self.keys.extend(keys);
    }
    /// Items of this record: the record itself and, for a last segment, the message.
    pub fn push(&mut self, line: u64, record: Record) -> Vec<Item> {
        let mut item = item(0, &self.header, line, &record);
        item.id = self.next;
        self.next += 1;
        vec![item]
    }
}

impl Node {
    pub fn to_json(&self) -> Value {
        let children: Vec<Value> = self.children.iter().map(Node::to_json).collect();
        json!({
            "label": self.label, "value": self.value, "hex": self.hex, "children": children,
        })
    }
}

impl Item {
    pub fn to_json(&self, with_tree: bool) -> Value {
        let links: Vec<Value> = self
            .links
            .iter()
            .map(|l| json!({"id": l.id, "rel": l.rel}))
            .collect();
        let mut v = json!({
            "id": self.id,
            "src": self.src,
            "line": self.line,
            "t_ms": self.t_ms,
            "kind": self.kind,
            "dir": self.dir.map(|d| if d == Dir::Up { "up" } else { "down" }),
            "conn": self.conn,
            "eid": self.eid,
            "server": self.server,
            "device": self.device,
            "msg_id": self.msg_id,
            "len": self.len,
            "flags": self.flags,
            "summary": self.summary,
            "links": links,
        });
        if with_tree {
            v["tree"] = self.tree.to_json();
        }
        v
    }

    /// The columns of `list`.
    pub fn row(&self, t0_ms: u64) -> String {
        let text = |v: Option<u64>| v.map_or("-".into(), |v| v.to_string());
        let dir = match self.dir {
            Some(Dir::Up) => "up",
            Some(Dir::Down) => "down",
            None => "-",
        };
        format!(
            "{:>6} {:>9.3} {:>4} {:>4} {:5} {:15} {:>5}  {}",
            self.id,
            self.t_ms.saturating_sub(t0_ms) as f64 / 1000.0,
            self.src,
            text(self.conn),
            dir,
            self.kind,
            text(self.len.map(|l| l as u64)),
            self.summary
        )
    }
}

impl Decoded {
    /// The complete output of 9.4. The items have their trees.
    pub fn to_json(&self) -> Value {
        let items: Vec<Value> = self.items.iter().map(|i| i.to_json(true)).collect();
        let sources: Vec<Value> = self
            .sources
            .iter()
            .enumerate()
            .map(|(index, s)| s.to_json(index))
            .collect();
        json!({
            "format": "courier-inspect",
            "version": VERSION,
            "sources": sources,
            "summary": self.summary.to_json(),
            "items": items,
        })
    }

    pub fn summary_text(&self) -> String {
        let mut out = String::from("sources\n");
        for (i, s) in self.sources.iter().enumerate() {
            let role = s.role();
            let state = if s.closed { "closed" } else { "not closed" };
            out += &format!(
                "  {i}  {}  {role}  {}  {} records  {state}",
                s.name,
                escape(&s.header.node),
                s.records
            );
            if s.cut {
                out += ", the last line is cut";
            }
            if s.truncated {
                out += ", the file is above the limits of the reader";
            }
            if s.bad_lines > 0 {
                out += &format!(", {} bad lines", s.bad_lines);
            }
            if s.header.keylog {
                out += ", the server wrote a key log";
            }
            out.push('\n');
        }
        out + &format!(
            "items    {}\nkeys     {}\n",
            self.items.len(),
            self.summary.keys
        )
    }
}

impl Source {
    fn role(&self) -> &'static str {
        match self.header.role {
            Role::Gateway => "gateway",
            Role::Server => "server",
        }
    }
    pub fn to_json(&self, index: usize) -> Value {
        let (clock, start_ms) = match self.header.clock {
            Clock::Unix { start_ms } => ("unix", Some(start_ms)),
            Clock::Sim => ("sim", None),
        };
        json!({
            "index": index, "name": self.name, "role": self.role(),
            "node": escape(&self.header.node), "clock": clock, "start_ms": start_ms,
            "records": self.records, "closed": self.closed, "cut": self.cut,
            "truncated": self.truncated, "bad_lines": self.bad_lines,
            "keylog": self.header.keylog,
        })
    }
}

impl Summary {
    pub fn to_json(&self) -> Value {
        let servers: Vec<Value> = self
            .servers
            .iter()
            .map(|s| {
                json!({"name": s.name, "consent": s.consent, "syncs": s.syncs, "failed": s.failed})
            })
            .collect();
        let devices: Vec<Value> = self
            .devices_with_keys
            .iter()
            .map(|d| json!({"kid_i": d.kid_i, "eids": d.eids, "addresses": d.addresses}))
            .collect();
        json!({
            "t_first_ms": self.t_first_ms,
            "t_last_ms": self.t_last_ms,
            "keys": self.keys,
            "servers": servers,
            "devices_with_keys": devices,
            "eids_without_keys": self.eids_without_keys,
            "connections": self.connections,
            "failed_attempts": self.failed_attempts,
            "messages": {
                "up": self.messages_up, "down": self.messages_down,
                "decrypted": self.messages_decrypted, "nokey": self.messages_nokey,
                "plain": self.messages_plain,
            },
            "problems": self.problems,
        })
    }
}

/// Filter expression of Section 6.2. The skeleton knows only substrings of the summary.
pub struct Filter(Vec<String>);

impl std::str::FromStr for Filter {
    type Err = String;
    fn from_str(text: &str) -> Result<Filter, String> {
        let words = text.split_whitespace().map(str::to_ascii_lowercase);
        let words: Vec<String> = words.collect();
        match words
            .iter()
            .find(|w| w.starts_with('-') || w.contains(['=', ':']))
        {
            Some(w) => Err(format!("this version has no filter term {}", escape(w))),
            None => Ok(Filter(words)),
        }
    }
}

impl Filter {
    pub fn matches(&self, item: &Item, _t0_ms: u64) -> bool {
        let summary = item.summary.to_ascii_lowercase();
        self.0.iter().all(|w| summary.contains(w))
    }
}
