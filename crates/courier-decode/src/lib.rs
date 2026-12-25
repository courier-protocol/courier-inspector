//! Decoder of the Courier Inspector. It turns the records of one or more recordings into items:
//! the rows of one timeline. `docs/design.md`, Section 5, describes the layers.
//!
//! Three steps: [`split`] follows the connections and puts messages together, [`know`] collects
//! the facts that connect the items and decrypts with the key log, [`render`] writes the items.
//! The parsers and the cryptography are those of the Courier core.
//!
//! Where this crate states more than the design:
//!
//! - A protected message without plaintext has the flag `nokey`, also without a key log. It has
//!   the flag `error` only if a key log is present and no key verifies it.
//! - The tables of `kid` values start with 128 indexes. At the first message that no table
//!   knows they grow to 4096 indexes, if the key log has at most 64 context sets.
//! - The decoder uses at most 8192 context sets and computes at most 2,097,152 EIDs.
//! - The trees of all items have at most [`MAX_ALL_NODES`] nodes. The filter terms `eid=`,
//!   `device=`, `msg=` and `server=` search the tree, so they miss a message of a sync body
//!   beyond a limit of the trees.
//! - EIDs are compared by their first 6 bytes, the form of Profile L.
//! - The end of a connection without a request of the gateway has two causes: the device or a
//!   loss of the link. A recording does not show which one.
//! - No limit exists for the run time. A crafted file at the limits of the reader needed 144 s
//!   and 1.9 GB of memory in a release build on a busy computer.
//!
//! The input is untrusted. The bytes of the key log, a content key and a claim code never enter
//! an item.
#![forbid(unsafe_code)]

mod filter;
mod keys;
mod know;
mod message;
mod render;
mod shape;
mod split;
mod text;

pub use filter::Filter;
pub use shape::check_shape;
pub use text::{escape, utc};

use courier_capture::keylog::Entry;
use courier_capture::{Clock, Header, Record, Recording, Role};
use know::Know;
use render::{render, Tally};
use serde_json::{json, Value};
use split::{Raw, Splitter};

/// Version of the JSON output.
pub const VERSION: u32 = 1;
/// Longest summary of an item in characters.
pub const MAX_SUMMARY: usize = 200;
/// Most levels and nodes of the tree of an item.
pub const MAX_DEPTH: usize = 6;
pub const MAX_NODES: usize = 2000;
/// Most nodes of all items of [`decode`]. Later items have a tree without details.
pub const MAX_ALL_NODES: usize = 4_000_000;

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
    /// Identifiers of the first items with the flag `error`, at most 20.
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

/// Decodes complete recordings. Fails only if the clocks of the inputs differ.
pub fn decode(inputs: Vec<Input>, options: Options) -> Result<Decoded, DecodeError> {
    let sim = |i: &Input| i.recording.header.clock == Clock::Sim;
    if inputs.iter().any(sim) && !inputs.iter().all(sim) {
        return Err(DecodeError::Clocks);
    }
    let mut know = Know::new(inputs.len());
    know.keys.add(options.keys);
    let mut sources = Vec::new();
    let mut raws: Vec<Raw> = Vec::new();
    for (src, input) in inputs.into_iter().enumerate() {
        let r = input.recording;
        let mut split = Splitter::new(src, &r.header);
        let count = r.records.len();
        let first = raws.len();
        let mut last = 1;
        for (line, record) in r.records {
            raws.extend(split.push(line, record));
            last = line;
        }
        let t = raws[first..].iter().map(|r| r.t_ms).max();
        let t = t.unwrap_or(match r.header.clock {
            Clock::Unix { start_ms } => start_ms,
            Clock::Sim => 0,
        });
        let mut note = |text: &str| raws.push(split.note(last, t, text.into()));
        if r.cut {
            note("the last line of the file is cut");
        }
        if r.truncated {
            note("the file is above the limits of the reader, the rest is missing");
        } else if !r.closed {
            note("the file ends without an end record");
        }
        if r.bad_lines > 0 {
            note(&format!(
                "{} in the file",
                text::count(r.bad_lines as usize, "bad line")
            ));
        }
        if src == 0 && know.keys.truncated {
            let sets = keys::MAX_SETS;
            note(&format!(
                "the key log has more than {sets} context sets, the rest is not used"
            ));
        }
        let parts = split.parts.drain(..);
        know.message_of
            .extend(parts.map(|(frame, message)| ((src, frame), message)));
        know.ids[src] = vec![0; raws.len() - first];
        sources.push(Source {
            name: escape(&input.name),
            records: count,
            header: r.header,
            closed: r.closed,
            cut: r.cut,
            truncated: r.truncated,
            bad_lines: r.bad_lines,
        });
    }
    // The sort is stable: items of the same time keep the order of the files and lines.
    raws.sort_by_key(|r| r.t_ms);
    for (id, r) in raws.iter().enumerate() {
        know.ids[r.src][r.seq] = id;
    }
    for (id, r) in raws.iter().enumerate() {
        know.learn(r, id);
    }
    for (id, r) in raws.iter().enumerate() {
        know.learn_responses(r, id);
    }
    know.keys.complete_eids();

    let mut tally = Tally::default();
    let (first, last) = (raws.first(), raws.last());
    let times = (first.map_or(0, |r| r.t_ms), last.map_or(0, |r| r.t_ms));
    let mut nodes = 0;
    let mut items = Vec::with_capacity(raws.len());
    for (id, raw) in raws.into_iter().enumerate() {
        let mut item = render(&know, &mut tally, &raw, id);
        nodes += item.tree.limit();
        if nodes > MAX_ALL_NODES {
            item.tree = Node::new(item.kind).value("no details: the recordings are too large");
        }
        items.push(item);
    }
    let summary = Summary {
        t_first_ms: times.0,
        t_last_ms: times.1,
        ..tally.summary(know.keys.sets.len())
    };
    Ok(Decoded {
        sources,
        summary,
        items,
    })
}

/// Decoder of one growing file, for `follow`. An item can refer only to earlier items. The
/// decoder keeps the messages of the file in memory.
pub struct Stream {
    split: Splitter,
    know: Know,
    tally: Tally,
}

impl Stream {
    pub fn new(_name: &str, header: &Header) -> Stream {
        Stream {
            split: Splitter::new(0, header),
            know: Know::new(1),
            tally: Tally::default(),
        }
    }
    /// Adds keys for the records that follow. Known keys have no effect.
    pub fn add_keys(&mut self, keys: Vec<Entry>) {
        self.know.keys.add(keys);
    }
    /// Items of this record: the record itself and, for a last segment, the message.
    pub fn push(&mut self, line: u64, record: Record) -> Vec<Item> {
        let raws = self.split.push(line, record);
        let parts = self.split.parts.drain(..);
        let know = &mut self.know;
        know.message_of
            .extend(parts.map(|(frame, message)| ((0, frame), message)));
        know.ids[0].extend(raws.iter().map(|r| r.seq));
        raws.iter().for_each(|r| know.learn(r, r.seq));
        raws.iter().for_each(|r| know.learn_responses(r, r.seq));
        know.keys.complete_eids();
        let mut items = Vec::new();
        for r in &raws {
            let mut item = render(know, &mut self.tally, r, r.seq);
            item.tree.limit();
            items.push(item);
        }
        items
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

    /// The columns of `list`, with the time in seconds after `t0_ms`.
    pub fn row(&self, t0_ms: u64) -> String {
        let ms = self.t_ms.saturating_sub(t0_ms);
        self.row_at(&format!("{}.{:03}", ms / 1000, ms % 1000))
    }

    /// The columns of `list` with this text as the time.
    pub fn row_at(&self, time: &str) -> String {
        let text = |v: Option<u64>| v.map_or("-".into(), |v| v.to_string());
        let dir = match self.dir {
            Some(Dir::Up) => "up",
            Some(Dir::Down) => "down",
            None => "-",
        };
        format!(
            "{:>6} {:>9} {:>4} {:>4} {:5} {:15} {:>5}  {}",
            self.id,
            time,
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
        let f = &self.summary;
        let plural = text::count;
        let time = |ms: u64| match self.sources.first().map(|s| s.header.clock) {
            Some(Clock::Unix { .. }) => utc(ms),
            _ => text::seconds(ms),
        };
        let clock = match self.sources.first().map(|s| s.header.clock) {
            Some(Clock::Unix { .. }) => "unix",
            _ => "sim",
        };
        out += &format!(
            "clock      {clock}, {} to {}\nkeys       {}\n",
            time(f.t_first_ms),
            time(f.t_last_ms),
            plural(f.keys, "context set")
        );
        let mut label = "servers";
        for s in &f.servers {
            out += &format!(
                "{label:<10} {}  consent {}, {}, {} failed\n",
                s.name,
                s.consent,
                plural(s.syncs as usize, "sync request"),
                s.failed
            );
            label = "";
        }
        label = "devices";
        for d in &f.devices_with_keys {
            out += &format!(
                "{label:<10} kid_I {}, {}, {}\n",
                d.kid_i,
                plural(d.eids as usize, "EID"),
                count_addresses(d.addresses)
            );
            label = "";
        }
        out += &format!(
            "{label:<10} {} without a known device\n",
            plural(f.eids_without_keys as usize, "EID")
        );
        out += &format!(
            "sessions   {}, {}\n",
            plural(f.connections as usize, "connection"),
            plural(f.failed_attempts as usize, "failed attempt")
        );
        out += &format!(
            "messages   {} from devices, {} to devices; {} decrypted, {} encrypted without a key, \
             {} not protected\n",
            f.messages_up,
            f.messages_down,
            f.messages_decrypted,
            f.messages_nokey,
            f.messages_plain
        );
        if f.keys == 0 && f.messages_nokey > 0 {
            out += "           The content of protected messages is encrypted. Only a key log opens it.\n";
        }
        let problems = self.items.iter().filter(|i| i.flags.contains(&"error"));
        out += &format!("problems   {}\n", problems.count());
        for p in f.problems.iter().filter_map(|p| self.items.get(*p)) {
            let conn = p
                .conn
                .map_or(String::new(), |c| format!("connection {c}: "));
            out += &format!("  #{}  {conn}{}\n", p.id, p.summary);
        }
        out
    }
}

fn count_addresses(n: u64) -> String {
    format!("{n} address{}", if n == 1 { "" } else { "es" })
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
