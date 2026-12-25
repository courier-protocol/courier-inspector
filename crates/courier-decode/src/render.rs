//! Third step: a [`Raw`] and the learned facts give an [`Item`].

use crate::keys::short;
use crate::know::{Know, Place};
use crate::message::{describe, Described, State};
use crate::split::{Asked, Extra, Msg, Raw, What};
use crate::text::{addr, count, escape, line, seconds};
use crate::{DeviceFacts, Dir, Item, Link, Node, ServerFacts, Summary};
use courier_capture::{hex, Bytes, EndReason, Event, Failure, Request, Response};
use courier_core::adv;
use courier_core::cbor::{Info, ServerName};
use courier_core::consts::{ENTRY_CLAIM, ENTRY_INFO};
use courier_core::frame::{Frame, NACK_BUSY, NACK_NOT_SERVED};
use courier_core::ids::msg_id;
use courier_core::sync::{Consent, SyncRequest, SyncResponse, UpStatus};
use courier_core::Eid;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_LINKS: usize = 100;
const MAX_SERVERS: usize = 1000;
/// Most identifiers of the list of problems.
const MAX_PROBLEMS: usize = 20;

/// Counts for the summary.
#[derive(Default)]
pub(crate) struct Tally {
    connections: u64,
    failed_attempts: u64,
    servers: BTreeMap<String, ServerFacts>,
    /// EIDs by their first 6 bytes, with the device.
    eids: HashMap<[u8; 6], Option<String>>,
    addresses: BTreeSet<(String, [u8; 6])>,
    messages: HashMap<[u8; 8], (Dir, State)>,
    problems: Vec<usize>,
}

impl Tally {
    fn server(&mut self, name: &str) -> Option<&mut ServerFacts> {
        let name = escape(name);
        if self.servers.len() >= MAX_SERVERS && !self.servers.contains_key(&name) {
            return None;
        }
        Some(
            self.servers
                .entry(name.clone())
                .or_insert_with(|| ServerFacts {
                    name,
                    consent: "unknown".into(),
                    ..ServerFacts::default()
                }),
        )
    }

    pub fn summary(self, keys: usize) -> Summary {
        let mut devices: BTreeMap<String, DeviceFacts> = BTreeMap::new();
        let mut unknown = 0;
        let new = |kid_i: &String| DeviceFacts {
            kid_i: kid_i.clone(),
            ..DeviceFacts::default()
        };
        for d in self.eids.values() {
            match d {
                Some(d) => devices.entry(d.clone()).or_insert_with(|| new(d)).eids += 1,
                None => unknown += 1,
            }
        }
        for (d, _) in &self.addresses {
            devices.entry(d.clone()).or_insert_with(|| new(d)).addresses += 1;
        }
        let number = |f: &dyn Fn(&(Dir, State)) -> bool| {
            self.messages.values().filter(|m| f(m)).count() as u64
        };
        Summary {
            keys,
            servers: self.servers.values().cloned().collect(),
            devices_with_keys: devices.into_values().collect(),
            eids_without_keys: unknown,
            connections: self.connections,
            failed_attempts: self.failed_attempts,
            messages_up: number(&|m| m.0 == Dir::Up),
            messages_down: number(&|m| m.0 == Dir::Down),
            messages_decrypted: number(&|m| m.1 == State::Decrypted),
            messages_nokey: number(&|m| m.1 == State::Hidden),
            messages_plain: number(&|m| m.1 == State::Plain),
            problems: self.problems,
            ..Summary::default()
        }
    }
}

pub(crate) fn render(know: &Know, tally: &mut Tally, raw: &Raw, id: usize) -> Item {
    let mut r = Renderer {
        know,
        tally,
        raw,
        at: Place {
            id,
            src: raw.src,
            t_ms: raw.t_ms,
            ble: matches!(raw.what, What::Message(_)),
        },
        eids: BTreeSet::new(),
        devices: BTreeSet::new(),
        i: Item {
            id,
            src: raw.src,
            line: raw.line,
            t_ms: raw.t_ms,
            kind: "note",
            dir: None,
            conn: None,
            eid: None,
            server: None,
            device: None,
            msg_id: None,
            len: None,
            flags: Vec::new(),
            summary: String::new(),
            links: Vec::new(),
            tree: Node::default(),
        },
    };
    match &raw.what {
        What::Note(text) => {
            r.i.summary = text.clone();
            r.i.tree = Node::new("note").value(text);
        }
        What::Message(m) => r.message(m),
        What::Event(event, extra) => r.event(event, extra),
    }
    r.finish()
}

struct Renderer<'a> {
    know: &'a Know,
    tally: &'a mut Tally,
    raw: &'a Raw,
    at: Place,
    /// EIDs and devices of the item. The item names one if it is the only one.
    eids: BTreeSet<Eid>,
    devices: BTreeSet<String>,
    i: Item,
}

impl Renderer<'_> {
    fn finish(mut self) -> Item {
        let mut i = self.i;
        i.summary = line(&i.summary);
        if i.eid.is_none() && self.eids.len() == 1 {
            i.eid = self.eids.pop_first().map(|e| hex::encode(e.as_slice()));
        }
        if i.device.is_none() && self.devices.len() == 1 {
            i.device = self.devices.pop_first();
        }
        let mut seen = BTreeSet::new();
        i.links
            .retain(|l| l.id != i.id && seen.insert((l.id, l.rel)));
        i.links.truncate(MAX_LINKS);
        if i.flags.contains(&"error") && self.tally.problems.len() < MAX_PROBLEMS {
            self.tally.problems.push(i.id);
        }
        i
    }

    fn flag(&mut self, flag: &'static str) {
        if !self.i.flags.contains(&flag) {
            self.i.flags.push(flag);
        }
    }

    fn link(&mut self, id: Option<usize>, rel: &'static str) {
        self.i.links.extend(id.map(|id| Link { id, rel }));
    }

    /// A node for an EID, with the device if a key gives it.
    fn eid(&mut self, eid: &Eid) -> Node {
        self.eids.insert(*eid);
        let mut n = Node::new("EID").hex(eid.as_slice());
        let mut device = None;
        if let Some((set, counter)) = self.know.find_eid(eid) {
            let kid = hex::encode(&self.know.keys.sets[set].kid_i);
            n = n.value(match counter {
                Some(c) => format!("device {kid}, n {c}"),
                None => format!("device {kid}, EID_hs of its handshake"),
            });
            self.devices.insert(kid.clone());
            device = Some(kid);
        } else if let Some(p) = self.handshake(eid) {
            n = n.value(format!("EID_hs of message_1 in #{}", p.id));
        }
        self.tally.eids.insert(short(eid), device);
        n
    }

    fn handshake(&self, eid: &Eid) -> Option<Place> {
        let hash = self.know.eid_hs.get(&short(eid))?;
        self.know.handshakes.get(hash).copied()
    }

    /// Describes an end-to-end message and adds its facts to the item.
    fn describe(&mut self, bytes: &[u8], dir: Dir) -> Described {
        let mut d = describe(self.know, bytes, dir, self.at);
        self.flag(match d.state {
            State::Plain => "plain",
            State::Decrypted => "decrypted",
            State::Hidden => "nokey",
        });
        if d.error {
            self.flag("error");
        }
        if d.redacted {
            self.flag("redacted");
        }
        self.i.links.append(&mut d.links);
        self.devices.extend(d.device.clone());
        self.tally.messages.insert(msg_id(bytes), (dir, d.state));
        d
    }

    fn message(&mut self, m: &Msg) {
        let know = self.know;
        self.i.kind = "message";
        self.i.dir = Some(m.dir);
        self.i.conn = Some(m.conn);
        for s in &m.segments {
            self.link(know.id(self.raw.src, *s), "segment");
        }
        let mut layer = Node::new("frame layer").with([
            Node::new("entry").value(entry(m.entry, m.owner.as_ref().map(|o| &o.1))),
            Node::new("segments").value(m.segments.len()),
        ]);
        if let Some((eid, name)) = &m.owner {
            self.i.server = Some(escape(name));
            layer.children.push(self.eid(eid));
        }
        if let Some(why) = m.lost {
            self.i.len = Some(m.length);
            self.flag("incomplete");
            self.flag("error");
            let segments = count(m.segments.len(), "segment");
            self.i.summary = format!(
                "incomplete message of {} after {segments}: {why}",
                count(m.length, "byte")
            );
            layer.children.push(Node::new("lost").value(why));
            self.i.tree = Node::new("message").value("incomplete").with([layer]);
            return;
        }
        self.i.len = Some(m.bytes.len());
        let mut nodes = vec![layer];
        match (m.entry, m.dir) {
            (ENTRY_INFO, Dir::Up) => {
                self.flag("plain");
                nodes.push(self.info(m));
            }
            (ENTRY_INFO | ENTRY_CLAIM, _) => {
                self.flag("plain");
                self.i.summary = if m.entry == ENTRY_CLAIM {
                    "claim message, not decoded in version 1".into()
                } else {
                    self.flag("error");
                    "info to the device, not expected".into()
                };
            }
            _ => {
                self.i.msg_id = Some(hex::encode(&msg_id(&m.bytes)));
                let mut d = self.describe(&m.bytes, m.dir);
                self.i.summary = d.summary;
                nodes.append(&mut d.nodes);
            }
        }
        self.i.tree = Node::new("message")
            .value(count(m.bytes.len(), "byte"))
            .hex(&m.bytes)
            .with(nodes);
    }

    fn info(&mut self, m: &Msg) -> Node {
        let info = match Info::decode(&m.bytes) {
            Ok(i) => i,
            Err(e) => {
                self.flag("error");
                self.i.summary = format!("malformed info: {e:?}");
                return Node::new("info").value(format!("malformed: {e:?}"));
            }
        };
        let mut n = Node::new("info");
        let mut names = Vec::new();
        for (i, e) in info.entries.iter().enumerate() {
            names.push(format!(
                "{} EID {}",
                e.name.as_str(),
                hex::encode(e.eid.as_slice())
            ));
            self.tally.server(e.name.as_str());
            let eid = self.eid(&e.eid);
            n.children.push(
                Node::new(&format!("entry {i}"))
                    .value(e.name.as_str())
                    .with([eid]),
            );
        }
        if let [e] = &info.entries[..] {
            self.i.server = Some(e.name.as_str().into());
        }
        self.i.summary = format!("info: {}, limit {}", names.join(", "), info.max_msg);
        n.children.push(Node::new("limit").value(info.max_msg));
        for (on, name) in [(info.blob, "blob"), (info.claim, "claim")] {
            if on {
                self.i.summary += &format!(", {name}");
                n.children.push(Node::new(name).value("supported"));
            }
        }
        if let Some(found) = m.advertised {
            n.children
                .push(Node::new("advertisement").value(match found {
                    Some(i) => format!("names entry {i}"),
                    None => {
                        self.i.summary += ", no entry has the advertised hint and EID";
                        "no entry has the hint and the EID of a recorded advertisement".into()
                    }
                }));
        }
        n
    }

    fn event(&mut self, event: &Event, extra: &Extra) {
        match event {
            Event::Adv {
                addr: a,
                data,
                rssi,
                connectable,
                repeats,
            } => self.adv(a, data, *rssi, *connectable, *repeats),
            Event::Connect { addr: a } => {
                self.simple("connect", format!("address {}", addr(a)));
            }
            Event::Connected {
                addr: a,
                conn,
                att_mtu,
            } => {
                self.tally.connections += 1;
                self.i.conn = Some(*conn);
                self.simple(
                    "connected",
                    format!("address {}, ATT_MTU {att_mtu}", addr(a)),
                );
            }
            Event::ConnectFailed { addr: a } => {
                self.tally.failed_attempts += 1;
                self.flag("error");
                self.simple(
                    "connect-failed",
                    format!("address {}: no connection", addr(a)),
                );
            }
            Event::Mtu { conn, att_mtu } => {
                self.i.conn = Some(*conn);
                self.simple("mtu", format!("ATT_MTU {att_mtu}"));
            }
            Event::Rx { conn, frame } => self.frame(*conn, Dir::Up, frame),
            Event::Tx { conn, frame } => self.frame(*conn, Dir::Down, frame),
            Event::Disconnect { conn } => {
                self.i.conn = Some(*conn);
                self.simple("disconnect", "the gateway ends the connection".into());
            }
            Event::Disconnected { conn } => {
                self.i.conn = Some(*conn);
                let mut text = String::from("connection ended");
                if let Extra::Ended {
                    after_ms,
                    by_gateway,
                } = extra
                {
                    text = if *by_gateway {
                        "ended by the gateway".into()
                    } else {
                        "ended by the device or by a loss of the link".into()
                    };
                    if let Some(ms) = after_ms {
                        text += &format!(", after {}", seconds(*ms));
                    }
                }
                self.simple("disconnected", text);
            }
            Event::Online { on } => {
                let text = if *on { "is online" } else { "is offline" };
                self.simple("online", format!("the gateway {text}"));
            }
            Event::PrepareOffline { carry_s } => {
                let text = format!("the gateway expects to be offline for {carry_s} s");
                self.simple("prepare-offline", text);
            }
            Event::Request { id, name, request } => self.request(*id, name, request),
            Event::Response { id, result } => {
                let asked = match extra {
                    Extra::Asked(a) => Some(a),
                    _ => None,
                };
                self.response(*id, result, asked);
            }
            Event::Sync {
                source,
                body,
                status,
                reply,
                retry_s,
            } => self.sync(source, body, *status, reply.as_ref(), *retry_s),
            Event::Mark { text } => self.simple("mark", text.clone()),
            Event::End { why } => self.simple(
                "end",
                match why {
                    EndReason::Closed => "the writer closed the file".into(),
                    EndReason::Limit => "the file reached its size limit".into(),
                },
            ),
        }
    }

    fn simple(&mut self, kind: &'static str, text: String) {
        self.i.kind = kind;
        self.i.tree = Node::new(kind).value(&text);
        self.i.summary = text;
    }

    fn cut(&mut self, b: &Bytes) -> Node {
        self.flag("cut");
        let text = format!("{} of {} recorded", b.data.len(), count(b.len, "byte"));
        Node::new("cut").value(text)
    }

    fn adv(
        &mut self,
        a: &[u8; 6],
        data: &Bytes,
        rssi: Option<i16>,
        connectable: bool,
        repeats: u32,
    ) {
        self.i.kind = "adv";
        self.i.dir = Some(Dir::Up);
        self.i.len = Some(data.len);
        let mut n = Node::new("advertisement")
            .hex(&data.data)
            .with([Node::new("address").value(addr(a))]);
        if let Some(r) = rssi {
            n.children.push(Node::new("RSSI").value(format!("{r} dBm")));
        }
        n.children
            .push(Node::new("connectable").value(if connectable { "yes" } else { "no" }));
        n.children
            .push(Node::new("equal ones before, not recorded").value(repeats));
        if data.is_cut() {
            let cut = self.cut(data);
            n.children.push(cut);
        }
        let mut text = if let Some((profile, p)) = adv::parse(&data.data) {
            let flags = [
                (p.flags.claim, "CLAIM"),
                (p.flags.blob_wanted, "BLOB_WANTED"),
                (p.flags.data_ready, "DATA_READY"),
            ];
            let flags: Vec<&str> = flags.iter().filter(|f| f.0).map(|f| f.1).collect();
            let flags = if flags.is_empty() {
                "no flag".into()
            } else {
                flags.join(" ")
            };
            let hint = &p.hint[..profile.hint_len()];
            let names = self.know.names.get(&[p.hint[0], p.hint[1], p.hint[2]]);
            let names: Vec<&str> = names
                .into_iter()
                .flatten()
                .filter(|n| p.hint_matches(profile, &n.hint()))
                .map(ServerName::as_str)
                .collect();
            if let [name] = names[..] {
                self.i.server = Some(name.into());
            }
            let known = if names.is_empty() {
                String::new()
            } else {
                format!(" ({})", names.join(", "))
            };
            let hs = self.handshake(&p.eid);
            let eid = self.eid(&p.eid);
            for d in &self.devices {
                self.tally.addresses.insert((d.clone(), *a));
            }
            let device = match &eid.value {
                Some(v) if hs.is_none() => format!(" ({v})"),
                Some(_) => " (EID_hs)".into(),
                None => String::new(),
            };
            let mut hint_node = Node::new("hint").hex(hint);
            if !names.is_empty() {
                hint_node = hint_node.value(names.join(", "));
            }
            n.children.extend([
                Node::new("profile").value(format!("{profile:?}")),
                Node::new("flags")
                    .value(format!("version {}, {flags}", p.flags.version))
                    .hex(&[p.flags.to_byte()]),
                hint_node,
                eid,
            ]);
            if let Some(p) = hs {
                self.link(Some(p.id), "handshake");
            }
            format!(
                "Profile {profile:?}, {flags}, hint {}{known}, EID {}{device}",
                hex::encode(hint),
                hex::encode(p.eid.as_slice())
            )
        } else {
            n.children
                .push(Node::new("note").value("no service data of Courier version 1"));
            "not Courier".into()
        };
        if let Some(r) = rssi {
            text += &format!(", {r} dBm");
        }
        if !connectable {
            text += ", not connectable";
        }
        if repeats > 0 {
            text += &format!(", {repeats} equal before");
        }
        self.i.summary = text;
        self.i.tree = n;
    }

    fn frame(&mut self, conn: u64, dir: Dir, frame: &Bytes) {
        let know = self.know;
        self.i.kind = "frame";
        self.i.dir = Some(dir);
        self.i.conn = Some(conn);
        self.i.len = Some(frame.len);
        let mut n = Node::new("frame").hex(&frame.data);
        let message = know.message_of.get(&(self.raw.src, self.raw.seq));
        let message = message.and_then(|seq| know.id(self.raw.src, *seq));
        self.link(message, "message");
        let parsed = Frame::parse(&frame.data);
        // The recording program cuts the data of blob frames.
        if frame.is_cut() && !matches!(parsed, Ok(Frame::BlobData { .. })) {
            let cut = self.cut(frame);
            n.children.push(cut);
        }
        let num = |num: u8| Node::new("number").value(num);
        let (text, nodes) = match parsed {
            Err(e) => {
                self.flag("error");
                (format!("malformed frame: {e:?}"), vec![])
            }
            Ok(Frame::MsgFirst {
                num: x,
                entry: e,
                length,
                data,
            }) => (
                format!("MSG first, num {x}, entry {e}, length {length}"),
                vec![
                    num(x),
                    Node::new("entry").value(entry(e, None)),
                    Node::new("message length").value(length),
                    Node::new("segment").value(count(data.len(), "byte")),
                ],
            ),
            Ok(Frame::MsgNext { num: x, data }) => {
                let lost = if message.is_none() && !frame.is_cut() {
                    ", no first segment"
                } else {
                    ""
                };
                (
                    format!("MSG next, num {x}{lost}"),
                    vec![
                        num(x),
                        Node::new("segment").value(count(data.len(), "byte")),
                    ],
                )
            }
            Ok(Frame::Ack { num: x }) => (format!("ACK {x}"), vec![num(x)]),
            Ok(Frame::End) => ("END".into(), vec![]),
            Ok(Frame::Wait { seconds }) => (
                format!("WAIT {seconds} s"),
                vec![Node::new("seconds").value(seconds)],
            ),
            Ok(Frame::Nack { num: x, reason }) => {
                self.flag("error");
                let why = match reason {
                    NACK_BUSY => "gateway cannot take the uplink now",
                    NACK_NOT_SERVED => "gateway does not serve this entry",
                    _ => "unknown reason",
                };
                (
                    format!("NACK reason {reason} for message {x} ({why})"),
                    vec![
                        num(x),
                        Node::new("reason").value(format!("{reason}, {why}")),
                    ],
                )
            }
            Ok(Frame::BlobWant {
                entry: e,
                blob_id,
                first,
                bitmap,
            }) => {
                let units: u32 = bitmap.iter().map(|b| b.count_ones()).sum();
                (
                    format!(
                        "BLOB-WANT {}, {} from unit {first}",
                        hex::encode(&blob_id),
                        count(units as usize, "unit")
                    ),
                    vec![
                        Node::new("entry").value(entry(e, None)),
                        Node::new("blob-id").hex(&blob_id),
                        Node::new("first unit").value(first),
                        Node::new("bitmap").hex(bitmap),
                    ],
                )
            }
            Ok(Frame::BlobStatus { blob_id, state }) => {
                let name = match state {
                    0 => "units follow",
                    1 => "gateway fetches the blob",
                    2 => "not available",
                    3 => "refused",
                    _ => "unknown state",
                };
                (
                    format!("BLOB-STATUS {}: {name}", hex::encode(&blob_id)),
                    vec![
                        Node::new("blob-id").hex(&blob_id),
                        Node::new("state").value(format!("{state}, {name}")),
                    ],
                )
            }
            Ok(Frame::BlobData { unit, offset, .. }) => {
                let len = count(frame.len.saturating_sub(5), "byte");
                (
                    format!("BLOB unit {unit}, offset {offset}, {len}"),
                    vec![
                        Node::new("unit").value(unit),
                        Node::new("offset").value(offset),
                        Node::new("data").value(format!("{len}, not shown")),
                    ],
                )
            }
            Ok(Frame::Ignored) => ("frame that a receiver ignores".into(), vec![]),
        };
        self.i.summary = text;
        self.i.tree = n.with(nodes);
    }

    fn request(&mut self, id: u64, name: &str, request: &Request) {
        let know = self.know;
        self.i.kind = "request";
        self.i.server = Some(escape(name));
        let answer = know.net.get(&(self.raw.src, self.raw.seq));
        self.link(
            answer.and_then(|seq| know.id(self.raw.src, *seq)),
            "response",
        );
        let mut n = Node::new("request").with([
            Node::new("number").value(id),
            Node::new("server").value(name),
        ]);
        if ServerName::new(name).is_err() {
            n.children
                .push(Node::new("note").value("not a valid server name"));
        }
        let what = match request {
            Request::Consent => "consent request".into(),
            Request::Sync { body } => {
                if let Some(s) = self.tally.server(name) {
                    s.syncs += 1;
                }
                self.i.len = Some(body.len);
                let (text, node) = self.sync_request(body);
                n.children.push(node);
                format!("sync request, {text}")
            }
            Request::BlobMap { blob } => {
                n.children.push(Node::new("blob-id").hex(blob));
                format!("request of the map of blob {}", hex::encode(blob))
            }
            Request::BlobData {
                blob,
                offset,
                count: bytes,
            } => {
                n.children.extend([
                    Node::new("blob-id").hex(blob),
                    Node::new("offset").value(offset),
                    Node::new("bytes").value(bytes),
                ]);
                format!(
                    "request of {bytes} bytes at {offset} of blob {}",
                    hex::encode(blob)
                )
            }
        };
        self.i.summary = format!("{what}, to {name}");
        self.i.tree = n;
    }

    fn sync_request(&mut self, body: &Bytes) -> (String, Node) {
        let n = Node::new("sync request")
            .value(count(body.len, "byte"))
            .hex(&body.data);
        if body.is_cut() {
            let cut = self.cut(body);
            return ("body cut, not decoded".into(), n.with([cut]));
        }
        self.i
            .links
            .extend(self.know.same_body(&body.data, self.at.id));
        let r = match SyncRequest::decode(&body.data) {
            Ok(r) => r,
            Err(e) => {
                self.flag("error");
                let text = format!("malformed body: {e:?}");
                return (text.clone(), n.with([Node::new("note").value(text)]));
            }
        };
        let mut n = n.with([
            Node::new("downlink budget").value(format!("{} bytes", r.downlink_budget())),
            Node::new("carry time").value(format!("{} s", r.carry_time_secs())),
        ]);
        let age = |a: Option<u32>| match a {
            Some(a) => format!("{a} s"),
            None => "unknown".into(),
        };
        let mut text = count(r.uplinks.len(), "uplink");
        for (i, u) in r.uplinks.iter().enumerate() {
            let eid = self.eid(&u.eid);
            let mut d = self.describe(&u.msg, Dir::Up);
            if r.uplinks.len() == 1 {
                text += &format!(" ({})", d.summary);
            }
            let first = [eid, Node::new("age").value(age(u.age))];
            d.nodes.splice(0..0, first);
            n.children.push(
                Node::new(&format!("uplink {i}"))
                    .value(d.summary)
                    .hex(&u.msg)
                    .with(d.nodes),
            );
        }
        for (i, s) in r.sightings.iter().enumerate() {
            let mut c = vec![self.eid(&s.eid), Node::new("age").value(age(s.age))];
            if let Some(r) = s.rssi {
                c.push(Node::new("RSSI").value(format!("{r} dBm")));
            }
            if let Some(l) = s.location {
                let degrees = |v: i32| f64::from(v) / 10_000.0;
                let mut text = format!("{:.4}, {:.4}", degrees(l.lat), degrees(l.lon));
                if let Some(a) = l.accuracy {
                    text += &format!(", accuracy {a} m");
                }
                c.push(Node::new("location").value(text));
            }
            n.children.push(Node::new(&format!("sighting {i}")).with(c));
        }
        if !r.sightings.is_empty() {
            text += &format!(", {}", count(r.sightings.len(), "sighting"));
        }
        (text, n)
    }

    fn sync_response(&mut self, body: &Bytes) -> (String, Node) {
        let n = Node::new("sync response")
            .value(count(body.len, "byte"))
            .hex(&body.data);
        if body.is_cut() {
            let cut = self.cut(body);
            return ("body cut, not decoded".into(), n.with([cut]));
        }
        self.i
            .links
            .extend(self.know.same_body(&body.data, self.at.id));
        let r = match SyncResponse::decode(&body.data) {
            Ok(r) => r,
            Err(e) => {
                self.flag("error");
                let text = format!("malformed body: {e:?}");
                return (text.clone(), n.with([Node::new("note").value(text)]));
            }
        };
        let mut n = n;
        let mut keep = 0;
        for (i, u) in r.results.iter().enumerate() {
            let status = match u.status {
                UpStatus::Done => "0, done",
                UpStatus::Keep => {
                    keep += 1;
                    "1, the gateway keeps the uplink and sends it again"
                }
                UpStatus::ResponseFollows => "2, a response follows",
            };
            n.children.push(
                Node::new(&format!("result {i}"))
                    .value(format!("status {status}"))
                    .with([Node::new("msg-id").hex(&u.msg_id)]),
            );
        }
        let mut text = count(r.results.len(), "result");
        if keep > 0 {
            self.flag("error");
            text += &format!(" ({keep} with status 1, send again later)");
        }
        text += &format!(", {}", count(r.downlinks.len(), "downlink"));
        for (i, dl) in r.downlinks.iter().enumerate() {
            let mut d = self.describe(&dl.msg, Dir::Down);
            if r.downlinks.len() == 1 {
                text += &format!(" ({})", d.summary);
            }
            let mut first = Vec::new();
            for t in &dl.tags {
                let mut tag = Node::new("tag").hex(t);
                if let Some(eid) = self.know.tags.get(t) {
                    tag.children.push(self.eid(eid));
                }
                first.push(tag);
            }
            first.push(Node::new("TTL").value(format!("{} s", dl.ttl)));
            if dl.wake {
                first.push(Node::new("wake").value("yes"));
            }
            if let Some(id) = &dl.response_to {
                first.push(Node::new("response-to").hex(id));
            }
            d.nodes.splice(0..0, first);
            n.children.push(
                Node::new(&format!("downlink {i}"))
                    .value(d.summary)
                    .hex(&dl.msg)
                    .with(d.nodes),
            );
        }
        if let Some(s) = r.sighting_interval {
            n.children
                .push(Node::new("sighting interval").value(format!("{s} s")));
        }
        for (i, h) in r.blob_hints.iter().enumerate() {
            n.children.push(
                Node::new(&format!("blob hint {i}"))
                    .value(format!("{} bytes", h.size))
                    .hex(&h.blob_id),
            );
        }
        (text, n)
    }

    fn response(&mut self, id: u64, result: &Result<Response, Failure>, asked: Option<&Asked>) {
        let know = self.know;
        self.i.kind = "response";
        let mut n = Node::new("response").with([Node::new("number").value(id)]);
        let mut from = String::new();
        if let Some(a) = asked {
            self.i.server = Some(escape(&a.name));
            self.link(know.id(self.raw.src, a.seq), "request");
            let after = seconds(self.raw.t_ms.saturating_sub(a.t_ms));
            from = format!(", from {} after {after}", a.name);
            n.children.extend([
                Node::new("server").value(&a.name),
                Node::new("after").value(after),
            ]);
        }
        let mut consent = None;
        let text = match result {
            Ok(Response::Consent { body }) => {
                self.i.len = Some(body.len);
                let (ok, text, node) = self.consent(body, asked);
                consent = Some(ok);
                n.children.push(node);
                text
            }
            Ok(Response::Sync { body }) => {
                self.i.len = Some(body.len);
                let (text, node) = self.sync_response(body);
                n.children.push(node);
                format!("sync response, {text}")
            }
            Ok(Response::Blob { size }) => {
                self.i.len = Some(*size);
                n.children
                    .push(Node::new("blob data").value(count(*size, "byte")));
                format!("blob data, {}", count(*size, "byte"))
            }
            Err(f) => {
                self.flag("error");
                let what = match asked {
                    Some(a) if a.sync => "sync request",
                    Some(a) if a.consent => "consent request",
                    Some(_) => "blob request",
                    None => "request",
                };
                let mut text = format!("{what} failed: {}", failure(f));
                if let Some(s) = f.retry_s {
                    text += &format!(", again after {s} s");
                    n.children
                        .push(Node::new("retry after").value(format!("{s} s")));
                }
                n.children.push(Node::new("failure").value(failure(f)));
                if let Some(a) = asked {
                    if a.consent {
                        consent = Some(false);
                    } else if a.sync {
                        if let Some(s) = self.tally.server(&a.name) {
                            s.failed += 1;
                        }
                    }
                }
                text
            }
        };
        if let (Some(ok), Some(a)) = (consent, asked) {
            if let Some(s) = self.tally.server(&a.name) {
                s.consent = if ok { "ok" } else { "failed" }.into();
            }
        }
        self.i.summary = text + &from;
        self.i.tree = n;
    }

    fn consent(&mut self, body: &Bytes, asked: Option<&Asked>) -> (bool, String, Node) {
        let mut n = Node::new("consent").hex(&body.data);
        if body.is_cut() {
            let cut = self.cut(body);
            return (false, "consent, body cut".into(), n.with([cut]));
        }
        let c = match Consent::decode(&body.data) {
            Ok(c) => c,
            Err(e) => {
                self.flag("error");
                let text = format!("malformed consent: {e:?}");
                return (false, text.clone(), n.value(text));
            }
        };
        let versions: Vec<String> = c.versions.iter().map(u64::to_string).collect();
        n.children.extend([
            Node::new("versions").value(versions.join(", ")),
            Node::new("name").value(c.name.as_str()),
            Node::new("validity").value(format!("{} s", c.validity_secs())),
            Node::new("blobs").value(if c.blobs { "yes" } else { "no" }),
        ]);
        let name = asked.and_then(|a| ServerName::new(&a.name).ok());
        if name.is_some_and(|name| !c.accepts(&name)) {
            self.flag("error");
            let text = "consent for another name or another version";
            n.children.push(Node::new("note").value(text));
            return (false, text.into(), n);
        }
        let text = format!("consent, valid for {} s", c.validity_secs());
        (true, text, n)
    }

    fn sync(
        &mut self,
        source: &str,
        body: &Bytes,
        status: u16,
        reply: Option<&Bytes>,
        retry_s: Option<u32>,
    ) {
        self.i.kind = "sync";
        self.i.len = Some(body.len);
        let mut n = Node::new("sync").with([
            Node::new("source prefix").value(source),
            Node::new("status").value(status),
        ]);
        let (text, node) = self.sync_request(body);
        n.children.push(node);
        self.i.summary = format!("status {status}, from {source}: {text}");
        if let Some(reply) = reply {
            let (text, node) = self.sync_response(reply);
            n.children.push(node);
            self.i.summary += &format!("; {text}");
        }
        if let Some(s) = retry_s {
            self.i.summary += &format!("; again after {s} s");
            n.children
                .push(Node::new("retry after").value(format!("{s} s")));
        }
        if status != 200 {
            self.flag("error");
        }
        self.i.tree = n;
    }
}

fn entry(e: u8, name: Option<&String>) -> String {
    match (e, name) {
        (ENTRY_INFO, _) => "254 (info)".into(),
        (ENTRY_CLAIM, _) => "255 (claim)".into(),
        (_, Some(name)) => format!("{e} ({name})"),
        _ => e.to_string(),
    }
}

fn failure(f: &Failure) -> &'static str {
    use courier_capture::FailureKind::*;
    match f.kind {
        Connect => "no connection to the server",
        Rejected => "the server rejected the request",
        TooLarge => "the body is too large",
        Overloaded => "the server is overloaded",
        Failed => "no valid answer",
        Offline => "the gateway is offline",
    }
}
