//! First step: the records of one file become [`Raw`] items. This step has the state of the
//! connections (layer 2) and puts the messages together (layer 4).

use crate::Dir;
use courier_capture::{Clock, Event, Header, Record, Request, MAX_NUMBER};
use courier_core::adv::{self, AdvPayload, Profile};
use courier_core::cbor::Info;
use courier_core::consts::{ENTRY_INFO, MSG_MAX};
use courier_core::frame::{Frame, Reassembler, Reassembly};
use courier_core::Eid;
use std::collections::{HashMap, VecDeque};

/// Connections, addresses and open requests with state, per file.
const MAX_STATE: usize = 4096;
/// Advertisements that the check of `info` knows, per address.
const MAX_ADV: usize = 8;

pub(crate) struct Raw {
    pub src: usize,
    /// Position among the items of this file.
    pub seq: usize,
    pub line: u64,
    pub t_ms: u64,
    pub what: What,
}

pub(crate) enum What {
    Event(Event, Extra),
    Message(Msg),
    Note(String),
}

/// What the state of the file adds to a record.
pub(crate) enum Extra {
    None,
    /// For a response: its request.
    Asked(Asked),
    /// For the end of a connection: its length, and whether the gateway asked for the end.
    Ended {
        after_ms: Option<u64>,
        by_gateway: bool,
    },
}

#[derive(Clone)]
pub(crate) struct Asked {
    pub seq: usize,
    pub name: String,
    pub sync: bool,
    pub consent: bool,
    pub t_ms: u64,
}

/// A message of the BLE link.
pub(crate) struct Msg {
    pub conn: u64,
    pub dir: Dir,
    pub entry: u8,
    /// Length in the first segment.
    pub length: usize,
    /// Empty for an incomplete message.
    pub bytes: Vec<u8>,
    /// `seq` of the frames.
    pub segments: Vec<usize>,
    /// Why the message is not complete.
    pub lost: Option<&'static str>,
    /// EID and server name of the entry in `info`.
    pub owner: Option<(Eid, String)>,
    /// For `info`: the entry that an advertisement of this address named. `Some(None)`: no
    /// entry fits the recorded advertisements.
    pub advertised: Option<Option<usize>>,
}

struct Open {
    entry: u8,
    length: usize,
    segments: Vec<usize>,
}

struct Half {
    rx: Reassembler<MSG_MAX>,
    open: Option<Open>,
}

impl Half {
    fn new() -> Half {
        Half {
            rx: Reassembler::new(),
            open: None,
        }
    }
}

struct Conn {
    start_ms: Option<u64>,
    addr: Option<[u8; 6]>,
    by_gateway: bool,
    entries: Vec<(Eid, String)>,
    /// From the device, to the device.
    halves: [Half; 2],
}

impl Conn {
    fn new() -> Box<Conn> {
        Box::new(Conn {
            start_ms: None,
            addr: None,
            by_gateway: false,
            entries: Vec::new(),
            halves: [Half::new(), Half::new()],
        })
    }
}

/// A map that drops its oldest key at [`MAX_STATE`].
struct Bounded<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Copy + Eq + std::hash::Hash, V> Bounded<K, V> {
    fn new() -> Self {
        Bounded {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }
    fn get(&mut self, key: K, new: impl FnOnce() -> V) -> &mut V {
        if !self.map.contains_key(&key) {
            if self.order.len() >= MAX_STATE {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
            self.order.push_back(key);
        }
        self.map.entry(key).or_insert_with(new)
    }
    fn remove(&mut self, key: K) -> Option<V> {
        let v = self.map.remove(&key)?;
        self.order.retain(|k| *k != key);
        Some(v)
    }
}

pub(crate) struct Splitter {
    src: usize,
    start_ms: u64,
    next: usize,
    conns: Bounded<u64, Box<Conn>>,
    advs: Bounded<[u8; 6], VecDeque<(Profile, AdvPayload)>>,
    asked: Bounded<u64, Asked>,
    /// Pairs of a frame and its message, both as `seq`. The caller takes them.
    pub parts: Vec<(usize, usize)>,
}

impl Splitter {
    pub fn new(src: usize, header: &Header) -> Splitter {
        Splitter {
            src,
            start_ms: match header.clock {
                Clock::Unix { start_ms } => start_ms,
                Clock::Sim => 0,
            },
            next: 0,
            conns: Bounded::new(),
            advs: Bounded::new(),
            asked: Bounded::new(),
            parts: Vec::new(),
        }
    }

    fn raw(&mut self, line: u64, t_ms: u64, what: What) -> Raw {
        let seq = self.next;
        self.next += 1;
        if let What::Message(m) = &what {
            self.parts.extend(m.segments.iter().map(|s| (*s, seq)));
        }
        Raw {
            src: self.src,
            seq,
            line,
            t_ms,
            what,
        }
    }

    pub fn note(&mut self, line: u64, t_ms: u64, text: String) -> Raw {
        self.raw(line, t_ms, What::Note(text))
    }

    /// The items of a record: the record, then the messages that it completes or ends.
    pub fn push(&mut self, line: u64, record: Record) -> Vec<Raw> {
        let t_ms = self.start_ms.saturating_add(record.t).min(MAX_NUMBER);
        let seq = self.next;
        let mut extra = Extra::None;
        let mut messages = Vec::new();
        match &record.event {
            Event::Adv { addr, data, .. } => {
                if let Some(a) = adv::parse(&data.data) {
                    let known = self.advs.get(*addr, VecDeque::new);
                    known.retain(|k| *k != a);
                    if known.len() == MAX_ADV {
                        known.pop_front();
                    }
                    known.push_back(a);
                }
            }
            Event::Connected { addr, conn, .. } => {
                // A handle that is used again without an end of the old connection.
                if let Some(old) = self.conns.remove(*conn) {
                    lost(*old, *conn, &mut messages);
                }
                let c = self.conns.get(*conn, Conn::new);
                (c.start_ms, c.addr) = (Some(t_ms), Some(*addr));
            }
            Event::Rx { conn, frame } if !frame.is_cut() => {
                self.frame(*conn, Dir::Up, &frame.data, seq, &mut messages);
            }
            Event::Tx { conn, frame } if !frame.is_cut() => {
                self.frame(*conn, Dir::Down, &frame.data, seq, &mut messages);
            }
            Event::Disconnect { conn } => self.conns.get(*conn, Conn::new).by_gateway = true,
            Event::Disconnected { conn } => {
                let old = self.conns.remove(*conn);
                extra = Extra::Ended {
                    after_ms: old
                        .as_ref()
                        .and_then(|c| c.start_ms)
                        .map(|s| t_ms.saturating_sub(s)),
                    by_gateway: old.as_ref().is_some_and(|c| c.by_gateway),
                };
                if let Some(old) = old {
                    lost(*old, *conn, &mut messages);
                }
            }
            Event::Request { id, name, request } => {
                self.asked.remove(*id);
                let asked = Asked {
                    seq,
                    name: name.clone(),
                    sync: matches!(request, Request::Sync { .. }),
                    consent: matches!(request, Request::Consent),
                    t_ms,
                };
                self.asked.get(*id, || asked);
            }
            Event::Response { id, .. } => {
                extra = self.asked.remove(*id).map_or(Extra::None, Extra::Asked);
            }
            _ => {}
        }
        let mut out = vec![self.raw(line, t_ms, What::Event(record.event, extra))];
        for m in messages {
            out.push(self.raw(line, t_ms, What::Message(m)));
        }
        out
    }

    fn frame(&mut self, conn: u64, dir: Dir, data: &[u8], seq: usize, out: &mut Vec<Msg>) {
        let Ok(frame) = Frame::parse(data) else {
            return;
        };
        let c = self.conns.get(conn, Conn::new);
        let h = &mut c.halves[usize::from(dir == Dir::Down)];
        match frame {
            Frame::MsgFirst { entry, length, .. } => {
                if let Some(old) = h.open.take() {
                    out.push(incomplete(old, conn, dir, "a new message started"));
                }
                h.open = Some(Open {
                    entry,
                    length: usize::from(length),
                    segments: vec![seq],
                });
            }
            Frame::MsgNext { .. } => match &mut h.open {
                // Empty segments can repeat without an end.
                Some(o) if o.segments.len() < MSG_MAX => o.segments.push(seq),
                _ => {}
            },
            _ => return,
        }
        let result = h.rx.push(&frame, MSG_MAX);
        let too_long = h.open.as_ref().is_some_and(|o| o.length > MSG_MAX);
        let other = matches!(frame, Frame::MsgNext { .. }) && result == Reassembly::Discarded;
        if too_long || other {
            let why = if too_long {
                "it is longer than 1152 bytes"
            } else {
                "a segment has another number"
            };
            out.extend(h.open.take().map(|o| incomplete(o, conn, dir, why)));
            return;
        }
        let (Reassembly::Complete { entry, .. }, Some(bytes)) = (result, h.rx.message()) else {
            return;
        };
        let bytes = bytes.to_vec();
        let Some(open) = h.open.take() else {
            return;
        };
        let mut advertised = None;
        if entry == ENTRY_INFO && dir == Dir::Up {
            if let Ok(info) = Info::decode(&bytes) {
                let name = |e: &courier_core::cbor::InfoEntry| (e.eid, e.name.as_str().into());
                c.entries = info.entries.iter().map(name).collect();
                let known = c.addr.and_then(|a| self.advs.map.get(&a));
                advertised = known.map(|k| {
                    k.iter().rev().find_map(|(profile, p)| {
                        info.find_advertised(&p.hint[..profile.hint_len()], &p.eid)
                    })
                });
            }
        }
        let owner = c.entries.get(usize::from(entry)).cloned();
        out.push(Msg {
            conn,
            dir,
            entry,
            length: open.length,
            bytes,
            segments: open.segments,
            lost: None,
            owner,
            advertised,
        });
    }
}

fn incomplete(o: Open, conn: u64, dir: Dir, why: &'static str) -> Msg {
    Msg {
        conn,
        dir,
        entry: o.entry,
        length: o.length,
        bytes: Vec::new(),
        segments: o.segments,
        lost: Some(why),
        owner: None,
        advertised: None,
    }
}

fn lost(conn: Conn, id: u64, out: &mut Vec<Msg>) {
    for (h, dir) in conn.halves.into_iter().zip([Dir::Up, Dir::Down]) {
        out.extend(
            h.open
                .map(|o| incomplete(o, id, dir, "the connection ended")),
        );
    }
}
