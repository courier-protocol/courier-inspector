//! Second step: facts that connect the items (Section 5.3 of the design). [`decode`] learns
//! from all items before it writes the first one, so an item can refer to a later one.
//!
//! [`decode`]: crate::decode

use crate::keys::{short, Keys, Opened};
use crate::message::{class, message_1_of, Class};
use crate::split::{Raw, What};
use crate::{Dir, Link};
use courier_capture::{Event, Request as Asks, Response};
use courier_core::adv;
use courier_core::cbor::{CtlUp, Info, ServerName};
use courier_core::coap::{is_request, is_response, Message};
use courier_core::consts::{CTL_URI_PATH, ENTRY_CLAIM, ENTRY_INFO};
use courier_core::ids::{eid_hs, msg_id, sha256, tag};
use courier_core::sync::{SyncRequest, SyncResponse};
use courier_core::Eid;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

/// Places of one `msg-id`, and answers of one request.
const MAX_PLACES: usize = 32;
/// Requests with the same token. A device uses 2 random bytes.
const MAX_SAME_TOKEN: usize = 64;
const MAX_NAMES: usize = 65_536;
const MAX_NAMES_PER_HINT: usize = 16;
const MAX_TAGS: usize = 1_000_000;

pub(crate) type MsgId = [u8; 8];

/// An item that holds a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub id: usize,
    pub src: usize,
    pub t_ms: u64,
    /// The item is the message of a BLE connection, not a sync body.
    pub ble: bool,
}

pub(crate) struct Asked {
    pub msg_id: MsgId,
    dir: Dir,
    bytes: Vec<u8>,
    first: Place,
}

impl Asked {
    pub fn message(&self) -> Option<Message<'_>> {
        Message::parse(&self.bytes).ok()
    }
    pub fn hash(&self) -> [u8; 32] {
        sha256(&self.bytes)
    }
}

pub(crate) struct Know {
    pub keys: Keys,
    pub names: HashMap<[u8; 3], BTreeSet<ServerName>>,
    names_left: usize,
    places: HashMap<MsgId, Vec<Place>>,
    by_token: HashMap<Vec<u8>, Vec<Rc<Asked>>>,
    /// Verified messages by their SHA-256.
    pub opened: HashMap<[u8; 32], Rc<Opened>>,
    /// Response to request, from key 5 of a downlink.
    response_to: HashMap<MsgId, MsgId>,
    /// Response to request.
    pub asked: HashMap<MsgId, Rc<Asked>>,
    /// Request to the places of its responses.
    answers: HashMap<MsgId, Vec<Place>>,
    /// SHA-256(`message_1`) to its first place.
    pub handshakes: HashMap<[u8; 32], Place>,
    /// `EID_hs` to SHA-256(`message_1`).
    pub eid_hs: HashMap<[u8; 6], [u8; 32]>,
    pub tags: HashMap<[u8; 8], Eid>,
    /// `seq` to item number, per file.
    pub ids: Vec<Vec<usize>>,
    /// File and `seq` of a frame, to the `seq` of its message.
    pub message_of: HashMap<(usize, usize), usize>,
    /// File and `seq` of a gateway request, to its response.
    pub net: HashMap<(usize, usize), usize>,
    /// Equal sync bodies, by the start of their SHA-256.
    bodies: HashMap<MsgId, Vec<Place>>,
}

fn add(places: &mut Vec<Place>, p: Place) {
    if places.len() < MAX_PLACES && places.last().map(|l| l.id) != Some(p.id) {
        places.push(p);
    }
}

/// The messages of an item, with their directions.
fn messages(raw: &Raw, mut f: impl FnMut(&[u8], Dir)) {
    match &raw.what {
        What::Message(m) if m.lost.is_none() && m.entry != ENTRY_INFO && m.entry != ENTRY_CLAIM => {
            f(&m.bytes, m.dir);
        }
        What::Event(event, _) => {
            let (request, response) = bodies(event);
            if let Some(Ok(r)) = request.map(SyncRequest::decode) {
                r.uplinks.iter().for_each(|u| f(&u.msg, Dir::Up));
            }
            if let Some(Ok(r)) = response.map(SyncResponse::decode) {
                r.downlinks.iter().for_each(|d| f(&d.msg, Dir::Down));
            }
        }
        _ => {}
    }
}

/// The complete sync request and sync response of a record.
pub(crate) fn bodies(event: &Event) -> (Option<&[u8]>, Option<&[u8]>) {
    let (request, response) = match event {
        Event::Request {
            request: Asks::Sync { body },
            ..
        } => (Some(body), None),
        Event::Response {
            result: Ok(Response::Sync { body }),
            ..
        } => (None, Some(body)),
        Event::Sync { body, reply, .. } => (Some(body), reply.as_ref()),
        _ => (None, None),
    };
    let whole = |b: Option<&'_ courier_capture::Bytes>| b.is_some_and(|b| !b.is_cut());
    let (a, b) = (whole(request), whole(response));
    (
        request.filter(|_| a).map(|b| &b.data[..]),
        response.filter(|_| b).map(|b| &b.data[..]),
    )
}

impl Know {
    pub fn new(sources: usize) -> Know {
        Know {
            keys: Keys::new(),
            names: HashMap::new(),
            names_left: MAX_NAMES,
            places: HashMap::new(),
            by_token: HashMap::new(),
            opened: HashMap::new(),
            response_to: HashMap::new(),
            asked: HashMap::new(),
            answers: HashMap::new(),
            handshakes: HashMap::new(),
            eid_hs: HashMap::new(),
            tags: HashMap::new(),
            ids: vec![Vec::new(); sources],
            message_of: HashMap::new(),
            net: HashMap::new(),
            bodies: HashMap::new(),
        }
    }

    fn place(raw: &Raw, id: usize) -> Place {
        Place {
            id,
            src: raw.src,
            t_ms: raw.t_ms,
            ble: matches!(raw.what, What::Message(_)),
        }
    }

    fn saw_eid(&mut self, eid: &Eid) {
        if self.tags.len() < MAX_TAGS {
            self.tags.insert(eid.tag(), *eid);
            // A gateway of Profile L reports 6 bytes of an EID that `info` states in full.
            self.tags.insert(tag(&short(eid)), *eid);
        }
    }

    fn saw_name(&mut self, name: &str) {
        let Ok(name) = ServerName::new(name) else {
            return;
        };
        let h = name.hint();
        let names = self.names.entry([h[0], h[1], h[2]]).or_default();
        if self.names_left > 0 && names.len() < MAX_NAMES_PER_HINT && names.insert(name) {
            self.names_left -= 1;
        }
    }

    /// Facts of an item that do not need another item: names, EIDs, requests.
    pub fn learn(&mut self, raw: &Raw, id: usize) {
        match &raw.what {
            What::Event(event, extra) => {
                match event {
                    Event::Adv { data, .. } => {
                        if let Some((_, p)) = adv::parse(&data.data) {
                            self.saw_eid(&p.eid);
                        }
                    }
                    Event::Request { name, .. } => self.saw_name(name),
                    _ => {}
                }
                if let crate::split::Extra::Asked(a) = extra {
                    self.net.insert((raw.src, a.seq), raw.seq);
                }
                let (request, response) = bodies(event);
                for body in [request, response].into_iter().flatten() {
                    let p = Self::place(raw, id);
                    add(self.bodies.entry(msg_id(body)).or_default(), p);
                }
                if let Some(Ok(r)) = request.map(SyncRequest::decode) {
                    r.sightings.iter().for_each(|s| self.saw_eid(&s.eid));
                    r.uplinks.iter().for_each(|u| self.saw_eid(&u.eid));
                }
                if let Some(Ok(r)) = response.map(SyncResponse::decode) {
                    for d in &r.downlinks {
                        if let Some(request) = d.response_to {
                            self.response_to.insert(msg_id(&d.msg), request);
                        }
                    }
                }
            }
            What::Message(m) if m.entry == ENTRY_INFO && m.dir == Dir::Up => {
                if let Ok(info) = Info::decode(&m.bytes) {
                    for e in &info.entries {
                        self.saw_name(e.name.as_str());
                        self.saw_eid(&e.eid);
                    }
                }
            }
            _ => {}
        }
        let place = Self::place(raw, id);
        messages(raw, |b, dir| self.learn_request(b, dir, place));
    }

    fn learn_request(&mut self, bytes: &[u8], dir: Dir, place: Place) {
        let id = msg_id(bytes);
        add(self.places.entry(id).or_default(), place);
        let Ok(m) = Message::parse(bytes) else { return };
        if !is_request(m.code) {
            return;
        }
        let same = self.by_token.entry(m.token.to_vec()).or_default();
        if !same.iter().any(|a| a.bytes == bytes) {
            if same.len() == MAX_SAME_TOKEN {
                same.remove(0);
            }
            same.push(Rc::new(Asked {
                msg_id: id,
                dir,
                bytes: bytes.to_vec(),
                first: place,
            }));
        }
        match class(&m) {
            Class::Message1(m1) => self.learn_message_1(m1, place),
            Class::Combined(_) | Class::Request(_) => {
                let hash = sha256(bytes);
                if self.opened.contains_key(&hash) {
                    return;
                }
                let Some(o) = self.keys.open_request(&m) else {
                    return;
                };
                let body = o.body();
                if dir == Dir::Up && body.path_is(&CTL_URI_PATH) {
                    if let Ok(c) = CtlUp::decode(body.payload()) {
                        self.keys.saw_n(o.set, c.n);
                    }
                }
                if let Some(m1) = message_1_of(o.code, &body) {
                    self.learn_message_1(m1, place);
                }
                self.opened.insert(hash, Rc::new(o));
            }
            _ => {}
        }
    }

    fn learn_message_1(&mut self, message_1: &[u8], place: Place) {
        let hash = sha256(message_1);
        self.handshakes.entry(hash).or_insert(place);
        self.eid_hs.insert(short(&eid_hs(message_1)), hash);
    }

    /// Finds the request of each response, and verifies protected responses.
    pub fn learn_responses(&mut self, raw: &Raw, id: usize) {
        let place = Self::place(raw, id);
        messages(raw, |b, dir| self.learn_response(b, dir, place));
    }

    fn learn_response(&mut self, bytes: &[u8], dir: Dir, place: Place) {
        let Ok(m) = Message::parse(bytes) else { return };
        if !is_response(m.code) {
            return;
        }
        let (id, hash) = (msg_id(bytes), sha256(bytes));
        if !self.opened.contains_key(&hash) {
            let class = class(&m);
            let same = self.by_token.get(m.token).into_iter().flatten();
            let fits = |a: &&Rc<Asked>| {
                let request = a.message();
                let request = request.as_ref().map(crate::message::class);
                a.dir != dir && request.is_some_and(|r| class.can_answer(&r))
            };
            let same: Vec<Rc<Asked>> = same.filter(fits).cloned().collect();
            let mut found = None;
            if matches!(class, Class::Response) {
                for a in same.iter().rev() {
                    let request = a.message();
                    if let Some(o) = request.and_then(|r| self.keys.open_response(&r, &m)) {
                        self.opened.insert(hash, Rc::new(o));
                        found = Some(a);
                        break;
                    }
                }
            }
            let stated = self.response_to.get(&id);
            let found = found
                .or_else(|| same.iter().find(|a| Some(&a.msg_id) == stated))
                .or_else(|| same.iter().rfind(|a| a.first.id <= place.id))
                // The clocks of two computers can differ.
                .or_else(|| same.iter().find(|a| a.first.src != place.src));
            if let Some(a) = found {
                self.asked.insert(id, a.clone());
            }
        }
        if let Some(a) = self.asked.get(&id) {
            add(self.answers.entry(a.msg_id).or_default(), place);
        }
    }

    /// Other places of a message.
    pub fn places(&self, id: &MsgId, but: usize) -> impl Iterator<Item = &Place> {
        let all = self.places.get(id).into_iter().flatten();
        all.filter(move |p| p.id != but)
    }

    /// Items with the same sync body.
    pub fn same_body(&self, body: &[u8], but: usize) -> Vec<Link> {
        let all = self.bodies.get(&msg_id(body)).into_iter().flatten();
        let link = |p: &Place| Link {
            id: p.id,
            rel: "same-bytes",
        };
        all.filter(|p| p.id != but).map(link).collect()
    }

    /// The request of a response, in the item that is nearest to `from`.
    pub fn request_place(&self, response: &MsgId, from: Place) -> Option<Place> {
        let asked = self.asked.get(response)?;
        let all = self.places.get(&asked.msg_id).into_iter().flatten();
        nearest(all.filter(|p| p.id <= from.id), from)
            .or_else(|| nearest(self.places.get(&asked.msg_id).into_iter().flatten(), from))
    }

    /// A response to a request, in the item that is nearest to `from`.
    pub fn response_place(&self, request: &MsgId, from: Place) -> Option<Place> {
        let all = self.answers.get(request).into_iter().flatten();
        nearest(all, from)
    }

    /// Item number of an item of a file.
    pub fn id(&self, src: usize, seq: usize) -> Option<usize> {
        self.ids.get(src)?.get(seq).copied()
    }

    /// Context set and, for a rotating EID, its counter. `EID_hs` has no counter.
    pub fn find_eid(&self, eid: &Eid) -> Option<(usize, Option<u32>)> {
        if let Some(hash) = self.eid_hs.get(&short(eid)) {
            return self.keys.find_handshake(hash).map(|s| (s, None));
        }
        self.keys.find_eid(eid).map(|(s, n)| (s, Some(n)))
    }
}

/// Prefers the same file, then the same kind of item, then the shortest distance.
fn nearest<'a>(all: impl Iterator<Item = &'a Place>, from: Place) -> Option<Place> {
    let key = |p: &&Place| (p.src != from.src, p.ble != from.ble, p.id.abs_diff(from.id));
    all.min_by_key(key).copied()
}
