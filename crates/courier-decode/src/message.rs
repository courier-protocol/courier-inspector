//! Layers 6 and 8 to 12: one end-to-end message as a summary and nodes.

use crate::keys::{Context, Opened};
use crate::know::{Know, Place};
use crate::text::{count, printable, seconds};
use crate::{Dir, Link, Node};
use courier_capture::hex;
use courier_core::cbor::{CtlDown, CtlUp};
use courier_core::coap::*;
use courier_core::consts::{CTL_URI_PATH, EDHOC_METHOD, EDHOC_SUITE, EDHOC_URI_PATH, FW_URI_PATH};
use courier_core::fw::{FwControl, FwOffer, FwStatus};
use courier_core::ids::{eid_hs, msg_id, sha256};
use courier_security::transport::{self, Combined};

/// Bytes of a payload that a summary shows as text. The tree has all of them.
const SUMMARY_TEXT: usize = 40;

/// Class of a message without keys (Section 5.2 of the design).
pub(crate) enum Class<'a> {
    Message1(&'a [u8]),
    Message2(&'a [u8]),
    Combined(Combined<'a>),
    /// Protected request with its `kid`.
    Request(&'a [u8]),
    Response,
    Unauthorized,
    Other,
}

impl Class<'_> {
    /// The class of this response fits to the class of a request.
    pub fn can_answer(&self, request: &Class<'_>) -> bool {
        use Class::*;
        match self {
            Message2(_) => matches!(request, Message1(_)),
            Response => matches!(request, Request(_) | Combined(_)),
            _ => true,
        }
    }
}

pub(crate) fn message_1_of<'a>(code: u8, body: &Body<'a>) -> Option<&'a [u8]> {
    transport::parse_message_1_body(code, body).ok()
}

pub(crate) fn class<'a>(m: &Message<'a>) -> Class<'a> {
    if let Ok(c) = transport::split_combined(m) {
        return Class::Combined(c);
    }
    match m.oscore_option() {
        Some([0x09, 0x00, kid @ ..]) if is_request(m.code) && kid.len() == 7 => Class::Request(kid),
        Some([]) if is_response(m.code) => Class::Response,
        Some(_) => Class::Other,
        None if m.code == CODE_UNAUTHORIZED => Class::Unauthorized,
        None => {
            if let Some(m1) = message_1_of(m.code, &m.body) {
                Class::Message1(m1)
            } else if let Ok(m2) = transport::parse_message_2_body(m.code, &m.body) {
                Class::Message2(m2)
            } else {
                Class::Other
            }
        }
    }
}

/// How much of a message the tool can read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// The message is not protected.
    Plain,
    Decrypted,
    /// Protected, and not decrypted.
    Hidden,
}

pub(crate) struct Described {
    pub summary: String,
    pub state: State,
    pub error: bool,
    pub redacted: bool,
    /// `kid_I` of the device.
    pub device: Option<String>,
    pub links: Vec<Link>,
    pub nodes: Vec<Node>,
}

/// Describes a message that the item `at` holds.
pub(crate) fn describe(know: &Know, bytes: &[u8], dir: Dir, at: Place) -> Described {
    let id = msg_id(bytes);
    let mut d = Described {
        summary: "malformed CoAP message".into(),
        state: State::Plain,
        error: true,
        redacted: false,
        device: None,
        links: Vec::new(),
        nodes: Vec::new(),
    };
    let places: Vec<Node> = know
        .places(&id, at.id)
        .map(|p| {
            d.links.push(Link {
                id: p.id,
                rel: "same-bytes",
            });
            let distance = seconds(p.t_ms.abs_diff(at.t_ms));
            let order = if p.t_ms < at.t_ms { "before" } else { "after" };
            Node::new(&format!("#{}", p.id)).value(format!("source {}, {distance} {order}", p.src))
        })
        .collect();
    d.nodes.push(Node::new("msg-id").hex(&id).with(places));

    let Ok(m) = Message::parse(bytes) else {
        return d;
    };
    d.error = false;
    let mut outer = Node::new("outer CoAP").with([
        Node::new("code").value(code(m.code)).hex(&[m.code]),
        Node::new("token").hex(m.token),
    ]);
    outer.children.extend(options(&m.body));
    outer
        .children
        .push(Node::new("payload").value(count(m.body.payload().len(), "byte")));
    d.nodes.push(outer);

    // The other half of the exchange.
    let mut partner = String::new();
    let (rel, other) = if is_response(m.code) {
        ("request", know.request_place(&id, at))
    } else {
        ("response", know.response_place(&id, at))
    };
    if let Some(p) = other {
        d.links.push(Link { id: p.id, rel });
        if rel == "request" {
            partner = if p.id == at.id {
                " to an uplink of this request".into()
            } else {
                format!(" to #{}", p.id)
            };
        }
    }

    let class = class(&m);
    let mut handshake = None;
    match &class {
        Class::Message1(m1) => {
            let (text, node) = message_1(m1);
            d.summary = text;
            d.nodes.push(node);
            let set = know.keys.find_handshake(&sha256(m1));
            d.device = set.map(|s| hex::encode(&know.keys.sets[s].kid_i));
            handshake = Some(sha256(m1));
        }
        Class::Message2(m2) => {
            d.summary = format!(
                "EDHOC message_2{}",
                partner.replace(" to ", ", response to ")
            );
            d.nodes.push(message_2(m2));
            let request = know.asked.get(&id).and_then(|a| {
                let m = a.message()?;
                Some(sha256(message_1_of(m.code, &m.body)?))
            });
            let set = request.and_then(|h| know.keys.find_handshake(&h));
            d.device = set.map(|s| hex::encode(&know.keys.sets[s].kid_i));
            handshake = request;
        }
        Class::Combined(c) => {
            d.summary = format!("combined request, C_R {}", hex::encode(c.c_r));
            let hidden = format!(
                "{}, not decrypted (a key log has no EDHOC keys)",
                count(c.message_3.len(), "byte")
            );
            d.nodes.push(Node::new("EDHOC").with([
                Node::new("class").value("combined request (RFC 9668)"),
                Node::new("C_R").hex(c.c_r),
                Node::new("message_3").value(hidden),
            ]));
        }
        Class::Request(kid) => {
            d.summary = format!("protected request, kid {}", hex::encode(kid));
        }
        Class::Response => d.summary = format!("protected response{partner}"),
        Class::Unauthorized => {
            d.summary = format!("unprotected 4.01{partner}, a hint for recovery");
        }
        Class::Other => {
            let text = "not expected in version 1 of the protocol";
            d.summary = format!("{}{partner}, {text}", code(m.code));
            d.nodes.push(Node::new("note").value(text));
        }
    }

    if matches!(
        class,
        Class::Combined(_) | Class::Request(_) | Class::Response
    ) {
        let opened = know.opened.get(&sha256(bytes));
        if let Some(o) = opened {
            let set = &know.keys.sets[o.set];
            let start = match class {
                Class::Combined(_) => format!("{}; ", d.summary),
                Class::Request(_) => String::new(),
                _ => format!("{}{partner}; ", code_number(o.code)),
            };
            d.state = State::Decrypted;
            d.device = Some(hex::encode(&set.kid_i));
            handshake = Some(set.message_1_hash);
            let path = if is_response(o.code) {
                let request = know.asked.get(&id).map(|a| a.hash());
                let request = request.and_then(|h| know.opened.get(&h));
                request.map_or(Resource::Unknown, |r| resource(&r.body()))
            } else {
                resource(&o.body())
            };
            d.nodes.push(oscore(know, o));
            let inner = inner(o, path, dir);
            d.summary = start + &inner.summary;
            d.redacted = inner.redacted;
            d.nodes.extend(inner.nodes);
        } else {
            d.state = State::Hidden;
            let has_request = !matches!(class, Class::Response) || know.asked.contains_key(&id);
            let why = if know.keys.is_empty() {
                "encrypted, no key log"
            } else if !has_request {
                "encrypted, request not in the recording"
            } else {
                d.error = true;
                "encrypted, no key of the key log verifies this message"
            };
            d.summary = format!("{}; {why}", d.summary);
            d.nodes.push(Node::new("OSCORE").with([
                Node::new("result").value(why),
                Node::new("ciphertext").value(count(
                    match &class {
                        Class::Combined(c) => c.ciphertext.len(),
                        _ => m.body.payload().len(),
                    },
                    "byte",
                )),
            ]));
        }
    }
    if let Some(p) = handshake.and_then(|h| know.handshakes.get(&h)) {
        if p.id != at.id {
            d.links.push(Link {
                id: p.id,
                rel: "handshake",
            });
        }
    }
    d
}

fn oscore(know: &Know, o: &Opened) -> Node {
    let set = &know.keys.sets[o.set];
    let name = hex::encode(&set.c_r);
    let context = match o.context {
        Context::Base => format!("base context of context set {name}"),
        Context::Derived(dir, i) => {
            let dir = if dir == Dir::Up { "uplink" } else { "downlink" };
            format!("context set {name}, {dir} index {i}")
        }
    };
    let body = o.body();
    let mut n = Node::new("OSCORE").with([
        Node::new("context").value(context),
        Node::new("device").hex(&set.kid_i),
        Node::new("result").value("verified"),
        Node::new("inner code").value(code(o.code)).hex(&[o.code]),
    ]);
    n.children.extend(options(&body).map(|mut o| {
        o.label.insert_str(0, "inner ");
        o
    }));
    let bytes = count(body.payload().len(), "byte");
    n.children.push(Node::new("inner payload").value(bytes));
    n
}

/// Meaning of an inner path.
#[derive(Clone, PartialEq, Eq)]
enum Resource {
    Control,
    Firmware,
    Edhoc,
    Application(String),
    /// The request of this response is not decrypted.
    Unknown,
}

fn resource(body: &Body<'_>) -> Resource {
    if body.path_is(&CTL_URI_PATH) {
        Resource::Control
    } else if body.path_is(&FW_URI_PATH) {
        Resource::Firmware
    } else if body.path_is(&EDHOC_URI_PATH) {
        Resource::Edhoc
    } else {
        let mut path = String::new();
        for (_, v) in body.options().filter(|(n, _)| *n == OPT_URI_PATH) {
            path.push('/');
            path += &String::from_utf8_lossy(v);
        }
        Resource::Application(if path.is_empty() { "/".into() } else { path })
    }
}

struct Inner {
    summary: String,
    redacted: bool,
    nodes: Vec<Node>,
}

/// The verified content of a message.
fn inner(o: &Opened, resource: Resource, dir: Dir) -> Inner {
    let body = o.body();
    let payload = body.payload();
    let request = !is_response(o.code);
    let known = |label: &str, (summary, redacted, node): (String, bool, Node)| Inner {
        summary,
        redacted,
        nodes: vec![Node::new(label).with([node])],
    };
    if payload.is_empty() {
        let summary = match &resource {
            Resource::Application(path) if request => format!("{} {path}", code(o.code)),
            Resource::Control => "control resource, no payload".into(),
            Resource::Firmware => "firmware resource, no payload".into(),
            _ => "no payload".into(),
        };
        return Inner {
            summary,
            redacted: false,
            nodes: Vec::new(),
        };
    }
    match resource {
        Resource::Control => known(
            "control resource",
            match dir {
                Dir::Up => ctl_up(payload),
                Dir::Down => ctl_down(payload),
            },
        ),
        Resource::Firmware => known(
            "firmware resource",
            match dir {
                Dir::Up => fw_status(payload),
                Dir::Down => fw_down(payload),
            },
        ),
        Resource::Edhoc => {
            let (summary, node) = match message_1_of(o.code, &body) {
                Some(m1) => message_1(m1),
                None if request => ("malformed EDHOC message_1".into(), Node::new("EDHOC")),
                None => ("EDHOC message_2".into(), message_2(payload)),
            };
            Inner {
                summary: format!("key update, {summary}"),
                redacted: false,
                nodes: vec![node],
            }
        }
        Resource::Application(_) | Resource::Unknown => {
            // Without the request the resource is unknown. A payload that holds a secret of
            // Section 5.4 must not appear.
            if resource == Resource::Unknown && dir == Dir::Down {
                if CtlDown::decode(payload).is_ok_and(|c| c.claim_code.is_some()) {
                    return known("control resource", ctl_down(payload));
                }
                if FwOffer::decode(payload).is_ok_and(|f| f.cek.is_some()) {
                    return known("firmware resource", fw_down(payload));
                }
            }
            let mut summary = count(payload.len(), "byte");
            if let Some(text) = printable(&payload[..payload.len().min(SUMMARY_TEXT)]) {
                let more = if payload.len() > SUMMARY_TEXT {
                    "..."
                } else {
                    ""
                };
                summary = format!("{summary} {text}{more}");
            }
            if let (Resource::Application(path), true) = (&resource, request) {
                summary = format!("{} {path}, {summary}", code(o.code));
            }
            let text = printable(payload).unwrap_or_else(|| "not text".into());
            Inner {
                summary,
                redacted: false,
                nodes: vec![Node::new("application payload").value(text).hex(payload)],
            }
        }
    }
}

type Part = (String, bool, Node);

fn field(n: u32, name: &str) -> Node {
    Node::new(&format!("{n} {name}"))
}

/// A payload that its parser refuses. The bytes to the device can hold a key.
fn malformed(what: &str, payload: &[u8], secret: bool) -> Part {
    let len = count(payload.len(), "byte");
    let n = Node::new(what);
    let n = if secret {
        n.value(format!("malformed, {len}, redacted"))
    } else {
        n.value(format!("malformed, {len}")).hex(payload)
    };
    (format!("malformed {what}, {len}"), secret, n)
}

fn ctl_up(payload: &[u8]) -> Part {
    let Ok(c) = CtlUp::decode(payload) else {
        return malformed("ctl-up", payload, false);
    };
    let mut text = format!("ctl-up n {}", c.n);
    let mut n = Node::new("ctl-up").with([
        field(1, "n").value(c.n),
        field(2, "home record version").value(c.home_version),
    ]);
    if c.release {
        text += ", release";
        n.children
            .push(field(3, "release").value("the device deletes this binding"));
    }
    if let Some(m) = c.max_msg {
        text += &format!(", limit {m}");
        n.children.push(field(4, "limit").value(m));
    }
    if let Some(r) = c.claim_result {
        text += &format!(", claim result {}", r as u8);
        n.children
            .push(field(5, "claim result").value(format!("{r:?}")));
    }
    (text, false, n)
}

fn ctl_down(payload: &[u8]) -> Part {
    let Ok(c) = CtlDown::decode(payload) else {
        return malformed("ctl-down", payload, true);
    };
    let mut text = Vec::new();
    let mut n = Node::new("ctl-down");
    if c.rekey {
        text.push("rekey".to_owned());
        n.children.push(field(1, "rekey").value("start key update"));
    }
    if let Some(h) = &c.home {
        text.push(format!(
            "home record version {} {}",
            h.version,
            h.name.as_str()
        ));
        let mut home = field(2, "home record").with([
            field(1, "version").value(h.version),
            field(2, "server name").value(h.name.as_str()),
        ]);
        let keys = h.cred_r.iter().map(|c| field(3, "CRED_R").hex(c));
        home.children.extend(keys);
        n.children.push(home);
    }
    if c.claim_code.is_some() {
        text.push("claim code (redacted)".into());
        n.children
            .push(field(3, "claim code").value("16 bytes, redacted"));
    }
    if text.is_empty() {
        text.push("(empty)".into());
        n = n.value("(empty)");
    }
    let text = format!("ctl-down {}", text.join(", "));
    (text, c.claim_code.is_some(), n)
}

fn fw_status(payload: &[u8]) -> Part {
    let Ok(s) = FwStatus::decode(payload) else {
        return malformed("fw-status", payload, false);
    };
    let mut text = format!("fw-status sequence {}, state {:?}", s.sequence, s.state);
    let mut n = Node::new("fw-status").with([
        field(1, "sequence number").value(s.sequence),
        field(2, "state").value(format!("{} {:?}", s.state as u8, s.state)),
    ]);
    if let Some(r) = &s.running {
        n.children.push(field(3, "running image digest").hex(r));
    }
    if let Some(b) = s.blocks {
        text += &format!(", {}", count(b as usize, "block"));
        n.children.push(field(4, "verified blocks").value(b));
    }
    if let Some(e) = s.error {
        text += &format!(", error {e}");
        n.children.push(field(5, "error code").value(e));
    }
    (text, false, n)
}

fn fw_down(payload: &[u8]) -> Part {
    if let Ok(o) = FwOffer::decode(payload) {
        let envelope = count(o.envelope.len(), "byte");
        let mut n = Node::new("fw-offer")
            .with([field(1, "SUIT envelope").value(format!("{envelope}, not decoded"))]);
        if o.cek.is_some() {
            n.children
                .push(field(2, "content key").value("16 bytes, redacted"));
        }
        if let Some(i) = o.install {
            n.children.push(field(3, "install").value(format!("{i:?}")));
        }
        if let Some(h) = o.server_check_h {
            n.children
                .push(field(4, "server check").value(format!("{h} h")));
        }
        return (
            format!("fw-offer, SUIT envelope of {envelope}"),
            o.cek.is_some(),
            n,
        );
    }
    let Ok(c) = FwControl::decode(payload) else {
        return malformed("firmware message", payload, true);
    };
    let n = Node::new("fw-control").with([
        field(1, "action").value(format!("{:?}", c.action)),
        field(2, "sequence number").value(c.sequence),
    ]);
    let text = format!("fw-control {:?}, sequence {}", c.action, c.sequence);
    (text, false, n)
}

/// `message_1` by its fixed layout (Section 8.2 of the specification).
fn message_1(m: &[u8]) -> (String, Node) {
    let eid = eid_hs(m);
    let mut n = Node::new("EDHOC").value("message_1").hex(m);
    let text = match m {
        [method, suite, 0x58, 0x20, rest @ ..]
            if rest.len() > 32 && *method < 24 && *suite < 24 =>
        {
            let (g_x, rest) = rest.split_at(32);
            let (c_i, ead) = rest.split_at(1);
            let expected = |v: u8, x: u8| {
                let note = if v == x { "" } else { ", not of version 1" };
                format!("{v}{note}")
            };
            n.children.extend([
                Node::new("method").value(expected(*method, EDHOC_METHOD)),
                Node::new("suite").value(expected(*suite, EDHOC_SUITE)),
                Node::new("G_X").hex(g_x),
                Node::new("C_I").hex(c_i),
                Node::new("EAD").value(if ead.is_empty() { "absent" } else { "present" }),
            ]);
            format!("C_I {}, ", hex::encode(c_i))
        }
        _ => {
            n.children
                .push(Node::new("note").value("not the layout of version 1"));
            "unknown layout, ".into()
        }
    };
    n.children.push(Node::new("EID_hs").hex(eid.as_slice()));
    let eid = hex::encode(eid.as_slice());
    (format!("EDHOC message_1, {text}EID_hs {eid}"), n)
}

fn message_2(m: &[u8]) -> Node {
    let n = Node::new("EDHOC").value("message_2").hex(m);
    match transport::canonical_bstr(m) {
        Some(b) if b.len() > 32 => {
            let rest = count(b.len() - 32, "byte");
            n.with([
                Node::new("G_Y").hex(&b[..32]),
                Node::new("ciphertext").value(format!(
                    "{rest}, not decrypted (a key log has no EDHOC keys)"
                )),
            ])
        }
        _ => n.with([Node::new("note").value("not the layout of version 1")]),
    }
}

/// "2.04"
fn code_number(c: u8) -> String {
    format!("{}.{:02}", c >> 5, c & 31)
}

pub(crate) fn code(c: u8) -> String {
    let name = match c {
        0x01 => " GET",
        CODE_POST => " POST",
        0x03 => " PUT",
        0x04 => " DELETE",
        0x41 => " Created",
        0x42 => " Deleted",
        CODE_CHANGED => " Changed",
        CODE_CONTENT => " Content",
        CODE_BAD_REQUEST => " Bad Request",
        CODE_UNAUTHORIZED => " Unauthorized",
        CODE_BAD_OPTION => " Bad Option",
        0x83 => " Forbidden",
        CODE_NOT_FOUND => " Not Found",
        CODE_METHOD_NOT_ALLOWED => " Method Not Allowed",
        CODE_CONFLICT => " Conflict",
        CODE_UNSUPPORTED_FORMAT => " Unsupported Content-Format",
        CODE_INTERNAL_ERROR => " Internal Server Error",
        _ => "",
    };
    code_number(c) + name
}

fn options<'a>(body: &Body<'a>) -> impl Iterator<Item = Node> + use<'a> {
    body.options().map(|(number, value)| {
        let name = match number {
            OPT_OBSERVE => " Observe",
            OPT_OSCORE => " OSCORE",
            OPT_URI_PATH => " Uri-Path",
            OPT_CONTENT_FORMAT => " Content-Format",
            15 => " Uri-Query",
            17 => " Accept",
            OPT_EDHOC => " EDHOC",
            OPT_BLOCK2 => " Block2",
            OPT_BLOCK1 => " Block1",
            OPT_ECHO => " Echo",
            _ => "",
        };
        let n = Node::new(&format!("option {number}{name}")).hex(value);
        match number {
            OPT_URI_PATH | 15 => match printable(value) {
                Some(text) => n.value(text),
                None => n,
            },
            OPT_CONTENT_FORMAT | 17 if value.len() <= 4 => {
                let v = value.iter().fold(0u32, |a, b| a << 8 | u32::from(*b));
                n.value(match v {
                    0 => "0 (text/plain)".into(),
                    60 => "60 (application/cbor)".into(),
                    64 => "64 (application/edhoc+cbor-seq)".into(),
                    65 => "65 (application/cid-edhoc+cbor-seq)".into(),
                    _ => v.to_string(),
                })
            }
            _ if value.is_empty() => n.value("(empty)"),
            _ => n,
        }
    })
}
