//! Recordings that the test makes, with keys that it chose. They hold content that no sample has:
//! firmware messages, a claim code, damaged and unusual messages.

mod common;

use common::{has, nodes};
use courier_capture::keylog::Entry;
use courier_capture::{hex, Bytes, Clock, Event, Header, Record, Recording, Role};
use courier_core::cbor::{CtlDown, CtlUp, HomeRecord, ServerName};
use courier_core::coap::{assemble, Body, BodyBuilder, CODE_CHANGED, CODE_POST};
use courier_core::frame::Segmenter;
use courier_core::fw::{FwAction, FwControl, FwOffer, FwState, FwStatus};
use courier_decode::{check_shape, decode, Decoded, Input, Item, Options};
use courier_security::keys::Direction::{self, Downlink, Uplink};
use courier_security::oscore::OscoreContext;
use courier_security::ContextSet;

const CTL: &[&str] = &[".well-known", "courier"];
const FW: &[&str] = &[".well-known", "courier", "fw"];
const SECRET: [u8; 16] = *b"\xa0\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8\xa9\xaa\xab\xac\xad\xae\xaf";

fn entry(seed: u8) -> Entry {
    let mut keys = [0; 56];
    for (i, k) in keys.iter_mut().enumerate() {
        *k = (i as u8).wrapping_mul(7) ^ seed;
    }
    Entry {
        message_1_hash: [seed; 32],
        c_i: vec![0],
        c_r: vec![seed; 4],
        kid_i: vec![seed; 8],
        keys,
    }
}

fn body(path: &[&str], payload: &[u8]) -> Vec<u8> {
    encoded(|b| BodyBuilder::new(b).path(path).payload(payload).unwrap())
}

fn encoded(f: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
    let mut out = [0; 1152];
    let n = f(&mut out);
    out[..n].to_vec()
}

/// A protected request and the response to it.
fn exchange(
    e: &Entry,
    dir: Direction,
    index: u32,
    token: &[u8],
    request: &[u8],
    answer: &[u8],
) -> [Vec<u8>; 2] {
    let c = OscoreContext::derived(&ContextSet::from_bytes(&e.keys), dir, index);
    let (request, answer) = (Body::parse(request).unwrap(), Body::parse(answer).unwrap());
    let request = encoded(|b| c.protect_request(CODE_POST, &request, b).unwrap());
    let answer = encoded(|b| c.protect_response(CODE_CHANGED, &answer, b).unwrap());
    [
        encoded(|b| assemble(b, CODE_POST, token, &request).unwrap()),
        encoded(|b| assemble(b, CODE_CHANGED, token, &answer).unwrap()),
    ]
}

struct Tape {
    r: Recording,
    num: u8,
}

impl Tape {
    fn new() -> Tape {
        let header = Header {
            role: Role::Gateway,
            clock: Clock::Unix { start_ms: 1000 },
            node: "gw\u{1b}[31m".into(),
            tool: "test".into(),
            keylog: false,
        };
        let r = Recording {
            header,
            records: Vec::new(),
            cut: false,
            closed: true,
            truncated: false,
            bad_lines: 0,
        };
        Tape { r, num: 0 }
    }
    fn event(&mut self, event: Event) {
        let t = self.r.records.len() as u64;
        self.r.records.push((t + 2, Record { t, event }));
    }
    fn frame(&mut self, up: bool, data: &[u8]) {
        let frame = Bytes::cut(data, 512);
        let conn = 1;
        self.event(if up {
            Event::Rx { conn, frame }
        } else {
            Event::Tx { conn, frame }
        });
    }
    fn message(&mut self, up: bool, entry: u8, msg: &[u8]) {
        let mut out = [0; 512];
        self.num = (self.num + 1) & 15;
        let mut s = Segmenter::new(msg, entry, self.num, 185).unwrap();
        while let Some(n) = s.next_frame(&mut out) {
            self.frame(up, &out[..n]);
        }
    }
    fn decode(self, keys: Vec<Entry>) -> Decoded {
        let input = Input {
            name: "tape".into(),
            recording: self.r,
        };
        let d = decode(vec![input], Options { keys }).unwrap();
        check_shape(&d.to_json()).unwrap();
        d
    }
}

fn messages(d: &Decoded) -> Vec<&Item> {
    d.items.iter().filter(|i| i.kind == "message").collect()
}

/// A content key and a claim code never enter an item, also not from a malformed message or
/// from a response whose request the tool cannot read.
#[test]
fn secrets_are_redacted() {
    let e = entry(1);
    let up = CtlUp {
        n: 7,
        ..CtlUp::default()
    };
    let up = encoded(|b| up.encode(b).unwrap());
    let claim = CtlDown {
        claim_code: Some(SECRET),
        ..CtlDown::default()
    };
    let claim = encoded(|b| claim.encode(b).unwrap());
    let offer = FwOffer {
        envelope: &[9; 40],
        cek: Some(SECRET),
        install: None,
        server_check_h: Some(96),
    };
    let offer = encoded(|b| offer.encode(b).unwrap());
    let broken = |b: &[u8]| [b, &[0]].concat();
    let (ctl, bad_claim) = (body(CTL, &up), body(&[], &broken(&claim)));
    let mut t = Tape::new();
    let pairs = [
        exchange(&e, Uplink, 0, &[1, 1], &ctl, &body(&[], &claim)),
        exchange(&e, Uplink, 1, &[1, 2], &ctl, &bad_claim),
        exchange(
            &e,
            Downlink,
            0,
            &[1; 8],
            &body(CTL, &claim),
            &body(&[], &up),
        ),
    ];
    for (i, [request, response]) in pairs.iter().enumerate() {
        t.message(i < 2, 0, request);
        t.message(i >= 2, 0, response);
    }
    for (i, p) in [&offer, &broken(&offer)].into_iter().enumerate() {
        let [request, _] = exchange(&e, Downlink, 1 + i as u32, &[2; 8], &body(FW, p), &[]);
        t.message(false, 0, &request);
    }
    // The request is damaged. Its `kid` still gives the context of the response.
    for (i, p) in [&claim, &offer].into_iter().enumerate() {
        let (index, token) = (2 + i as u32, [3, i as u8]);
        let [mut request, response] = exchange(&e, Uplink, index, &token, &ctl, &body(&[], p));
        *request.last_mut().unwrap() ^= 1;
        t.message(true, 0, &request);
        t.message(false, 0, &response);
    }
    let d = t.decode(vec![e]);
    let m = messages(&d);
    let redacted = m.iter().filter(|i| has(i, "redacted"));
    let redacted: Vec<&str> = redacted.map(|i| i.summary.as_str()).collect();
    assert_eq!(redacted.len(), 7, "{redacted:?}");
    assert!(redacted[0].ends_with("; ctl-down claim code (redacted)"));
    assert!(redacted[1].contains("malformed ctl-down, "));
    assert_eq!(redacted[3], "fw-offer, SUIT envelope of 40 bytes");
    assert!(redacted[4].starts_with("malformed firmware message"));
    assert!(redacted[5].contains("claim code") && redacted[6].contains("fw-offer"));
    let mut all = d.to_json().to_string() + &d.summary_text();
    d.items.iter().for_each(|i| all += &i.row(0));
    assert!(!all.contains(&hex::encode(&SECRET)[..16]));
    assert_eq!(m.iter().filter(|i| has(i, "error")).count(), 2);
}

#[test]
fn control_and_firmware_fields() {
    let e = entry(1);
    let home = HomeRecord {
        version: 3,
        name: ServerName::new("new.example.com").unwrap(),
        cred_r: [[5; 20].into_iter().collect()].into_iter().collect(),
    };
    let down = CtlDown {
        rekey: true,
        home: Some(home),
        claim_code: None,
    };
    let up = CtlUp {
        n: 7,
        home_version: 2,
        release: true,
        max_msg: Some(1152),
        claim_result: None,
    };
    let status = FwStatus {
        sequence: 12,
        state: FwState::Loading,
        running: Some([6; 8]),
        blocks: Some(1),
        error: Some(-4),
    };
    let control = FwControl {
        action: FwAction::Activate,
        sequence: 12,
    };
    let down = body(&[], &encoded(|b| down.encode(b).unwrap()));
    let up = body(CTL, &encoded(|b| up.encode(b).unwrap()));
    let status = body(FW, &encoded(|b| status.encode(b).unwrap()));
    let control = body(FW, &encoded(|b| control.encode(b).unwrap()));
    let mut t = Tape::new();
    let [a, b] = exchange(&e, Uplink, 0, &[1, 1], &up, &down);
    t.message(true, 0, &a);
    t.message(false, 0, &b);
    let [a, b] = exchange(&e, Uplink, 1, &[1, 2], &status, &[]);
    t.message(true, 0, &a);
    t.message(false, 0, &b);
    let [a, _] = exchange(&e, Downlink, 0, &[1; 8], &control, &[]);
    t.message(false, 0, &a);
    let d = t.decode(vec![e]);
    let m = messages(&d);
    let s: Vec<&str> = m.iter().map(|i| i.summary.as_str()).collect();
    assert_eq!(s[0], "ctl-up n 7, release, limit 1152");
    assert!(s[1].ends_with("; ctl-down rekey, home record version 3 new.example.com"));
    assert_eq!(
        s[2],
        "fw-status sequence 12, state Loading, 1 block, error -4"
    );
    assert!(s[3].ends_with("; firmware resource, no payload"));
    assert_eq!(s[4], "fw-control Activate, sequence 12");
    assert!(m.iter().all(|i| i.flags == ["decrypted"]));
    let all = nodes(&m[1].tree);
    let cred = all.iter().find(|n| n.label == "3 CRED_R").unwrap();
    assert_eq!(cred.hex, Some("05".repeat(20)));
}

/// A recording can start long after the handshake. The tables of a context set have a limit.
#[test]
fn high_indexes() {
    let e = entry(1);
    let mut t = Tape::new();
    // Each index but the last is within the table that the message before it made.
    for (i, index) in [3000, 4095, 4222, 60_000].into_iter().enumerate() {
        let token = [1, i as u8];
        let [a, _] = exchange(&e, Uplink, index, &token, &body(&["m"], b"x"), &[]);
        t.message(true, 0, &a);
    }
    let d = t.decode(vec![entry(2), e]);
    let m = messages(&d);
    let open: Vec<bool> = m.iter().map(|i| has(i, "decrypted")).collect();
    assert_eq!(open, [true, true, true, false]);
    let all = nodes(&m[1].tree);
    let context = all.iter().find(|n| n.label == "context").unwrap();
    let text = "context set 01010101, uplink index 4095";
    assert_eq!(context.value.as_deref(), Some(text));
}

/// Two devices use the same token. The verification finds the right request.
#[test]
fn equal_tokens() {
    let (e, f) = (entry(1), entry(2));
    let app = |text: &str| (body(&["m"], text.as_bytes()), body(&[], text.as_bytes()));
    let ((a, x), (b, y), (c, z)) = (app("one"), app("two"), app("no"));
    let [a, x] = exchange(&e, Uplink, 0, &[7, 7], &a, &x);
    let [b, y] = exchange(&f, Uplink, 0, &[7, 7], &b, &y);
    let [_, z] = exchange(&f, Uplink, 1, &[8, 8], &c, &z);
    let mut t = Tape::new();
    for (up, m) in [
        (true, &a),
        (true, &b),
        (false, &y),
        (false, &x),
        (false, &z),
    ] {
        t.message(up, 0, m);
    }
    let d = t.decode(vec![e, f]);
    let m = messages(&d);
    for (response, request, text) in [(3, 0, "\"one\""), (2, 1, "\"two\"")] {
        assert!(m[response].summary.ends_with(text));
        let link = m[response].links.iter().find(|l| l.rel == "request");
        assert_eq!(link.unwrap().id, m[request].id);
        assert_eq!(m[response].device, m[request].device);
    }
    let last = "protected response; encrypted, request not in the recording";
    assert_eq!(m[4].summary, last);
    assert_eq!(m[4].flags, ["nokey"]);
}

#[test]
fn changed_message() {
    let e = entry(1);
    let [mut a, _] = exchange(&e, Uplink, 0, &[7, 7], &body(&["m"], b"one"), &[]);
    *a.last_mut().unwrap() ^= 1;
    let mut t = Tape::new();
    t.message(true, 0, &a);
    let d = t.decode(vec![e]);
    let m = messages(&d)[0];
    let text = "encrypted, no key of the key log verifies this message";
    assert!(m.summary.ends_with(text));
    assert_eq!(m.flags, ["nokey", "error"]);
    assert_eq!(d.summary.problems, [m.id]);
}

#[test]
fn unusual_frames_and_connections() {
    let mut t = Tape::new();
    let connected = |conn| Event::Connected {
        addr: [1; 6],
        conn,
        att_mtu: 247,
    };
    t.event(connected(1));
    t.frame(true, &[0x21, 0, 0xff, 0xff, 1]); // longer than the limit
    t.frame(true, &[0x01, 1]);
    t.frame(true, &[0x22, 0, 0, 9, 1]);
    t.frame(true, &[0x03, 2]); // another number
    t.frame(true, &[]);
    t.frame(true, &[0x23, 0, 0, 9, 1]);
    t.event(connected(1)); // the handle again
    t.frame(true, &[0x23, 0, 0, 1, 0xff]); // no CoAP
    t.message(true, 254, &[0xff; 40]); // no `info`
    t.message(true, 255, b"claim");
    t.message(false, 0, &[0x00, 0x81]); // unprotected 4.01
    t.message(true, 0, &[0x00, 0x01]); // GET without protection
    t.frame(true, &[0x20; 600]);
    t.event(Event::Mark {
        text: "a\u{1b}[31m\u{202e}<b>".into(),
    });
    for conn in 0..5000 {
        t.event(connected(conn));
        let frame = Bytes::cut(&[0x21, 0, 0, 9], 512);
        t.event(Event::Rx { conn, frame });
    }
    let d = t.decode(Vec::new());
    let m = messages(&d);
    let s: Vec<&str> = m.iter().map(|i| i.summary.as_str()).take(9).collect();
    assert!(s[0].ends_with("it is longer than 1152 bytes"), "{s:?}");
    assert!(s[1].ends_with("a segment has another number"));
    assert!(s[2].ends_with("the connection ended"));
    assert_eq!(s[3], "malformed CoAP message");
    assert_eq!(s[4], "malformed info: Malformed");
    assert_eq!(s[5], "claim message, not decoded in version 1");
    assert_eq!(s[6], "unprotected 4.01, a hint for recovery");
    let text = "0.01 GET, not expected in version 1 of the protocol";
    assert_eq!(s[7], text);
    let mark = d.items.iter().find(|i| i.kind == "mark").unwrap();
    assert_eq!(mark.summary, "a\\u{1b}[31m\\u{202e}<b>");
    assert!(d.items.iter().any(|i| has(i, "cut")));
    let empty = "malformed frame: Empty";
    assert!(d.items.iter().any(|i| i.summary == empty));
}
