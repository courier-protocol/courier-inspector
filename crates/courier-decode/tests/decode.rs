//! The decoder on the samples. The payloads come from the scenarios of `courier-record`.

mod common;

use common::*;
use courier_decode::{
    check_shape, decode, escape, DecodeError, Dir, Filter, Item, Options, Stream,
};
use serde_json::Value;

const GW: &str = "sim/first-contact/gw-0.courier.jsonl";
const HAND: &str = "hand/minimal.courier.jsonl";

#[test]
fn hand_made_samples() {
    let r = recording(HAND);
    assert!(r.closed && !r.cut && r.bad_lines == 0);
    let items: Value = serde_json::from_str(&text("hand/items.json")).unwrap();
    check_shape(&items).unwrap();
    // The check rejects changes.
    type Change = fn(&mut Value);
    let changes: [Change; 9] = [
        |v| v["version"] = 2.into(),
        |v| v["items"][0]["id"] = 1.into(),
        |v| v["items"][0]["kind"] = "other".into(),
        |v| v["items"][0]["conn"] = "1".into(),
        |v| v["items"][0]["summary"] = "\u{1b}[31m".into(),
        |v| v["items"][0]["new"] = 1.into(),
        |v| drop(v["items"][0].as_object_mut().unwrap().remove("eid")),
        |v| v["items"][0]["tree"]["hex"] = "0".into(),
        |v| v["summary"]["problems"] = vec![1_000_000].into(),
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut v = items.clone();
        change(&mut v);
        assert!(check_shape(&v).is_err(), "change {i}");
    }
}

#[test]
fn shape_of_every_sample() {
    for s in SCENARIOS {
        for keys in [None, Some(s), Some("key-update")] {
            let d = sample(s, keys);
            check_shape(&d.to_json()).unwrap_or_else(|e| panic!("{s}: {e}"));
            assert!(d.items.windows(2).all(|w| w[0].t_ms <= w[1].t_ms));
            for i in &d.items {
                check_shape(&i.to_json(false)).unwrap();
                assert!(i.kind != "note", "{s}: {}", i.summary);
            }
        }
    }
}

fn of_kind<'a>(items: &'a [Item], kind: &'a str) -> impl Iterator<Item = &'a Item> {
    items.iter().filter(move |i| i.kind == kind)
}

/// Acceptance 1: a recording without keys.
#[test]
fn without_keys_the_content_is_encrypted() {
    let d = sample("first-contact", None);
    let m: Vec<&Item> = of_kind(&d.items, "message").collect();
    assert_eq!(
        m[0].summary,
        "info: iot.example.com EID 0da3a26afa80, limit 512, blob"
    );
    assert_eq!(m[0].server.as_deref(), Some("iot.example.com"));
    assert!(m[1].summary.starts_with("EDHOC message_1, C_I 00"));
    assert_eq!((m[1].len, m[1].dir), (Some(63), Some(Dir::Up)));
    assert_eq!(
        m[2].summary,
        format!("EDHOC message_2, response to #{}", m[1].id)
    );
    assert_eq!((m[2].len, m[2].dir), (Some(56), Some(Dir::Down)));
    assert!(m[3].summary.starts_with("combined request, C_R f693e57b"));
    assert_eq!(m.len(), 9);
    for i in &m[3..] {
        assert!(
            i.summary.ends_with("encrypted, no key log"),
            "{}",
            i.summary
        );
        assert!(has(i, "nokey") && !has(i, "error"));
    }
    assert!(d.items.iter().all(|i| !has(i, "decrypted")));
    assert!(d.items.iter().all(|i| payloads(i).is_empty()));
    let text = d.summary_text();
    assert!(text.contains("The content of protected messages is encrypted"));
    assert!(!d.to_json().to_string().contains("temperature"));
    assert_eq!(
        (d.summary.messages_nokey, d.summary.messages_decrypted),
        (6, 0)
    );
}

/// Acceptance 2: every protected message of every scenario is open with the key log of the
/// scenario. The payloads are those that the applications of the simulator sent.
#[test]
fn with_keys_the_payloads_are_those_of_the_simulator() {
    let long = "x".repeat(600);
    for (s, up, down) in [
        (
            "first-contact",
            &["temperature 21.5"][..],
            &["re:temperature 21.5"][..],
        ),
        ("offline-gateway", &["door open"], &["re:door open"]),
        ("downlink", &["did:battery?"], &["battery?"]),
        ("no-consent", &[], &[]),
        (
            "lossy-link",
            &[&long, "after the long one"],
            &["re:after the long one"],
        ),
        ("two-gateways", &["seen twice"], &["re:seen twice"]),
        (
            "key-update",
            &["with the old keys", "with the new keys"],
            &["re:with the old keys", "re:with the new keys"],
        ),
    ] {
        let d = sample(s, Some(s));
        for i in &d.items {
            assert!(!has(i, "nokey"), "{s} #{}: {}", i.id, i.summary);
        }
        let found = |dir| {
            let mut out: Vec<String> = Vec::new();
            for i in of_kind(&d.items, "message").filter(|i| i.dir == Some(dir)) {
                for p in payloads(i) {
                    let p = String::from_utf8(p).unwrap();
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
            out.sort();
            out
        };
        let sorted = |x: &[&str]| {
            let mut x: Vec<String> = x.iter().map(|x| x.to_string()).collect();
            x.sort();
            x
        };
        assert_eq!(found(Dir::Up), sorted(up), "{s}");
        assert_eq!(found(Dir::Down), sorted(down), "{s}");
        // The server alone has the same content.
        let server = input(files(s).last().unwrap());
        let server = decode(vec![server], Options { keys: keys(s) }).unwrap();
        let all: Vec<Vec<u8>> = server.items.iter().flat_map(payloads).collect();
        for p in up.iter().chain(down) {
            assert!(all.iter().any(|x| x == p.as_bytes()), "{s}: {p}");
        }
    }
    // The answer to the long payload is above the limit of the device, 512 bytes. The server
    // sends 5.00 in its place.
    let d = sample("lossy-link", Some("lossy-link"));
    let mut down = of_kind(&d.items, "message").filter(|i| i.dir == Some(Dir::Down));
    assert!(down.any(|i| i.summary.starts_with("5.00 to #")));

    let d = sample("first-contact", Some("first-contact"));
    let ctl = d.items.iter().find(|i| i.summary.contains("; ctl-up n 16"));
    assert!(ctl.is_some_and(|i| i.summary.starts_with("combined request")));
    let device = &d.summary.devices_with_keys[0];
    assert_eq!((device.eids, device.addresses), (1, 1));
    assert_eq!(d.summary.eids_without_keys, 0);
}

/// Acceptance 3: the key log of another device.
#[test]
fn keys_of_another_scenario() {
    let d = sample("first-contact", Some("lossy-link"));
    assert_eq!(d.summary.messages_nokey, 6);
    for i in &d.items {
        assert!(!has(i, "decrypted") && payloads(i).is_empty());
        if has(i, "nokey") {
            assert!(has(i, "error"));
        }
    }
    let text = d.summary_text();
    assert!(
        text.contains("no key of the key log verifies this message"),
        "{text}"
    );
}

/// Acceptance 4.
#[test]
fn offline_time() {
    let d = sample("offline-gateway", Some("offline-gateway"));
    let has_it = |i: &&Item| payloads(i).iter().any(|p| p == b"door open");
    let ble = of_kind(&d.items, "message").find(has_it).unwrap();
    let sync = of_kind(&d.items, "request").find(has_it).unwrap();
    assert!(ble
        .links
        .iter()
        .any(|l| (l.id, l.rel) == (sync.id, "same-bytes")));
    assert!(sync
        .links
        .iter()
        .any(|l| (l.id, l.rel) == (ble.id, "same-bytes")));
    let online = |text: &str| {
        let all = of_kind(&d.items, "online");
        all.filter(|i| i.summary == text).last().unwrap().t_ms
    };
    let offline = online("the gateway is online") - online("the gateway is offline");
    assert!(offline >= 4 * 3_600_000);
    // The uplink arrived within the first minute of the offline time.
    assert!((offline - 60_000..offline + 60_000).contains(&(sync.t_ms - ble.t_ms)));
}

/// Acceptance 5.
#[test]
fn problems_of_a_refused_server() {
    let d = sample("no-consent", None);
    let problems: Vec<&str> = d
        .summary
        .problems
        .iter()
        .map(|p| d.items[*p].summary.as_str())
        .collect();
    assert_eq!(problems.len(), 2);
    assert!(problems[0].starts_with("consent request failed"));
    assert!(problems[1].starts_with("NACK reason 2 for message 1"));
    assert_eq!(d.summary.servers[0].consent, "failed");
    let text = d.summary_text();
    assert!(problems.iter().all(|p| text.contains(p)));
}

/// Acceptance 6.
#[test]
fn one_message_through_two_gateways() {
    let d = sample("two-gateways", None);
    let mut found = 0;
    for i in of_kind(&d.items, "message") {
        for l in i.links.iter().filter(|l| l.rel == "same-bytes") {
            let other = &d.items[l.id];
            if other.kind == "message" && other.src != i.src {
                assert_eq!(other.msg_id, i.msg_id);
                assert!(i.msg_id.is_some());
                found += 1;
            }
        }
    }
    assert!(found >= 2);
}

#[test]
fn lost_segments() {
    let d = sample("lossy-link", None);
    let lost: Vec<&Item> = d.items.iter().filter(|i| has(i, "incomplete")).collect();
    assert_eq!(lost.len(), 2);
    for i in lost {
        assert!(has(i, "error") && i.len == Some(627));
        assert!(i.links.iter().all(|l| l.rel == "segment"));
    }
    assert_eq!(d.summary.failed_attempts, 2);
}

/// The items of a growing file equal those of the complete file, except the links to later
/// items.
#[test]
fn stream_equals_decode() {
    for s in SCENARIOS {
        let file = &files(s)[0];
        let whole = decode(vec![input(file)], Options { keys: keys(s) }).unwrap();
        let r = recording(file);
        let mut stream = Stream::new(file, &r.header);
        stream.add_keys(keys(s));
        let mut items = Vec::new();
        for (line, record) in r.records {
            items.extend(stream.push(line, record));
            stream.add_keys(keys(s));
        }
        assert_eq!(items.len(), whole.items.len());
        for (a, b) in items.iter().zip(&whole.items) {
            assert_eq!((a.id, a.kind, a.t_ms), (b.id, b.kind, b.t_ms));
            assert!(a.links.iter().all(|l| l.id < a.id + 3));
            if a.kind == "message" {
                assert_eq!(
                    (&a.summary, &a.flags),
                    (&b.summary, &b.flags),
                    "{s} #{}",
                    a.id
                );
            }
        }
    }
}

#[test]
fn damaged_samples() {
    let d = decode(
        vec![input("damaged/cut-end.courier.jsonl")],
        Options::default(),
    )
    .unwrap();
    let notes: Vec<&str> = of_kind(&d.items, "note").map(|i| &i.summary[..]).collect();
    let end = "the file ends without an end record";
    assert_eq!(notes, ["the last line of the file is cut", end]);
    check_shape(&d.to_json()).unwrap();
    let d = decode(
        vec![input("damaged/bad-line.courier.jsonl")],
        Options::default(),
    )
    .unwrap();
    assert!(d
        .items
        .iter()
        .any(|i| i.summary == "1 bad line in the file"));
    check_shape(&d.to_json()).unwrap();
}

#[test]
fn filter_terms() {
    let d = sample("two-gateways", Some("two-gateways"));
    let t0 = d.summary.t_first_ms;
    let count = |text: &str| {
        let f: Filter = text.parse().unwrap();
        d.items.iter().filter(|i| f.matches(i, t0)).count()
    };
    let all = d.items.len();
    assert_eq!(count(""), all);
    for t in [
        "kind=frame",
        "src=1",
        "conn=2",
        "dir=up",
        "is:decrypted",
        "t>=60.5",
        "MSG",
    ] {
        let (yes, no) = (count(t), count(&format!("-{t}")));
        assert!(yes > 0 && no > 0 && yes + no == all, "{t}");
    }
    assert_eq!(count("src=0") + count("src=1") + count("src=2"), all);
    assert_eq!(count("t>=60.5") + count("t<=60.499"), all);
    assert!(count("kind=message src=1") < count("kind=message"));
    let i = of_kind(&d.items, "message")
        .find(|i| i.summary.contains("seen twice"))
        .unwrap();
    // The sync requests and the server hold the same message.
    let id = i.msg_id.as_ref().unwrap();
    assert!(count(&format!("msg={}", &id[..6])) > count(&format!("msg={id} kind=message")));
    assert!(count(&format!("eid={}", i.eid.as_ref().unwrap().to_uppercase())) > 0);
    assert!(count(&format!("device={}", &i.device.as_ref().unwrap()[..4])) > 0);
    // The two forms of an EID, and `EID_hs` as the summary of `message_1` prints it.
    let i = of_kind(&d.items, "message").find(|i| i.summary.contains("message_1"));
    let (_, full) = i.unwrap().summary.split_once("EID_hs ").unwrap();
    assert_eq!(full.len(), 16);
    assert!(count(&format!("eid={full} kind=message")) > 0);
    assert!(count(&format!("eid={full} kind=adv")) > 0);
    assert_eq!(
        count(&format!("eid={full}")),
        count(&format!("eid={}", &full[..12]))
    );
    assert_eq!(count(&format!("eid={full}00")), 0);
    assert!(count("server=iot.example.com kind=adv") > 0);
    assert_eq!(count("server=example.com"), 0);
    for bad in [
        "-", "kind=x", "src=a", "conn=-1", "dir=left", "eid=xy", "msg=", "is:odd", "t>=x",
        "t<=NaN", "foo=1",
    ] {
        assert!(bad.parse::<Filter>().is_err(), "{bad}");
    }
}

#[test]
fn clocks_and_escapes() {
    let mut other = input(HAND);
    other.recording.header.clock = courier_capture::Clock::Unix { start_ms: u64::MAX };
    let e = decode(vec![input(GW), other], Options::default()).err();
    assert_eq!(e, Some(DecodeError::Clocks));
    assert_eq!(escape("a b\u{1b}\u{202e}<"), "a b\\u{1b}\\u{202e}<");
}

/// Two recordings of one computer often have a request, its `sync` and its response in the same
/// millisecond. The order of the files on the command line has no effect on the three.
#[test]
fn cause_before_effect_in_one_millisecond() {
    for s in SCENARIOS {
        for reverse in [false, true] {
            let mut inputs: Vec<_> = files(s).iter().map(|f| input(f)).collect();
            for (_, r) in inputs.iter_mut().flat_map(|i| &mut i.recording.records) {
                r.t = 7;
            }
            if reverse {
                inputs.reverse();
            }
            let d = decode(inputs, Options::default()).unwrap();
            let mut exchanges = 0;
            for sync in of_kind(&d.items, "sync") {
                let same = sync.links.iter().filter(|l| l.rel == "same-bytes");
                let same: Vec<_> = same.map(|l| &d.items[l.id]).collect();
                let mut requests = same.iter().filter(|i| i.kind == "request");
                // A request that the gateway sent again has no single cause.
                let (Some(request), None) = (requests.next(), requests.next()) else {
                    continue;
                };
                assert!(request.id < sync.id, "{s}: {} {}", request.id, sync.id);
                let response = request.links.iter().find(|l| l.rel == "response");
                assert!(response.is_some_and(|r| sync.id < r.id), "{s}: {}", sync.id);
                exchanges += 1;
            }
            assert!(exchanges > 0 || s == "no-consent", "{s}");
            for src in 0..d.sources.len() {
                let lines: Vec<u64> = d
                    .items
                    .iter()
                    .filter(|i| i.src == src)
                    .map(|i| i.line)
                    .collect();
                assert!(lines.windows(2).all(|w| w[0] <= w[1]), "{s}");
            }
        }
    }
}

/// Files whose exchanges contradict each other still give every item once.
#[test]
fn exchanges_without_a_possible_order() {
    let mut inputs: Vec<_> = files("offline-gateway").iter().map(|f| input(f)).collect();
    let count = inputs
        .iter()
        .map(|i| i.recording.records.len())
        .sum::<usize>();
    let ordered = decode(inputs, Options::default()).unwrap();
    inputs = files("offline-gateway").iter().map(|f| input(f)).collect();
    for i in &mut inputs {
        i.recording.records.iter_mut().for_each(|(_, r)| r.t = 7);
    }
    inputs[1].recording.records.reverse();
    let d = decode(inputs, Options::default()).unwrap();
    assert_eq!(d.items.len(), ordered.items.len());
    assert_eq!(d.sources.iter().map(|s| s.records).sum::<usize>(), count);
    check_shape(&d.to_json()).unwrap();
}
