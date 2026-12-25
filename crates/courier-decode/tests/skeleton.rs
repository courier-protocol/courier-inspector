use courier_capture::{read_all, Recording};
use courier_decode::{check_shape, decode, escape, DecodeError, Input, Options, Stream};
use serde_json::Value;

fn text(name: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
    std::fs::read_to_string(dir.join(name)).unwrap()
}
fn recording(name: &str) -> Recording {
    read_all(text(name).as_bytes()).unwrap()
}
fn input(name: &str) -> Input {
    Input {
        name: name.into(),
        recording: recording(name),
    }
}

const GW: &str = "sim/first-contact/gw-0.courier.jsonl";
const SRV: &str = "sim/first-contact/srv-0.courier.jsonl";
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
fn one_item_per_record_in_one_timeline() {
    let (gw, srv) = (recording(GW), recording(SRV));
    let n = gw.records.len() + srv.records.len();
    let d = decode(vec![input(GW), input(SRV)], Options::default()).unwrap();
    assert_eq!(d.items.len(), n);
    assert!(d.items.windows(2).all(|w| w[0].t_ms <= w[1].t_ms));
    check_shape(&d.to_json()).unwrap();
    check_shape(&d.items[0].to_json(false)).unwrap();

    let mut stream = Stream::new(GW, &gw.header);
    let records = gw.records.into_iter();
    let items: Vec<_> = records.flat_map(|(l, r)| stream.push(l, r)).collect();
    assert!(items.iter().enumerate().all(|(i, x)| x.id == i));
}

#[test]
fn clocks_and_escapes() {
    let mut other = input(HAND);
    other.recording.header.clock = courier_capture::Clock::Unix { start_ms: u64::MAX };
    let e = decode(vec![input(GW), other], Options::default()).err();
    assert_eq!(e, Some(DecodeError::Clocks));
    assert_eq!(escape("a b\u{1b}\u{202e}<"), "a b\\u{1b}\\u{202e}<");
}
