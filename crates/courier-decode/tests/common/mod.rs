#![allow(dead_code)]

use courier_capture::{keylog, read_all, Recording};
use courier_decode::{decode, Decoded, Input, Item, Node, Options};

pub const SCENARIOS: [&str; 7] = [
    "first-contact",
    "offline-gateway",
    "downlink",
    "no-consent",
    "lossy-link",
    "two-gateways",
    "key-update",
];

pub fn text(name: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
    std::fs::read_to_string(dir.join(name)).unwrap()
}

pub fn recording(name: &str) -> Recording {
    read_all(text(name).as_bytes()).unwrap()
}

pub fn input(name: &str) -> Input {
    Input {
        name: name.into(),
        recording: recording(name),
    }
}

/// Files of a scenario, the gateways first.
pub fn files(scenario: &str) -> Vec<String> {
    let nodes: &[&str] = match scenario {
        "two-gateways" => &["gw-0", "gw-1", "srv-0"],
        _ => &["gw-0", "srv-0"],
    };
    let file = |n: &&str| format!("sim/{scenario}/{n}.courier.jsonl");
    nodes.iter().map(file).collect()
}

pub fn keys(scenario: &str) -> Vec<keylog::Entry> {
    let log = keylog::read(text(&format!("sim/{scenario}/keys.txt")).as_bytes()).unwrap();
    assert_eq!(log.bad_lines, 0);
    log.entries
}

/// Decodes a scenario, with the key log of `keys_of`.
pub fn sample(scenario: &str, keys_of: Option<&str>) -> Decoded {
    let inputs = files(scenario).iter().map(|f| input(f)).collect();
    let keys = keys_of.map_or(Vec::new(), keys);
    decode(inputs, Options { keys }).unwrap()
}

pub fn has(i: &Item, flag: &str) -> bool {
    i.flags.contains(&flag)
}

/// All nodes of a tree.
pub fn nodes(n: &Node) -> Vec<&Node> {
    let mut out = vec![n];
    out.extend(n.children.iter().flat_map(nodes));
    out
}

/// Payloads of the applications in the messages of an item.
pub fn payloads(i: &Item) -> Vec<Vec<u8>> {
    let all = nodes(&i.tree);
    let all = all.iter().filter(|n| n.label == "application payload");
    all.map(|n| courier_capture::hex::decode(n.hex.as_ref().unwrap()).unwrap())
        .collect()
}
