//! Check of the JSON output against Section 9.4 of the design.

use crate::{FLAGS, KINDS, MAX_DEPTH, MAX_NODES, MAX_SUMMARY, RELATIONS, VERSION};
use serde_json::Value;

type Check = Result<(), String>;

/// Checks the complete output, or a single item with or without its tree.
pub fn check_shape(v: &Value) -> Check {
    if v.get("format").is_none() {
        return item(v, v.get("tree").is_some());
    }
    keys(v, &["format", "version", "sources", "summary", "items"])?;
    same(v, "format", &"courier-inspect".into())?;
    same(v, "version", &VERSION.into())?;
    let sources = list(v, "sources")?;
    for (i, s) in sources.iter().enumerate() {
        source(s, i).map_err(|e| format!("source {i}: {e}"))?;
    }
    summary(&v["summary"]).map_err(|e| format!("summary: {e}"))?;
    let items = list(v, "items")?;
    for (i, x) in items.iter().enumerate() {
        let check = || {
            item(x, true)?;
            same(x, "id", &i.into())?;
            let src = x["src"].as_u64().unwrap_or(u64::MAX);
            ensure(src < sources.len() as u64, "src")?;
            let mut links = list(x, "links")?.iter();
            ensure(
                links.all(|l| l["id"].as_u64().is_some_and(|id| id < items.len() as u64)),
                "link to an unknown item",
            )
        };
        check().map_err(|e| format!("item {i}: {e}"))?;
    }
    let mut problems = list(&v["summary"], "problems")?.iter();
    ensure(
        problems.all(|p| p.as_u64().is_some_and(|p| p < items.len() as u64)),
        "problem that is no item",
    )
}

fn ensure(ok: bool, what: &str) -> Check {
    if ok {
        Ok(())
    } else {
        Err(format!("wrong value: {what}"))
    }
}

/// The object has these keys and no other.
fn keys(v: &Value, names: &[&str]) -> Check {
    let o = v.as_object().ok_or("no object")?;
    if let Some(n) = names.iter().find(|n| !o.contains_key(**n)) {
        return Err(format!("the key {n} is missing"));
    }
    match o.keys().find(|k| !names.contains(&k.as_str())) {
        Some(k) => Err(format!("unknown key {k:?}")),
        None => Ok(()),
    }
}

fn same(v: &Value, key: &str, x: &Value) -> Check {
    ensure(v[key] == *x, key)
}

fn all(v: &Value, names: &[&str], f: impl Fn(&Value) -> bool) -> Check {
    match names.iter().find(|n| !f(&v[**n])) {
        Some(n) => ensure(false, n),
        None => Ok(()),
    }
}

fn list<'a>(v: &'a Value, key: &str) -> Result<&'a [Value], String> {
    v[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("{key} is no array"))
}

fn or_null(f: impl Fn(&Value) -> bool) -> impl Fn(&Value) -> bool {
    move |v| v.is_null() || f(v)
}

fn one_of<'a>(names: &'a [&str]) -> impl Fn(&Value) -> bool + 'a {
    |v| v.as_str().is_some_and(|s| names.contains(&s))
}

/// Escaped text: printable ASCII.
fn text(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.bytes().all(|b| (b' '..=b'~').contains(&b)))
}

fn hex(v: &Value) -> bool {
    let digit = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    v.as_str()
        .is_some_and(|s| s.len() % 2 == 0 && s.bytes().all(digit))
}

fn source(v: &Value, index: usize) -> Check {
    let names = [
        "index",
        "name",
        "role",
        "node",
        "clock",
        "start_ms",
        "records",
        "closed",
        "cut",
        "truncated",
        "bad_lines",
        "keylog",
    ];
    keys(v, &names)?;
    same(v, "index", &index.into())?;
    all(v, &["name", "node"], text)?;
    all(v, &["role"], one_of(&["gateway", "server"]))?;
    all(v, &["clock"], one_of(&["unix", "sim"]))?;
    ensure(v["start_ms"].is_u64() == (v["clock"] == "unix"), "start_ms")?;
    all(v, &["start_ms"], or_null(Value::is_u64))?;
    all(v, &["records", "bad_lines"], Value::is_u64)?;
    let flags = ["closed", "cut", "truncated", "keylog"];
    all(v, &flags, Value::is_boolean)
}

fn summary(v: &Value) -> Check {
    let numbers = [
        "t_first_ms",
        "t_last_ms",
        "keys",
        "eids_without_keys",
        "connections",
        "failed_attempts",
    ];
    let other = ["servers", "devices_with_keys", "messages", "problems"];
    keys(v, &[&numbers[..], &other[..]].concat())?;
    all(v, &numbers, Value::is_u64)?;
    for s in list(v, "servers")? {
        keys(s, &["name", "consent", "syncs", "failed"])?;
        all(s, &["name"], text)?;
        all(s, &["consent"], one_of(&["ok", "failed", "unknown"]))?;
        all(s, &["syncs", "failed"], Value::is_u64)?;
    }
    for d in list(v, "devices_with_keys")? {
        keys(d, &["kid_i", "eids", "addresses"])?;
        all(d, &["kid_i"], hex)?;
        all(d, &["eids", "addresses"], Value::is_u64)?;
    }
    let counts = ["up", "down", "decrypted", "nokey", "plain"];
    keys(&v["messages"], &counts)?;
    all(&v["messages"], &counts, Value::is_u64)?;
    ensure(list(v, "problems")?.len() <= 20, "problems")
}

fn item(v: &Value, with_tree: bool) -> Check {
    let numbers = ["id", "src", "line", "t_ms"];
    let optional = ["dir", "conn", "eid", "server", "device", "msg_id", "len"];
    let other = ["kind", "flags", "summary", "links"];
    let mut names = [&numbers[..], &optional[..], &other[..]].concat();
    if with_tree {
        names.push("tree");
    }
    keys(v, &names)?;
    all(v, &numbers, Value::is_u64)?;
    all(v, &["conn", "len"], or_null(Value::is_u64))?;
    all(v, &["eid", "device", "msg_id"], or_null(hex))?;
    all(v, &["server"], or_null(text))?;
    all(v, &["dir"], or_null(one_of(&["up", "down"])))?;
    all(v, &["kind"], one_of(&KINDS))?;
    all(v, &["summary"], text)?;
    let len = v["summary"].as_str().map_or(0, str::len);
    ensure(len <= MAX_SUMMARY, "summary is too long")?;
    ensure(list(v, "flags")?.iter().all(one_of(&FLAGS)), "flags")?;
    for l in list(v, "links")? {
        keys(l, &["id", "rel"])?;
        all(l, &["id"], Value::is_u64)?;
        all(l, &["rel"], one_of(&RELATIONS))?;
    }
    if with_tree {
        let nodes = node(&v["tree"], 1)?;
        ensure(nodes <= MAX_NODES, "the tree has too many nodes")?;
    }
    Ok(())
}

/// Returns the number of nodes.
fn node(v: &Value, level: usize) -> Result<usize, String> {
    ensure(level <= MAX_DEPTH, "the tree has too many levels")?;
    keys(v, &["label", "value", "hex", "children"])?;
    all(v, &["label"], text)?;
    all(v, &["value"], or_null(text))?;
    all(v, &["hex"], or_null(hex))?;
    let mut n = 1;
    for c in list(v, "children")? {
        n += node(c, level + 1)?;
    }
    Ok(n)
}
