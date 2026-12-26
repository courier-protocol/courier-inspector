//! The program `courier-inspect` on the samples.

use courier_capture::{hex, keylog};
use courier_decode::check_shape;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

const SCENARIOS: [&str; 7] = [
    "first-contact",
    "offline-gateway",
    "downlink",
    "no-consent",
    "lossy-link",
    "two-gateways",
    "key-update",
];

fn sample(name: &str) -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
    dir.join(name).to_str().unwrap().into()
}

fn files(scenario: &str) -> Vec<String> {
    let nodes: &[&str] = match scenario {
        "two-gateways" => &["gw-0", "gw-1", "srv-0"],
        _ => &["gw-0", "srv-0"],
    };
    let file = |n: &&str| sample(&format!("sim/{scenario}/{n}.courier.jsonl"));
    nodes.iter().map(file).collect()
}

fn keys(scenario: &str) -> String {
    sample(&format!("sim/{scenario}/keys.txt"))
}

fn program(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_courier-inspect"))
        .args(args)
        .output()
        .unwrap()
}

/// Runs a command on files. Returns its standard output.
fn run(command: &str, files: &[String], more: &[&str]) -> String {
    let mut args = vec![command];
    args.extend(files.iter().map(String::as_str));
    args.extend(more);
    let out = program(&args);
    let errors = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(0), "{args:?}: {errors}");
    String::from_utf8(out.stdout).unwrap()
}

/// Acceptance 8 and 9: no output has 16 bytes of a key in a row, and the JSON has its shape.
#[test]
fn no_output_has_key_bytes() {
    for s in SCENARIOS {
        let (files, path) = (files(s), keys(s));
        let log = std::fs::read(&path).unwrap();
        let entries = keylog::read(&log[..]).unwrap().entries;
        let windows: Vec<String> = entries
            .iter()
            .flat_map(|e| e.keys.windows(16).map(hex::encode).collect::<Vec<_>>())
            .collect();
        let clean = |text: &str| {
            let text = text.to_ascii_lowercase();
            assert!(!windows.iter().any(|w| text.contains(w)), "{s}");
        };
        let with = ["--keys", path.as_str()];
        clean(&run("summary", &files, &with));
        clean(&run("list", &files, &with));
        let json = run("list", &files, &["--keys", &path, "--json"]);
        clean(&json);
        let mut messages = Vec::new();
        for line in json.lines() {
            let v = serde_json::from_str(line).unwrap();
            check_shape(&v).unwrap();
            if v["kind"] == "message" || v["kind"] == "sync" {
                messages.push(v["id"].to_string());
            }
        }
        for id in &messages {
            clean(&run("show", &files, &["--keys", &path, id]));
            let json = run("show", &files, &["--keys", &path, id, "--json"]);
            clean(&json);
            check_shape(&serde_json::from_str(&json).unwrap()).unwrap();
        }
    }
}

#[test]
fn content_only_with_keys() {
    let (files, path) = (files("first-contact"), keys("first-contact"));
    let text = run("summary", &files, &[]);
    assert!(text.contains("The content of protected messages is encrypted."));
    let find = ["--filter", "kind=message is:nokey"];
    let hidden = run("list", &files, &find);
    assert_eq!(hidden.matches("encrypted, no key log").count(), 6);
    assert_eq!(hidden.lines().count(), 7);
    let all = run("list", &files, &["--json"]);
    assert!(!all.contains("temperature") && !all.contains("\"decrypted\""));

    let open = [
        "--keys",
        &path,
        "--filter",
        "kind=message \"temperature dir=up",
    ];
    let open = run("list", &files, &open);
    let row = open.lines().nth(1).unwrap();
    assert!(
        row.ends_with("0.02 POST /m, 16 bytes \"temperature 21.5\""),
        "{row}"
    );
    let id = row.split_whitespace().next().unwrap();
    let text = run("show", &files, &["--keys", &path, id]);
    assert!(text.contains("application payload"));
    assert!(text.contains(&hex::encode(b"temperature 21.5")));
    assert!(text.contains("verified"));
    assert_eq!(run("list", &files, &["--limit", "3"]).lines().count(), 4);
}

#[test]
fn arguments_and_damaged_files() {
    let gw = files("first-contact").remove(0);
    let status = |args: &[&str]| program(args).status.code();
    assert_eq!(status(&["--help"]), Some(0));
    for wrong in [
        &[][..],
        &["other"],
        &["list"],
        &["list", &gw, "--port", "1"],
        &["list", &gw, "--filter", "kind=x"],
        &["list", &gw, "--limit"],
        &["list", &gw, "--utc"],
        &["show", &gw],
        &["follow", &gw, &gw],
    ] {
        assert_eq!(status(wrong), Some(2), "{wrong:?}");
    }
    let no_header = sample("README.md");
    for failed in [
        &["list", "no-such-file"][..],
        &["summary", &no_header],
        &["summary", &gw, "--keys", "no-such-file"],
        &["show", &gw, "100000"],
    ] {
        assert_eq!(status(failed), Some(1), "{failed:?}");
    }
    let cut = [sample("damaged/cut-end.courier.jsonl")];
    let text = run("summary", &cut, &[]);
    assert!(text.contains("not closed, the last line is cut"), "{text}");
    let bad = [sample("damaged/bad-line.courier.jsonl")];
    assert!(run("summary", &bad, &[]).contains("1 bad line"));
}

/// Removes the directory at the end of a test.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Acceptance 10: a file that grows, with a line in two parts, and a key log that gets its line
/// after the start of the program.
#[test]
fn follow_a_growing_file() {
    let name = format!("follow-{}", std::process::id());
    let dir = Dir(Path::new(env!("CARGO_TARGET_TMPDIR")).join(name));
    std::fs::create_dir_all(&dir.0).unwrap();
    let (path, key_path) = (dir.0.join("gw.courier.jsonl"), dir.0.join("keys.txt"));
    let text = std::fs::read_to_string(&files("first-contact")[0]).unwrap();
    let key_text = std::fs::read_to_string(keys("first-contact")).unwrap();
    let mut file = std::fs::File::create(&path).unwrap();
    let mut key_file = std::fs::File::create(&key_path).unwrap();
    // Up to the frame that completes `message_1`.
    let at = text.find("\"data\":\"2100003f").unwrap() + 40;
    file.write_all(&text.as_bytes()[..at]).unwrap();
    key_file.write_all(&key_text.as_bytes()[..70]).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_courier-inspect"))
        .args(["follow", path.to_str().unwrap()])
        .args(["--keys", key_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut rows = Vec::new();
    // The columns and the 10 items of the complete lines.
    for _ in 0..11 {
        rows.push(out.next().unwrap().unwrap());
    }
    assert!(rows[10].ends_with("consent request, to iot.example.com"));
    // The program sees the end of the cut line and waits. It reads the key log before the rest.
    key_file.write_all(&key_text.as_bytes()[70..]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(600));
    file.write_all(&text.as_bytes()[at..]).unwrap();
    rows.extend(out.map(Result::unwrap));
    assert_eq!(child.wait().unwrap().code(), Some(0));

    let ids: Vec<usize> = rows[1..]
        .iter()
        .map(|r| r.split_whitespace().next().unwrap().parse().unwrap())
        .collect();
    assert_eq!(ids, (0..ids.len()).collect::<Vec<_>>());
    let args = ["--keys", key_path.to_str().unwrap()];
    let list = run("list", &[path.to_str().unwrap().into()], &args);
    assert_eq!(list.lines().count(), rows.len());
    let content = rows.iter().filter(|r| r.contains("temperature 21.5"));
    assert_eq!(content.count(), 2);
    assert!(!rows.iter().any(|r| r.contains("encrypted")));
}

/// Stops the program at the end of a test.
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The program `view` with the decoder: for each scenario the viewer has the items of `list`,
/// and the trees of `show`.
#[test]
fn view_serves_the_decoded_samples() {
    for s in SCENARIOS {
        let (files, path) = (files(s), keys(s));
        let child = Command::new(env!("CARGO_BIN_EXE_courier-inspect"))
            .arg("view")
            .args(&files)
            .args(["--keys", &path, "--port", "0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = Running(child);
        let mut line = String::new();
        let mut out = BufReader::new(child.0.stdout.take().unwrap());
        out.read_line(&mut line).unwrap();
        let url = line.trim().strip_prefix("viewer: http://").unwrap();
        let (host, token) = url.split_once('/').unwrap();
        let get = |what: &str| {
            let mut c = TcpStream::connect(host).unwrap();
            write!(c, "GET /{token}{what} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
            let mut reply = String::new();
            c.read_to_string(&mut reply).unwrap();
            let (head, body) = reply.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK"), "{s} {what}: {head}");
            body.to_string()
        };
        let json = |what: &str| serde_json::from_str::<serde_json::Value>(&get(what)).unwrap();
        assert!(get("").contains("app.js"));
        // The filter of a click on a connection, and all items.
        for (query, filter) in [
            ("", ""),
            ("&filter=conn%3D1+is%3Adecrypted", "conn=1 is:decrypted"),
        ] {
            let args = ["--keys", &path, "--json", "--filter", filter];
            let list = run("list", &files, &args);
            let list: Vec<serde_json::Value> = list
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let items = json(&format!("api/items?limit=2000{query}"));
            assert_eq!(items["rows"].as_array(), Some(&list), "{s} {filter}");
            assert!(items["error"].is_null());
        }
        for id in json("api/summary")["summary"]["problems"]
            .as_array()
            .unwrap()
        {
            let id = id.to_string();
            let shown = run("show", &files, &["--keys", &path, &id, "--json"]);
            let shown: serde_json::Value = serde_json::from_str(&shown).unwrap();
            assert_eq!(json(&format!("api/item?id={id}")), shown);
        }
    }
}
