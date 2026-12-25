//! Recordings of the simulator, and the committed samples.

mod common;

use common::{read, Dir};
use courier_capture::*;
use courier_core::frame::{Frame, Reassembler, Reassembly, NACK_NOT_SERVED};
use courier_core::ids::msg_id;
use courier_core::sync::SyncRequest;
use courier_record::sim::{run, Options, SCENARIOS};
use std::path::{Path, PathBuf};

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples")
}

fn options(out: PathBuf) -> Options {
    Options {
        out,
        ..Options::default()
    }
}

fn gateway(scenario: &str, node: &str) -> Recording {
    read(&samples().join(format!("sim/{scenario}/{node}.courier.jsonl")))
}

fn events(r: &Recording) -> impl Iterator<Item = &Event> {
    r.records.iter().map(|(_, r)| &r.event)
}

/// Complete messages of the devices with their entry, and the number of incomplete ones.
fn messages(r: &Recording) -> (Vec<(u8, Vec<u8>)>, usize) {
    let (mut done, mut started) = (Vec::new(), 0);
    let mut rx = Reassembler::<1152>::new();
    for e in events(r) {
        match e {
            Event::Connected { .. } => rx.reset(),
            Event::Rx { frame, .. } => {
                let f = Frame::parse(&frame.data).unwrap();
                started += usize::from(matches!(f, Frame::MsgFirst { .. }));
                if let Reassembly::Complete { entry, .. } = rx.push(&f, 1152) {
                    done.push((entry, rx.message().unwrap().to_vec()));
                }
            }
            _ => {}
        }
    }
    let incomplete = started - done.len();
    (done, incomplete)
}

/// `msg-id` of each uplink in the sync requests of a gateway, with the time of the request.
fn synced(r: &Recording) -> Vec<(u64, [u8; 8])> {
    let mut out = Vec::new();
    for (_, record) in &r.records {
        if let Event::Request {
            request: Request::Sync { body },
            ..
        } = &record.event
        {
            for u in SyncRequest::decode(&body.data).unwrap().uplinks {
                out.push((record.t, msg_id(&u.msg)));
            }
        }
    }
    out
}

/// The files depend only on the seed. The committed samples are the output of this version.
#[test]
fn samples_are_up_to_date() {
    let dir = Dir::new("samples");
    for s in SCENARIOS {
        let out = dir.0.join(s.name);
        run(s.name, &options(out.clone())).unwrap();
        assert!(!out.join("keys.txt").exists());
        let mut nodes = 0;
        for f in std::fs::read_dir(&out).unwrap() {
            let f = f.unwrap();
            let name = f.file_name().into_string().unwrap();
            let new = std::fs::read_to_string(f.path()).unwrap();
            let sample = samples().join("sim").join(s.name).join(&name);
            // The samples come from a run with a key log.
            let old = std::fs::read_to_string(sample).unwrap();
            let old = old.replacen("\"keylog\":true", "\"keylog\":false", 1);
            assert!(new == old, "{}/{name}: run scripts/make-samples.sh", s.name);
            nodes += 1;

            let r = read(&f.path());
            let role = if name.starts_with("srv") {
                Role::Server
            } else {
                Role::Gateway
            };
            assert_eq!((r.header.role, r.header.clock), (role, Clock::Sim));
            assert!(!r.header.keylog);
        }
        assert_eq!(nodes, if s.name == "two-gateways" { 3 } else { 2 });
        assert!(run(s.name, &options(out)).is_err(), "it keeps the files");
    }
    let other = dir.0.join("other-seed");
    let seed = Some(2);
    run(
        "first-contact",
        &Options {
            seed,
            ..options(other.clone())
        },
    )
    .unwrap();
    let other = std::fs::read(other.join("gw-0.courier.jsonl")).unwrap();
    let first = samples().join("sim/first-contact/gw-0.courier.jsonl");
    assert_ne!(other, std::fs::read(first).unwrap());
    assert!(run("unknown", &options(dir.0.join("x"))).is_err());
}

#[test]
fn first_contact() {
    let r = gateway("first-contact", "gw-0");
    assert_eq!(events(&r).next(), Some(&Event::Online { on: true }));
    let n = |f: fn(&Event) -> bool| events(&r).filter(|e| f(e)).count();
    assert_eq!(n(|e| matches!(e, Event::Connected { .. })), 1);
    assert_eq!(n(|e| matches!(e, Event::ConnectFailed { .. })), 0);
    assert!(n(|e| matches!(e, Event::Adv { .. })) >= 1);
    let sync = |e: &Event| {
        matches!(
            e,
            Event::Response {
                result: Ok(Response::Sync { .. }),
                ..
            }
        )
    };
    assert_eq!(n(sync), 3);
    // `info`, `message_1`, combined request, and the uplinks under the derived contexts.
    let (m, incomplete) = messages(&r);
    assert_eq!((m[0].0, m[1].1.len(), incomplete), (254, 63, 0));

    // The server has the same bytes and times, with the latency of the network between them.
    let s = read(&samples().join("sim/first-contact/srv-0.courier.jsonl"));
    let sent = r.records.iter().filter_map(|(_, x)| match &x.event {
        Event::Request {
            request: Request::Sync { body },
            ..
        } => Some((x.t, body)),
        _ => None,
    });
    let got = s.records.iter().filter_map(|(_, x)| match &x.event {
        Event::Sync { body, status, .. } => Some((x.t, body, status)),
        _ => None,
    });
    let pairs: Vec<_> = sent.zip(got).collect();
    assert_eq!(pairs.len(), 3);
    for ((t, sent), (at, got, status)) in pairs {
        assert_eq!((sent, *status), (got, 200));
        assert!((10..=60).contains(&(at - t)), "{t} {at}");
    }
}

#[test]
fn offline_gateway() {
    let r = gateway("offline-gateway", "gw-0");
    let steps = |on| {
        let mut all = r.records.iter().map(|(_, r)| r);
        let last = all.rfind(|r| r.event == Event::Online { on });
        last.unwrap().t
    };
    let (off, on) = (steps(false), steps(true));
    assert!(on - off >= 4 * 3_600_000);
    // The uplink arrived while the gateway was offline and left it after that.
    let (t, id) = *synced(&r).iter().find(|(t, _)| *t >= on).unwrap();
    assert!(t - on < 60_000);
    assert!(messages(&r).0.iter().any(|(_, m)| msg_id(m) == id));
    assert!(synced(&r).iter().all(|(t, _)| !(off..on).contains(t)));
}

#[test]
fn no_consent() {
    let r = gateway("no-consent", "gw-0");
    let failed = |e: &Event| matches!(e, Event::Response { result: Err(f), .. } if f.kind == FailureKind::Failed);
    assert!(events(&r).any(failed));
    let nack = |e: &Event| {
        let Event::Tx { frame, .. } = e else {
            return false;
        };
        let f = Frame::parse(&frame.data).unwrap();
        matches!(f, Frame::Nack { reason, .. } if reason == NACK_NOT_SERVED)
    };
    assert!(events(&r).any(nack));
    assert!(synced(&r).is_empty());
}

#[test]
fn lossy_link() {
    let r = gateway("lossy-link", "gw-0");
    let failed = events(&r).filter(|e| matches!(e, Event::ConnectFailed { .. }));
    assert!(failed.count() >= 1);
    assert!(messages(&r).1 >= 1, "an incomplete message");
}

#[test]
fn two_gateways() {
    let (a, b) = (
        gateway("two-gateways", "gw-0"),
        gateway("two-gateways", "gw-1"),
    );
    let (a, b) = (synced(&a), synced(&b));
    assert!(b.iter().any(|(_, id)| a.iter().any(|(_, x)| x == id)));
}

#[test]
fn damaged_samples() {
    let open = |name: &str| {
        let f = std::fs::File::open(samples().join("damaged").join(name)).unwrap();
        read_all(std::io::BufReader::new(f)).unwrap()
    };
    let r = open("cut-end.courier.jsonl");
    assert_eq!((r.cut, r.closed, r.bad_lines), (true, false, 0));
    let r = open("bad-line.courier.jsonl");
    assert_eq!((r.cut, r.closed, r.bad_lines), (false, true, 1));
}

#[cfg(feature = "keylog")]
#[test]
fn key_log_opens_the_uplinks() {
    let dir = Dir::new("keylog");
    for (name, sets, payloads) in [
        ("first-contact", 1, &["temperature 21.5"][..]),
        ("offline-gateway", 1, &["door open"]),
        ("no-consent", 0, &[]),
        ("key-update", 2, &["with the old keys", "with the new keys"]),
    ] {
        let out = dir.0.join(name);
        let mut o = options(out.clone());
        o.keylog = true;
        run(name, &o).unwrap();
        let text = std::fs::read(out.join("keys.txt")).unwrap();
        assert_eq!(
            text,
            std::fs::read(samples().join("sim").join(name).join("keys.txt")).unwrap()
        );
        let log = keylog::read(&text[..]).unwrap();
        assert_eq!((log.entries.len(), log.bad_lines), (sets, 0));
        let r = read(&out.join("srv-0.courier.jsonl"));
        assert!(r.header.keylog);
        let plain = common::decrypt_uplinks(&r, &log);
        for p in payloads {
            assert!(plain.iter().any(|x| x == p.as_bytes()), "{name}: {p}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in std::fs::read_dir(&out).unwrap() {
                let mode = f.unwrap().metadata().unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }
}

/// Runs the program. Returns its status and its standard error stream.
fn program(args: &[&str]) -> (Option<i32>, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_courier-record"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

#[test]
fn options_of_the_program() {
    let dir = Dir::new("program");
    let out = dir.0.to_str().unwrap();
    assert_eq!(program(&["--help"]).0, Some(0));
    assert_eq!(program(&[]).0, Some(2));
    assert_eq!(program(&["sim", "first-contact"]).0, Some(2));
    assert_eq!(program(&["sim", "unknown", "--out", out]).0, Some(1));

    let (status, text) = program(&["sim", "first-contact", "--out", out, "--keylog"]);
    let keys = dir.0.join("keys.txt");
    if cfg!(feature = "keylog") {
        assert_eq!((status, keys.exists()), (Some(0), true));
        assert_eq!(text.matches("WARNING").count(), 2, "{text}");
        assert_eq!(text.matches("wrote the keys of context set").count(), 1);
    } else {
        assert_eq!((status, dir.0.exists()), (Some(2), false));
        assert!(text.contains("unknown argument --keylog"), "{text}");
        assert_eq!(
            program(&["sim", "first-contact", "--out", out]),
            (Some(0), String::new())
        );
        assert!(!keys.exists());
    }
}
