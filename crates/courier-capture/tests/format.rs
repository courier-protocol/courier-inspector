//! Writer and reader together, damaged files, and file modes.

use courier_capture::*;
use std::path::PathBuf;

/// Path below the target directory that the test removes at its end.
struct Temp(PathBuf);
impl Temp {
    fn new(name: &str) -> Temp {
        let p = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        Temp(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn header(role: Role) -> Header {
    Header {
        role,
        clock: Clock::Unix {
            start_ms: 1_798_243_200_000,
        },
        node: "n\"0\"\n\u{202e}".into(),
        tool: "test 1".into(),
        keylog: role == Role::Server,
    }
}

fn b(len: usize) -> Bytes {
    Bytes::from(&(0..len).map(|i| i as u8).collect::<Vec<_>>()[..])
}

/// Every variant, with the largest values.
fn all_events() -> Vec<Event> {
    let addr = [1, 2, 3, 0xaa, 0xbb, 0xff];
    let blob = [7; 16];
    let req = |request| Event::Request {
        id: MAX_NUMBER,
        name: "iot.example.com".into(),
        request,
    };
    let res = |result| Event::Response { id: 3, result };
    let mut v = vec![
        Event::Adv {
            addr,
            data: b(31),
            rssi: Some(-70),
            connectable: true,
            repeats: 9,
        },
        Event::Adv {
            addr,
            data: b(0),
            rssi: None,
            connectable: false,
            repeats: u32::MAX,
        },
        Event::Connect { addr },
        Event::Connected {
            addr,
            conn: 1,
            att_mtu: 517,
        },
        Event::ConnectFailed { addr },
        Event::Mtu {
            conn: 1,
            att_mtu: 23,
        },
        Event::Rx {
            conn: 1,
            frame: b(MAX_FRAME),
        },
        Event::Tx {
            conn: MAX_NUMBER,
            frame: b(1),
        },
        Event::Disconnect { conn: 1 },
        Event::Disconnected { conn: 1 },
        Event::Online { on: false },
        Event::PrepareOffline { carry_s: 86_400 },
        req(Request::Consent),
        req(Request::Sync { body: b(MAX_BODY) }),
        req(Request::BlobMap { blob }),
        req(Request::BlobData {
            blob,
            offset: u32::MAX,
            count: 1,
        }),
        res(Ok(Response::Consent { body: b(20) })),
        res(Ok(Response::Sync { body: b(MAX_BODY) })),
        res(Ok(Response::Blob { size: 4096 })),
        Event::Sync {
            source: "2001:db8:1::/48".into(),
            body: b(MAX_BODY),
            status: 200,
            reply: Some(b(MAX_BODY)),
            retry_s: None,
        },
        Event::Sync {
            source: "192.0.2.0/24".into(),
            body: b(0),
            status: 503,
            reply: None,
            retry_s: Some(10),
        },
        Event::Mark {
            text: "\" \\ \u{1b}[31m \u{0} ä".into(),
        },
        Event::Mark {
            text: "x".repeat(MAX_MARK),
        },
    ];
    for kind in [
        FailureKind::Connect,
        FailureKind::Rejected,
        FailureKind::TooLarge,
        FailureKind::Overloaded,
        FailureKind::Failed,
        FailureKind::Offline,
    ] {
        let retry_s = (kind == FailureKind::Overloaded).then_some(60);
        v.push(res(Err(Failure { kind, retry_s })));
    }
    v
}

fn write(path: &Temp, header: &Header, limit: u64, events: &[Event]) -> Vec<u8> {
    let mut w = Writer::create(&path.0, header, limit).unwrap();
    for (i, event) in events.iter().enumerate() {
        let event = event.clone();
        w.write(&Record { t: i as u64, event }).unwrap();
    }
    w.close().unwrap();
    std::fs::read(&path.0).unwrap()
}

#[test]
fn round_trip_of_every_event() {
    let path = Temp::new("round-trip");
    let mut events = all_events();
    for role in [Role::Gateway, Role::Server] {
        let file = write(&path, &header(role), DEFAULT_FILE_LIMIT, &events);
        assert!(file.split(|b| *b == b'\n').all(|l| l.len() <= MAX_LINE));
        let r = read_all(&file[..]).unwrap();
        assert_eq!(r.header, header(role));
        assert!(r.closed && !r.cut && !r.truncated && r.bad_lines == 0);
        events.push(Event::End {
            why: EndReason::Closed,
        });
        assert_eq!(r.records.len(), events.len());
        for (i, ((line, record), event)) in r.records.iter().zip(&events).enumerate() {
            assert_eq!(*line, i as u64 + 2);
            assert_eq!(record.event, *event);
        }
        events.pop();
        std::fs::remove_file(&path.0).unwrap();
    }
}

#[test]
fn long_values_are_cut() {
    let path = Temp::new("long-values");
    let long = b(MAX_BODY + 1);
    let events = [
        Event::Adv {
            addr: [0; 6],
            data: long.clone(),
            rssi: None,
            connectable: true,
            repeats: 0,
        },
        Event::Rx {
            conn: 1,
            frame: long.clone(),
        },
        Event::Sync {
            source: "x".into(),
            body: long.clone(),
            status: 200,
            reply: Some(long.clone()),
            retry_s: None,
        },
        Event::Mark {
            // The limit is inside a character of 2 bytes.
            text: format!("x{}", "ä".repeat(MAX_MARK)),
        },
    ];
    let file = write(&path, &header(Role::Server), DEFAULT_FILE_LIMIT, &events);
    let r = read_all(&file[..]).unwrap();
    assert_eq!((r.bad_lines, r.records.len()), (0, 5));
    let check = |x: &Bytes, max: usize| {
        assert_eq!(x, &Bytes::cut(&long.data, max));
        assert!(x.is_cut());
    };
    for (_, r) in &r.records {
        match &r.event {
            Event::Adv { data, .. } => check(data, MAX_ADV),
            Event::Rx { frame, .. } => check(frame, MAX_FRAME),
            Event::Sync { body, reply, .. } => {
                check(body, MAX_BODY);
                check(reply.as_ref().unwrap(), MAX_BODY);
            }
            Event::Mark { text } => assert_eq!(text.len(), MAX_MARK - 1),
            _ => {}
        }
    }
}

#[test]
fn size_limit() {
    let path = Temp::new("size-limit");
    let events = vec![Event::Online { on: true }; 1000];
    let file = write(&path, &header(Role::Gateway), 2000, &events);
    assert!(file.len() <= 2000 && file.len() > 1800, "{}", file.len());
    let r = read_all(&file[..]).unwrap();
    assert!(r.closed && r.bad_lines == 0);
    let last = &r.records.last().unwrap().1.event;
    let why = EndReason::Limit;
    assert_eq!(last, &Event::End { why });
}

const HEAD: &str = r#"{"courier-recording":1,"role":"gateway","clock":"sim","start_ms":null,"node":"g","tool":"t","new":[1]}"#;
const GOOD: &str = r#"{"t":1,"k":"online","on":true,"new":{"a":1}}"#;

fn read(lines: &[&str]) -> Recording {
    read_all(format!("{HEAD}\n{}\n", lines.join("\n")).as_bytes()).unwrap()
}

#[test]
fn unknown_kinds_and_fields() {
    let r = read(&[GOOD, r#"{"t":2,"k":"later","on":7}"#, GOOD]);
    assert_eq!((r.records.len(), r.bad_lines), (2, 0));
    assert_eq!(r.records[1].0, 4, "the line number counts skipped lines");
    assert!(!r.closed);
}

#[test]
fn bad_lines() {
    let long = "x".repeat(300_000);
    let deep = "[".repeat(100_000);
    let adv = |data: usize| {
        let data = "00".repeat(data);
        format!(r#"{{"t":1,"k":"adv","addr":"000000000000","data":"{data}","conn":true,"rep":0}}"#)
    };
    let (fits, large) = (adv(MAX_ADV), adv(MAX_ADV + 1));
    let bad = [
        &long,
        &deep,
        "",
        "no json",
        "[]",
        "null",
        r#"{"k":"online","on":true}"#,
        r#"{"t":-1,"k":"online","on":true}"#,
        r#"{"t":1.5,"k":"online","on":true}"#,
        r#"{"t":1}"#,
        r#"{"t":1,"k":7}"#,
        r#"{"t":1,"k":"online"}"#,
        r#"{"t":1,"k":"online","on":1}"#,
        r#"{"t":1,"k":"connect","addr":"0011"}"#,
        r#"{"t":1,"k":"connect","addr":"0011223344gg"}"#,
        r#"{"t":1,"k":"rx","conn":1,"data":"000"}"#,
        r#"{"t":1,"k":"rx","conn":1,"data":"0000","len":1}"#,
        r#"{"t":1,"k":"mtu","conn":1,"mtu":65536}"#,
        r#"{"t":1,"k":"req","id":1,"name":"a","res":"other"}"#,
        r#"{"t":1,"k":"res","id":1}"#,
        r#"{"t":1,"k":"res","id":1,"err":"other"}"#,
        r#"{"t":1,"k":"end","why":"other"}"#,
        &large,
    ];
    for line in bad {
        let r = read(&[GOOD, line, GOOD]);
        let shown = &line[..line.len().min(80)];
        assert_eq!((r.records.len(), r.bad_lines), (2, 1), "{shown}");
    }
    assert_eq!(read(&[&fits]).bad_lines, 0);

    assert_eq!(read(&["x"; 1000]).bad_lines, 1000);
    let file = format!("{HEAD}\n{}", "x\n".repeat(1001));
    assert!(matches!(read_all(file.as_bytes()), Err(ReadError::Damaged)));
}

#[test]
fn cut_end() {
    let file = format!("{HEAD}\n{GOOD}\n{GOOD}\n");
    let start = HEAD.len() + 1;
    for end in start..=file.len() {
        let r = read_all(&file.as_bytes()[..end]).unwrap();
        let whole = (end - start) / (GOOD.len() + 1);
        assert_eq!(r.records.len(), whole);
        assert_eq!(
            r.cut,
            !(end - start).is_multiple_of(GOOD.len() + 1),
            "{end}"
        );
        assert_eq!(r.bad_lines, 0);
    }
}

#[test]
fn files_that_are_no_recording() {
    let no_header = |b: &[u8]| matches!(read_all(b), Err(ReadError::NoHeader));
    assert!(no_header(b""));
    assert!(no_header(HEAD.as_bytes()), "a header without LF");
    assert!(no_header(format!("{GOOD}\n").as_bytes()));
    assert!(no_header(&[b'x'; 300_000]));
    let v2 = HEAD.replace(":1,", ":2,") + "\n";
    assert!(matches!(
        read_all(v2.as_bytes()),
        Err(ReadError::Version(2))
    ));
    for (from, to) in [("gateway", "x"), ("sim", "unix"), (":1,", ":\"1\",")] {
        assert!(no_header((HEAD.replace(from, to) + "\n").as_bytes()));
    }
}

/// Small generator (xorshift). The test needs no quality.
struct Random(u64);
impl Random {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[test]
fn random_and_changed_bytes_do_not_panic() {
    let mut rnd = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..200 {
        let bytes: Vec<u8> = (0..rnd.next(5000)).map(|_| rnd.next(256) as u8).collect();
        assert!(read_all(&bytes[..]).is_err());
        let mut after_header = format!("{HEAD}\n").into_bytes();
        after_header.extend(&bytes);
        let _ = read_all(&after_header[..]);
        let _ = keylog::read(&bytes[..]);
    }
    let path = Temp::new("changed");
    let small: Vec<Event> = all_events()
        .into_iter()
        .filter(|e| !format!("{e:?}").contains("len: 65536"))
        .collect();
    let file = write(&path, &header(Role::Server), DEFAULT_FILE_LIMIT, &small);
    for _ in 0..3000 {
        let mut f = file.clone();
        for _ in 0..=rnd.next(4) {
            let at = rnd.next(f.len());
            match rnd.next(3) {
                0 => f[at] = rnd.next(256) as u8,
                1 => f[at] = b"0123456789{}[]\",:\n"[rnd.next(18)],
                _ => f.truncate(at.max(1)),
            }
        }
        if let Ok(r) = read_all(&f[..]) {
            assert!(r.records.len() <= small.len() + 5);
        }
    }
}

#[test]
fn reader_continues_when_the_file_grows() {
    let path = Temp::new("grows");
    std::fs::write(&path.0, format!("{HEAD}\n{GOOD}\n{{\"t\":2,")).unwrap();
    let file = std::fs::File::open(&path.0).unwrap();
    let mut r = Reader::new(std::io::BufReader::new(file)).unwrap();
    assert!(matches!(r.next().unwrap(), Next::Record(_)));
    assert_eq!(r.next().unwrap(), Next::End { pending: true });
    assert_eq!(r.next().unwrap(), Next::End { pending: true });
    let append = |text: &str| {
        use std::io::Write;
        let f = std::fs::OpenOptions::new().append(true).open(&path.0);
        f.unwrap().write_all(text.as_bytes()).unwrap();
    };
    append("\"k\":\"online\",");
    assert_eq!(r.next().unwrap(), Next::End { pending: true });
    append("\"on\":false}\n");
    let event = Event::Online { on: false };
    assert_eq!(r.next().unwrap(), Next::Record(Record { t: 2, event }));
    assert_eq!(r.line(), 3);
    assert_eq!(r.next().unwrap(), Next::End { pending: false });
}

#[cfg(unix)]
mod private_files {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Temp) -> u32 {
        std::fs::metadata(&p.0).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn recording() {
        let path = Temp::new("mode");
        let create = || Writer::create(&path.0, &header(Role::Gateway), 1000);
        create().unwrap();
        assert_eq!(mode(&path), 0o600);
        let e = create().err().unwrap();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
    }

    #[cfg(feature = "keylog")]
    #[test]
    fn key_log() {
        use courier_capture::keylog::{Entry, KeyLogWriter};
        let path = Temp::new("keylog-mode");
        let mut w = KeyLogWriter::create(&path.0).unwrap();
        assert_eq!(mode(&path), 0o600);
        assert!(KeyLogWriter::create(&path.0).is_err());
        let link = Temp::new("keylog-link");
        let target = Temp::new("keylog-target");
        std::os::unix::fs::symlink(&target.0, &link.0).unwrap();
        assert!(KeyLogWriter::create(&link.0).is_err(), "a symbolic link");
        assert!(!target.0.exists());

        let entry = |i: u8| Entry {
            message_1_hash: [i; 32],
            c_i: vec![0],
            c_r: vec![1, 2, 3, i],
            kid_i: vec![i; 8],
            keys: std::array::from_fn(|n| n as u8 ^ i),
        };
        for i in 0..3 {
            w.write(&entry(i)).unwrap();
        }
        let file = std::fs::read(&path.0).unwrap();
        let log = keylog::read(&file[..]).unwrap();
        assert_eq!(log.entries, [entry(0), entry(1), entry(2)]);
        assert_eq!(log.bad_lines, 0);
    }
}

/// The viewer reads numbers as floating point values. A larger one would change there.
#[test]
fn numbers_above_the_limit() {
    let header = r#"{"courier-recording":1,"role":"gateway","clock":"sim","node":"","tool":""}"#;
    let read = |t: u64, conn: u64| {
        let line = format!(r#"{{"t":{t},"k":"disconnect","conn":{conn}}}"#);
        let r = read_all(format!("{header}\n{line}\n").as_bytes()).unwrap();
        (r.records.len(), r.bad_lines)
    };
    assert_eq!(read(MAX_NUMBER, MAX_NUMBER), (1, 0));
    assert_eq!(read(1, MAX_NUMBER + 1), (0, 1));
    assert_eq!(read(1, u64::MAX), (0, 1));
    assert_eq!(read(MAX_NUMBER + 1, 1), (0, 1));
}
