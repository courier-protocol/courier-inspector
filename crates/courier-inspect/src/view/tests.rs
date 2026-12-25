use super::*;
use courier_capture::{Clock, Header, Role};
use courier_decode::{
    check_shape, Dir, Item, Link, Node, Source, Summary, FLAGS, KINDS, RELATIONS,
};
use std::net::SocketAddr;

/// The fixture of the design: a decoder output that was written by hand.
const FIXTURE: &str = include_str!("../../../../samples/hand/items.json");

/// The fixture as the types of the decoder, so that the tests do not depend on the layers of
/// the decoder.
fn fixture() -> Decoded {
    let v: Value = serde_json::from_str(FIXTURE).unwrap();
    let text = |v: &Value| v.as_str().map(str::to_owned);
    let one = |v: &Value, set: &[&'static str]| *set.iter().find(|x| v == **x).unwrap();
    let count = |v: &Value| v.as_u64().unwrap();
    let list = |v: &Value| v.as_array().unwrap().clone();
    let sources = list(&v["sources"])
        .iter()
        .map(|s| Source {
            name: text(&s["name"]).unwrap(),
            header: Header {
                role: match s["role"].as_str() {
                    Some("server") => Role::Server,
                    _ => Role::Gateway,
                },
                clock: Clock::Sim,
                node: text(&s["node"]).unwrap(),
                tool: String::new(),
                keylog: s["keylog"] == true,
            },
            records: count(&s["records"]) as usize,
            closed: s["closed"] == true,
            cut: s["cut"] == true,
            truncated: s["truncated"] == true,
            bad_lines: count(&s["bad_lines"]) as u32,
        })
        .collect();
    fn node(v: &Value) -> Node {
        Node {
            label: v["label"].as_str().unwrap().into(),
            value: v["value"].as_str().map(str::to_owned),
            hex: v["hex"].as_str().map(str::to_owned),
            children: v["children"].as_array().unwrap().iter().map(node).collect(),
        }
    }
    let items = list(&v["items"])
        .iter()
        .map(|i| Item {
            id: count(&i["id"]) as usize,
            src: count(&i["src"]) as usize,
            line: count(&i["line"]),
            t_ms: count(&i["t_ms"]),
            kind: one(&i["kind"], &KINDS),
            dir: i["dir"]
                .as_str()
                .map(|d| if d == "up" { Dir::Up } else { Dir::Down }),
            conn: i["conn"].as_u64(),
            eid: text(&i["eid"]),
            server: text(&i["server"]),
            device: text(&i["device"]),
            msg_id: text(&i["msg_id"]),
            len: i["len"].as_u64().map(|l| l as usize),
            flags: list(&i["flags"]).iter().map(|f| one(f, &FLAGS)).collect(),
            summary: text(&i["summary"]).unwrap(),
            links: list(&i["links"])
                .iter()
                .map(|l| Link {
                    id: count(&l["id"]) as usize,
                    rel: one(&l["rel"], &RELATIONS),
                })
                .collect(),
            tree: node(&i["tree"]),
        })
        .collect();
    let s = &v["summary"];
    let summary = Summary {
        t_first_ms: count(&s["t_first_ms"]),
        t_last_ms: count(&s["t_last_ms"]),
        keys: count(&s["keys"]) as usize,
        problems: list(&s["problems"])
            .iter()
            .map(|p| count(p) as usize)
            .collect(),
        ..Summary::default()
    };
    Decoded {
        sources,
        summary,
        items,
    }
}

/// A server on a free port. Its threads end with the test program.
fn start() -> (SocketAddr, String) {
    let server = Server::bind(fixture(), 0).unwrap();
    let address = server.listener.local_addr().unwrap();
    let token = server.site.token.clone();
    std::thread::spawn(move || server.run());
    (address, token)
}

/// Sends bytes and returns all that the server answers until it closes the connection.
fn exchange(address: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    // The server can close the connection while the client still sends.
    let _ = stream.write_all(request);
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    String::from_utf8(answer).unwrap()
}

fn get(address: SocketAddr, path: &str) -> String {
    let port = address.port();
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    exchange(address, request.as_bytes())
}

fn body(answer: &str) -> &str {
    answer.split_once("\r\n\r\n").unwrap().1
}

fn value(address: SocketAddr, path: &str) -> Value {
    let answer = get(address, path);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    serde_json::from_str(body(&answer)).unwrap()
}

fn assert_headers(answer: &str) {
    for header in [
        "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; \
         connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options: nosniff",
        "Cache-Control: no-store",
        "Referrer-Policy: no-referrer",
        "Cross-Origin-Resource-Policy: same-origin",
        "Connection: close",
    ] {
        assert!(answer.contains(&format!("\r\n{header}\r\n")), "{answer}");
    }
    assert!(!answer.contains("Access-Control-"), "{answer}");
}

#[test]
fn listens_on_the_loopback_address_only() {
    let server = Server::bind(fixture(), 0).unwrap();
    let address = server.listener.local_addr().unwrap();
    assert_eq!(address.ip(), std::net::IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(server.site.token.len(), 32);
    let other = Server::bind(fixture(), 0).unwrap();
    assert_ne!(server.site.token, other.site.token);
}

#[test]
fn serves_the_page() {
    let (address, token) = start();
    for (path, kind, text) in [
        ("", "text/html", INDEX_HTML),
        ("app.js", "text/javascript", APP_JS),
        ("style.css", "text/css", STYLE_CSS),
    ] {
        let answer = get(address, &format!("/{token}/{path}"));
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.contains(&format!("\r\nContent-Type: {kind}; charset=utf-8\r\n")));
        assert_eq!(body(&answer), text);
        assert_headers(&answer);
    }
}

#[test]
fn checks_host_origin_method_and_token() {
    let (address, token) = start();
    let port = address.port();
    let status = |method: &str, path: &str, headers: &str| {
        let request = format!("{method} {path} HTTP/1.1\r\n{headers}\r\n");
        let answer = exchange(address, request.as_bytes());
        assert_headers(&answer);
        answer.split(' ').nth(1).unwrap().to_owned()
    };
    let page = format!("/{token}/api/summary");
    let host = format!("Host: 127.0.0.1:{port}\r\n");
    assert_eq!(status("GET", &page, &host), "200");
    assert_eq!(
        status("GET", &page, &format!("host: LocalHost:{port}\r\n")),
        "200"
    );

    for wrong in [
        String::new(),
        format!("Host: attacker.example:{port}\r\n"),
        format!("Host: 127.0.0.1.attacker.example:{port}\r\n"),
        format!("Host: localhost.:{port}\r\n"),
        "Host: 127.0.0.1\r\n".to_owned(),
        format!("Host: 127.0.0.1:{}\r\n", port ^ 1),
        format!("Host: [::1]:{port}\r\n"),
        format!("{host}Host: attacker.example\r\n"),
    ] {
        assert_eq!(status("GET", &page, &wrong), "421", "{wrong:?}");
    }

    let own = format!("{host}Origin: http://127.0.0.1:{port}\r\n");
    assert_eq!(status("GET", &page, &own), "200");
    for origin in [
        "http://attacker.example",
        "null",
        &format!("http://localhost:{port}"),
        &format!("https://127.0.0.1:{port}"),
    ] {
        let headers = format!("{host}Origin: {origin}\r\n");
        assert_eq!(status("GET", &page, &headers), "403", "{origin}");
    }

    for method in ["POST", "PUT", "DELETE", "OPTIONS", "HEAD"] {
        assert_eq!(status(method, &page, &host), "405", "{method}");
    }

    let other: String = token
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    for path in [
        "/",
        "/api/summary",
        "/app.js",
        &format!("/{token}"),
        &format!("/{other}/api/summary"),
        &format!("/{}/api/summary", &token[..31]),
        &format!("/{token}/../api/summary"),
        &format!("/{token}/api/other"),
        &format!("http://127.0.0.1:{port}/{token}/"),
    ] {
        assert_eq!(status("GET", path, &host), "404", "{path}");
    }
}

#[test]
fn closes_on_a_long_slow_or_broken_request() {
    let (address, token) = start();
    let port = address.port();
    let long = format!(
        "GET /{token}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX: {}\r\n\r\n",
        "a".repeat(9 * 1024)
    );
    assert_eq!(exchange(address, long.as_bytes()), "");

    // Nothing, and a request that never ends.
    for request in [&b""[..], b"GET / HTTP/1.1\r\n"] {
        let start = Instant::now();
        assert_eq!(exchange(address, request), "");
        assert!(start.elapsed() >= Duration::from_secs(4));
        assert!(start.elapsed() < Duration::from_secs(15));
    }

    for broken in [
        &b"\xff\xfe\r\n\r\n"[..],
        b"GET\r\n\r\n",
        b"GET / HTTP/2\r\n\r\n",
        b"GET / HTTP/1.1\r\nno colon\r\n\r\n",
    ] {
        let answer = exchange(address, broken);
        assert!(answer.starts_with("HTTP/1.1 400 "), "{broken:?}: {answer}");
    }
}

#[test]
fn a_full_server_answers_after_the_slow_clients() {
    let (address, token) = start();
    let idle: Vec<TcpStream> = (0..CONNECTIONS + 2)
        .map(|_| TcpStream::connect(address).unwrap())
        .collect();
    let answer = get(address, &format!("/{token}/api/summary"));
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    drop(idle);
}

#[test]
fn gives_summary_rows_and_items() {
    let (address, token) = start();
    let api = |path: &str| value(address, &format!("/{token}/api/{path}"));
    let count = fixture().items.len();

    let summary = api("summary");
    assert_eq!(summary["total"], count);
    assert_eq!(summary["sources"].as_array().unwrap().len(), 2);
    assert_eq!(summary["summary"]["keys"], 1);

    // The pages of the list give each row once, in order.
    let mut ids = Vec::new();
    let mut after = String::new();
    loop {
        let page = api(&format!("items?limit=4{after}"));
        assert_eq!(page["matched"], count);
        assert_eq!(page["error"], Value::Null);
        for row in page["rows"].as_array().unwrap() {
            check_shape(row).unwrap();
            assert!(row.get("tree").is_none());
            ids.push(row["id"].as_u64().unwrap() as usize);
        }
        match page["next"].as_u64() {
            Some(next) => after = format!("&after={next}"),
            None => break,
        }
    }
    assert_eq!(ids, (0..count).collect::<Vec<_>>());
    assert_eq!(api("items?limit=999999")["next"], Value::Null);
    assert_eq!(api("items?limit=0")["rows"].as_array().unwrap().len(), 1);

    // The rows are those that the filter of the decoder selects, as for `list --json`.
    let decoded = fixture();
    let t0 = decoded.summary.t_first_ms;
    for (query, text) in [
        ("kind=message", "kind=message"),
        ("conn%3D1+ack", "conn=1 ack"),
        ("verifies%20this", "verifies this"),
        ("%3Cscript%3E", "<script>"),
    ] {
        let page = api(&format!("items?filter={query}"));
        match text.parse::<Filter>() {
            Ok(filter) => {
                let want: Vec<Value> = decoded
                    .items
                    .iter()
                    .filter(|i| filter.matches(i, t0))
                    .map(|i| i.to_json(false))
                    .collect();
                assert_eq!(page["matched"], want.len(), "{text}");
                assert_eq!(page["rows"], Value::Array(want), "{text}");
            }
            Err(error) => assert_eq!(page["error"], error, "{text}"),
        }
    }

    let item = api("item?id=9");
    check_shape(&item).unwrap();
    assert_eq!(item, decoded.items[9].to_json(true));
    for (path, status) in [
        ("item?id=100000", "404"),
        ("item", "400"),
        ("item?id=-1", "400"),
        ("items?after=x", "400"),
        ("items?filter=%zz", "400"),
        ("items?filter=%ff", "400"),
        ("items?filter=%2", "400"),
    ] {
        let answer = get(address, &format!("/{token}/api/{path}"));
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{path}: {answer}"
        );
        assert_headers(&answer);
    }
}

#[test]
fn text_of_a_recording_stays_json_data() {
    let (address, token) = start();
    let answer = get(address, &format!("/{token}/api/item?id=16"));
    assert!(answer.contains("\r\nContent-Type: application/json\r\n"));
    assert!(answer.contains("\r\nX-Content-Type-Options: nosniff\r\n"));
    let item: Value = serde_json::from_str(body(&answer)).unwrap();
    // The page gets the text unchanged and shows it as text.
    assert!(item["summary"]
        .as_str()
        .unwrap()
        .starts_with("<script>alert(\"1\")</script> &amp; '"));
    assert!(!body(&answer).contains('\u{1b}'));
    // No response puts data of a recording into the page file.
    let page = get(address, &format!("/{token}/"));
    assert!(!page.contains("alert("));
}

#[test]
fn the_page_has_no_html_sink_and_no_external_url() {
    for name in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval",
        "Function(",
        "localStorage",
        "sessionStorage",
        "cookie",
    ] {
        assert!(!APP_JS.contains(name), "app.js contains {name}");
    }
    for file in [INDEX_HTML, APP_JS, STYLE_CSS] {
        assert!(!file.contains("http:") && !file.contains("https:"));
        assert!(!file.contains("url(") && !file.contains("@import"));
    }
    // The policy of 7.1 blocks inline scripts and styles.
    assert!(!INDEX_HTML.contains("<style") && !INDEX_HTML.contains("style="));
    assert_eq!(INDEX_HTML.matches("<script").count(), 1);
}
