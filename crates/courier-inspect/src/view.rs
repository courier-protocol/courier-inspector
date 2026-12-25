//! Local viewer. Section 7 of the design describes it.
//!
//! The server is a small HTTP/1.1 server on `std::net`. It answers GET requests on the loopback
//! interface only. Every response ends the connection.

use courier_decode::{Decoded, Filter, VERSION};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

const INDEX_HTML: &str = include_str!("../viewer/index.html");
const APP_JS: &str = include_str!("../viewer/app.js");
const STYLE_CSS: &str = include_str!("../viewer/style.css");

/// Longest request line and headers together.
const MAX_HEAD: usize = 8 * 1024;
/// Time that a client has to send its request.
const READ_TIME: Duration = Duration::from_secs(5);
/// Time that a client has to take the response.
const WRITE_TIME: Duration = Duration::from_secs(30);
/// Connections that the server handles at the same time. Others wait in the backlog.
const CONNECTIONS: usize = 8;
const DEFAULT_ROWS: usize = 500;
const MAX_ROWS: usize = 2000;

const HEADERS: &str = "\
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; \
connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
X-Content-Type-Options: nosniff\r\n\
Cache-Control: no-store\r\n\
Referrer-Policy: no-referrer\r\n\
Cross-Origin-Resource-Policy: same-origin\r\n\
Connection: close\r\n";

/// Serves the decoded recordings on `127.0.0.1` until the program ends.
pub fn serve(decoded: Decoded, port: u16) -> io::Result<()> {
    let keys = decoded.summary.keys > 0;
    let server = Server::bind(decoded, port)?;
    let mut out = io::stdout().lock();
    writeln!(out, "viewer: {}", server.url())?;
    if keys {
        write!(out, "The page shows decrypted content. ")?;
    }
    writeln!(out, "Close the program with Ctrl-C.")?;
    out.flush()?;
    drop(out);
    server.run();
    Ok(())
}

struct Server {
    listener: TcpListener,
    site: Site,
}

/// What every connection needs.
struct Site {
    decoded: Decoded,
    port: u16,
    /// First path segment of every URL.
    token: String,
}

impl Server {
    /// Binds the loopback address. No argument changes the address.
    fn bind(decoded: Decoded, port: u16) -> io::Result<Server> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let port = listener.local_addr()?.port();
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
        let token = courier_capture::hex::encode(&random);
        let site = Site {
            decoded,
            port,
            token,
        };
        Ok(Server { listener, site })
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/{}/", self.site.port, self.site.token)
    }

    fn run(self) {
        let site = &self.site;
        let listener = &self.listener;
        std::thread::scope(|scope| {
            for _ in 0..CONNECTIONS {
                scope.spawn(move || loop {
                    match listener.accept() {
                        // A connection that fails concerns only its client.
                        Ok((stream, _)) => drop(site.connection(stream)),
                        // For example no free file descriptor. Do not spin.
                        Err(_) => std::thread::sleep(Duration::from_millis(100)),
                    }
                });
            }
        });
    }
}

struct Reply {
    status: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Reply {
    fn ok(content_type: &'static str, body: impl Into<Vec<u8>>) -> Reply {
        Reply {
            status: "200 OK",
            content_type,
            body: body.into(),
        }
    }
    fn json(value: &Value) -> Reply {
        Reply::ok("application/json", value.to_string())
    }
    fn error(status: &'static str) -> Reply {
        Reply {
            status,
            content_type: "text/plain; charset=utf-8",
            body: format!("{status}\n").into_bytes(),
        }
    }
}

/// Reads the request line and the headers. `None`: too long, too slow or ended early.
fn read_head(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let deadline = Instant::now() + READ_TIME;
    let mut head = Vec::new();
    let mut part = [0u8; 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut part)?;
        if n == 0 {
            return Ok(None);
        }
        head.extend_from_slice(&part[..n]);
        let end = head.windows(4).position(|w| w == b"\r\n\r\n");
        if end.map_or(head.len(), |i| i + 4) > MAX_HEAD {
            return Ok(None);
        }
        if let Some(end) = end {
            head.truncate(end);
            return Ok(Some(head));
        }
    }
}

/// Decodes a value of a query. `None` for a wrong escape or for bytes that are not UTF-8.
fn percent_decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let digit = |b: Option<u8>| char::from(b?).to_digit(16);
                let (high, low) = (digit(bytes.next())?, digit(bytes.next())?);
                (high * 16 + low) as u8
            }
            b => b,
        });
    }
    String::from_utf8(out).ok()
}

/// The decoded value of `name` in a query. `Err` if it cannot be decoded.
fn parameter(query: &str, name: &str) -> Result<Option<String>, ()> {
    let mut pairs = query.split('&').filter_map(|p| p.split_once('='));
    match pairs.find(|(n, _)| *n == name) {
        Some((_, v)) => percent_decode(v).map(Some).ok_or(()),
        None => Ok(None),
    }
}

fn number(query: &str, name: &str) -> Result<Option<usize>, ()> {
    match parameter(query, name)? {
        Some(v) => v.parse().map(Some).map_err(drop),
        None => Ok(None),
    }
}

impl Site {
    fn connection(&self, mut stream: TcpStream) -> io::Result<()> {
        let Some(head) = read_head(&mut stream)? else {
            return Ok(());
        };
        let reply = self.answer(&head);
        let mut out = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{HEADERS}\r\n",
            reply.status,
            reply.content_type,
            reply.body.len()
        )
        .into_bytes();
        out.extend_from_slice(&reply.body);
        let deadline = Instant::now() + WRITE_TIME;
        stream.set_write_timeout(Some(READ_TIME))?;
        for part in out.chunks(64 * 1024) {
            if Instant::now() > deadline {
                return Ok(());
            }
            stream.write_all(part)?;
        }
        stream.shutdown(Shutdown::Write)
    }

    /// `Host` names this server. A name of another site that resolves to the loopback address
    /// (DNS rebinding) does not.
    fn is_own_host(&self, host: &str) -> bool {
        ["127.0.0.1", "localhost"]
            .iter()
            .any(|name| host.eq_ignore_ascii_case(&format!("{name}:{}", self.port)))
    }

    fn answer(&self, head: &[u8]) -> Reply {
        let bad = || Reply::error("400 Bad Request");
        let Ok(head) = std::str::from_utf8(head) else {
            return bad();
        };
        let mut lines = head.split("\r\n");
        let request: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
        let [method, target, version] = request[..] else {
            return bad();
        };
        if !version.starts_with("HTTP/1.") {
            return bad();
        }
        let (mut hosts, mut origins) = (Vec::new(), Vec::new());
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                return bad();
            };
            if name.eq_ignore_ascii_case("host") {
                hosts.push(value.trim());
            } else if name.eq_ignore_ascii_case("origin") {
                origins.push(value.trim());
            }
        }
        let host = match hosts[..] {
            [host] if self.is_own_host(host) => host,
            _ => return Reply::error("421 Misdirected Request"),
        };
        let own = format!("http://{host}");
        if origins.iter().any(|o| !o.eq_ignore_ascii_case(&own)) {
            return Reply::error("403 Forbidden");
        }
        if method != "GET" {
            return Reply::error("405 Method Not Allowed");
        }
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        match self.below_token(path) {
            Some("") => Reply::ok("text/html; charset=utf-8", INDEX_HTML),
            Some("app.js") => Reply::ok("text/javascript; charset=utf-8", APP_JS),
            Some("style.css") => Reply::ok("text/css; charset=utf-8", STYLE_CSS),
            Some("api/summary") => Reply::json(&self.summary()),
            Some("api/items") => self.items(query).unwrap_or_else(|()| bad()),
            Some("api/item") => self.item(query).unwrap_or_else(|()| bad()),
            _ => Reply::error("404 Not Found"),
        }
    }

    /// The part of the path after `/<token>/`.
    fn below_token<'a>(&self, path: &'a str) -> Option<&'a str> {
        let (token, rest) = path.strip_prefix('/')?.split_once('/')?;
        // The time of the comparison does not depend on the position of the first difference.
        let same = token.len() == self.token.len()
            && token
                .bytes()
                .zip(self.token.bytes())
                .fold(0, |d, (a, b)| d | (a ^ b))
                == 0;
        same.then_some(rest)
    }

    fn summary(&self) -> Value {
        let d = &self.decoded;
        let sources: Vec<Value> = d
            .sources
            .iter()
            .enumerate()
            .map(|(i, s)| s.to_json(i))
            .collect();
        json!({
            "version": VERSION,
            "sources": sources,
            "summary": d.summary.to_json(),
            "total": d.items.len(),
        })
    }

    fn items(&self, query: &str) -> Result<Reply, ()> {
        let after = number(query, "after")?;
        let limit = number(query, "limit")?.unwrap_or(DEFAULT_ROWS);
        let limit = limit.clamp(1, MAX_ROWS);
        let text = parameter(query, "filter")?.unwrap_or_default();
        let total = self.decoded.items.len();
        let filter: Filter = match text.parse() {
            Ok(filter) => filter,
            Err(error) => {
                return Ok(Reply::json(&json!({
                    "total": total, "matched": 0, "rows": [], "next": null, "error": error,
                })))
            }
        };
        let t0 = self.decoded.summary.t_first_ms;
        let (mut matched, mut more, mut next) = (0, false, None);
        let mut rows = Vec::new();
        for item in self.decoded.items.iter() {
            if !filter.matches(item, t0) {
                continue;
            }
            matched += 1;
            if after.is_some_and(|a| item.id <= a) {
                continue;
            }
            if rows.len() < limit {
                next = Some(item.id);
                rows.push(item.to_json(false));
            } else {
                more = true;
            }
        }
        Ok(Reply::json(&json!({
            "total": total, "matched": matched, "rows": rows,
            "next": next.filter(|_| more), "error": null,
        })))
    }

    fn item(&self, query: &str) -> Result<Reply, ()> {
        let id = number(query, "id")?.ok_or(())?;
        Ok(match self.decoded.items.get(id) {
            Some(item) => Reply::json(&item.to_json(true)),
            None => Reply::error("404 Not Found"),
        })
    }
}
