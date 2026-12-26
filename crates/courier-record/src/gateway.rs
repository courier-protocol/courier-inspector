//! Observer of a gateway.

use crate::Recorder;
use courier_capture::{Bytes, Event, Failure, FailureKind, Request, Response};
use courier_core::Instant;
use courier_gateway as gw;
use courier_gateway::{Action, NetError, NetRequest, NetResponse, Tap};
use std::collections::HashMap;

/// A repeated advertisement is written again after this time.
const REPEAT_MS: u64 = 5000;
const PAIRS_MAX: usize = 1024;

struct Heard {
    written: u64,
    connectable: bool,
    /// Equal advertisements since then.
    repeats: u32,
}

/// Writes the events and actions of one gateway.
pub struct GatewayTap {
    recorder: Recorder,
    /// Advertisements by address and data.
    heard: HashMap<([u8; 6], Vec<u8>), Heard>,
}

impl GatewayTap {
    pub fn new(recorder: Recorder) -> GatewayTap {
        GatewayTap {
            recorder,
            heard: HashMap::new(),
        }
    }

    /// Number of advertisements left out before this one, or `None` to leave out this one, too.
    fn repeats(&mut self, t: u64, addr: [u8; 6], data: &[u8], connectable: bool) -> Option<u32> {
        let key = (addr, data.to_vec());
        let mut repeats = 0;
        if let Some(h) = self.heard.get_mut(&key) {
            if h.connectable == connectable && t < h.written.saturating_add(REPEAT_MS) {
                h.repeats = h.repeats.saturating_add(1);
                return None;
            }
            repeats = h.repeats;
        } else if self.heard.len() >= PAIRS_MAX {
            self.heard.clear();
        }
        let heard = Heard {
            written: t,
            connectable,
            repeats: 0,
        };
        self.heard.insert(key, heard);
        Some(repeats)
    }
}

/// A frame. Blob data is encrypted firmware: only its header is of use.
fn frame(data: &[u8]) -> Bytes {
    const BLOB_HEADER: usize = 5;
    match data.first() {
        Some(h) if h >> 6 == 2 => Bytes::cut(data, BLOB_HEADER),
        _ => data.into(),
    }
}

/// The encoders fail only for values that the core does not accept from a peer.
fn body<E>(encoded: Result<Vec<u8>, E>) -> Bytes {
    encoded.unwrap_or_default()[..].into()
}

fn request(request: &NetRequest) -> (&str, Request) {
    match request {
        NetRequest::Consent { name } => (name.as_str(), Request::Consent),
        NetRequest::Sync { name, body: b } => {
            let body = body(b.encode());
            (name.as_str(), Request::Sync { body })
        }
        NetRequest::BlobMap { name, blob_id } => {
            (name.as_str(), Request::BlobMap { blob: *blob_id })
        }
        NetRequest::BlobData {
            name,
            blob_id,
            offset,
            len,
        } => {
            let request = Request::BlobData {
                blob: *blob_id,
                offset: *offset,
                count: *len,
            };
            (name.as_str(), request)
        }
    }
}

fn result(result: &gw::NetResult) -> Result<Response, Failure> {
    match result {
        Ok(NetResponse::Consent(c)) => Ok(Response::Consent {
            body: body(c.encode()),
        }),
        Ok(NetResponse::Sync(s)) => Ok(Response::Sync {
            body: body(s.encode()),
        }),
        Ok(NetResponse::Blob(b)) => Ok(Response::Blob { size: b.len() }),
        Err(e) => {
            let (kind, retry_s) = match e {
                NetError::Connect => (FailureKind::Connect, None),
                NetError::Rejected => (FailureKind::Rejected, None),
                NetError::TooLarge => (FailureKind::TooLarge, None),
                NetError::Overloaded { retry_after_s } => (FailureKind::Overloaded, *retry_after_s),
                NetError::Failed => (FailureKind::Failed, None),
                NetError::Offline => (FailureKind::Offline, None),
            };
            Err(Failure { kind, retry_s })
        }
    }
}

impl Tap for GatewayTap {
    fn event(&mut self, now: Instant, event: &gw::Event<'_>) {
        let event = match event {
            gw::Event::Advertisement {
                addr,
                data,
                rssi,
                connectable,
            } => {
                let t = self.recorder.lock().t(now);
                let Some(repeats) = self.repeats(t, addr.0, data, *connectable) else {
                    return;
                };
                Event::Adv {
                    addr: addr.0,
                    data: (*data).into(),
                    rssi: *rssi,
                    connectable: *connectable,
                    repeats,
                }
            }
            gw::Event::Connected {
                addr,
                conn,
                att_mtu,
            } => Event::Connected {
                addr: addr.0,
                conn: conn.0,
                att_mtu: *att_mtu,
            },
            gw::Event::ConnectFailed { addr } => Event::ConnectFailed { addr: addr.0 },
            gw::Event::MtuChanged { conn, att_mtu } => Event::Mtu {
                conn: conn.0,
                att_mtu: *att_mtu,
            },
            gw::Event::Frame { conn, data } => Event::Rx {
                conn: conn.0,
                frame: frame(data),
            },
            gw::Event::Disconnected { conn } => Event::Disconnected { conn: conn.0 },
            gw::Event::Online(on) => Event::Online { on: *on },
            gw::Event::PrepareOffline { carry_time_s } => Event::PrepareOffline {
                carry_s: *carry_time_s,
            },
            gw::Event::Net { id, result: r } => Event::Response {
                id: id.0,
                result: result(r),
            },
            // The position is location data of the operator.
            gw::Event::Tick | gw::Event::WritesDone { .. } | gw::Event::Position(_) => return,
        };
        self.recorder.lock().write(now, event);
    }

    fn action(&mut self, now: Instant, action: &Action) {
        let event = match action {
            Action::Connect { addr } => Event::Connect { addr: addr.0 },
            Action::Write { conn, frame: f } => Event::Tx {
                conn: conn.0,
                frame: frame(f),
            },
            Action::Disconnect { conn } => Event::Disconnect { conn: conn.0 },
            Action::Net { id, request: r } => {
                let (name, request) = request(r);
                Event::Request {
                    id: id.0,
                    name: name.into(),
                    request,
                }
            }
        };
        self.recorder.lock().write(now, event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{header, TimeBase};
    use courier_capture::{read_all, Clock, Role, Writer};
    use courier_core::sync::Location;
    use courier_gateway::{BleAddr, ConnId};

    /// Records what `f` gives to the observer. The machine counts from 100 ms.
    fn record(name: &str, f: impl FnOnce(&mut GatewayTap)) -> Vec<(u64, Event)> {
        let path = std::env::temp_dir().join(format!("courier-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let header = header(Role::Gateway, Clock::Sim, "gw", false);
        let writer = Writer::create(&path, &header, 1 << 20).unwrap();
        let recorder = Recorder::new(writer, TimeBase::Machine { minus_ms: 100 });
        f(&mut GatewayTap::new(recorder));
        let file = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let r = read_all(&file[..]).unwrap();
        assert_eq!(r.bad_lines, 0);
        r.records.into_iter().map(|(_, r)| (r.t, r.event)).collect()
    }

    fn hear(tap: &mut GatewayTap, t: u64, addr: u8, data: &[u8], connectable: bool) {
        let event = gw::Event::Advertisement {
            addr: BleAddr([addr; 6]),
            data,
            rssi: None,
            connectable,
        };
        tap.event(Instant(100 + t), &event);
    }

    #[test]
    fn repeated_advertisements() {
        let events = record("repeats", |tap| {
            for t in (0..=5000).step_by(1000) {
                hear(tap, t, 1, b"a", true);
            }
            hear(tap, 5001, 1, b"b", true);
            hear(tap, 5002, 2, b"a", true);
            hear(tap, 5003, 1, b"a", true);
            hear(tap, 5004, 1, b"a", false);
            // A full table is cleared.
            for i in 0..PAIRS_MAX as u32 {
                hear(tap, 5005, 3, &i.to_be_bytes(), true);
            }
            hear(tap, 5006, 2, b"a", true);
            assert!(tap.heard.len() <= PAIRS_MAX);
        });
        let seen: Vec<_> = events
            .iter()
            .filter_map(|(t, e)| match e {
                Event::Adv { addr, repeats, .. } if addr[0] < 3 => Some((*t, addr[0], *repeats)),
                _ => None,
            })
            .collect();
        let expected = [
            (0, 1, 0),
            (5000, 1, 4),
            (5001, 1, 0),
            (5002, 2, 0),
            (5004, 1, 1),
            (5006, 2, 0),
        ];
        assert_eq!(seen, expected);
    }

    #[test]
    fn blob_data_and_position_are_left_out() {
        let blob = [&[0x80, 0, 1, 0, 2][..], &[0xee; 200]].concat();
        let events = record("blob", |tap| {
            let conn = ConnId(1);
            let now = Instant(100);
            let data = &blob[..];
            tap.event(now, &gw::Event::Frame { conn, data });
            let frame = blob.clone();
            tap.action(now, &Action::Write { conn, frame });
            tap.event(now, &gw::Event::Tick);
            tap.event(now, &gw::Event::WritesDone { conn });
            let position = gw::Fix {
                location: Location {
                    lat: 1,
                    lon: 2,
                    accuracy: None,
                },
                age: courier_core::Duration::from_secs(0),
            };
            tap.event(now, &gw::Event::Position(Some(position)));
        });
        let frame = Bytes {
            data: blob[..5].to_vec(),
            len: 205,
        };
        let f = frame.clone();
        assert_eq!(
            events,
            [
                (0, Event::Rx { conn: 1, frame }),
                (0, Event::Tx { conn: 1, frame: f })
            ]
        );
    }

    #[test]
    fn requests_and_results() {
        let name = gw::ServerName::new("a.example.com").unwrap();
        let blob_id = [9; 16];
        let requests = [
            NetRequest::Consent { name: name.clone() },
            NetRequest::Sync {
                name: name.clone(),
                body: Default::default(),
            },
            NetRequest::BlobMap {
                name: name.clone(),
                blob_id,
            },
            NetRequest::BlobData {
                name: name.clone(),
                blob_id,
                offset: 4096,
                len: 8192,
            },
        ];
        let consent = gw::Consent {
            versions: vec![1],
            name,
            validity: None,
            blobs: false,
        };
        let results = [
            Ok(NetResponse::Consent(consent.clone())),
            Ok(NetResponse::Sync(Default::default())),
            Ok(NetResponse::Blob(vec![0; 77])),
            Err(NetError::Connect),
            Err(NetError::Rejected),
            Err(NetError::TooLarge),
            Err(NetError::Overloaded {
                retry_after_s: Some(9),
            }),
            Err(NetError::Failed),
            Err(NetError::Offline),
        ];
        let events = record("requests", |tap| {
            let id = gw::RequestId(4);
            for request in requests.clone() {
                tap.action(Instant(100), &Action::Net { id, request });
            }
            for result in results.clone() {
                tap.event(Instant(100), &gw::Event::Net { id, result });
            }
        });
        assert_eq!(events.len(), requests.len() + results.len());
        for ((_, e), r) in events.iter().zip(&requests) {
            let Event::Request {
                id: 4, request: x, ..
            } = e
            else {
                panic!("{e:?}");
            };
            assert_eq!(*x, request(r).1);
        }
        let Event::Response { result: Ok(r), .. } = &events[4].1 else {
            panic!("{:?}", events[4]);
        };
        let Response::Consent { body } = r else {
            panic!("{r:?}");
        };
        assert_eq!(gw::Consent::decode(&body.data), Ok(consent));
        for ((_, e), r) in events[4..].iter().zip(&results) {
            let Event::Response { result: x, .. } = e else {
                panic!("{e:?}");
            };
            assert_eq!(*x, result(r));
        }
    }
}
