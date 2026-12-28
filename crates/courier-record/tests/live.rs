//! Server, gateway and virtual device in one process, over HTTPS on the loopback interface. No
//! radio. `courier-demo` of the core has the same test without recordings.

mod common;

use common::{read, Dir};
use courier_capture::{Clock, Event, Request, Role, DEFAULT_FILE_LIMIT};
use courier_core::Instant;
use courier_demo::{files, gateway, server, virtual_device};
use courier_gateway::{Config, Gateway};
use courier_net::client::{ClientConfig, HttpsTransport};
use courier_net::server::{serve, tls_config};
use courier_record::{GatewayTap, Recorder, ServerTap};
use rand_core::OsRng;
use std::time::Duration;
use tokio::sync::mpsc;

const NAME: &str = "iot.example.com";

#[tokio::test]
async fn recordings_of_both_sides() {
    let dir = Dir::new("live");
    files::create(&dir.0, NAME).unwrap();
    let path = |name: &str| dir.0.join(name);
    let record = |file: &str, role, keylog| {
        Recorder::create(&path(file), role, "node", keylog, DEFAULT_FILE_LIMIT).unwrap()
    };

    let f = files::server(&dir.0).unwrap();
    let (demo, _) = server::create(&f, Box::new(|_| {})).unwrap();
    let srv = record("srv.courier.jsonl", Role::Server, cfg!(feature = "keylog"));
    let tap = ServerTap::new(srv.clone());
    #[cfg(feature = "keylog")]
    let tap =
        tap.with_key_log(courier_capture::keylog::KeyLogWriter::create(&path("keys.txt")).unwrap());
    demo.with(|s, _, _| s.set_tap(Some(Box::new(tap))));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let tls = tls_config(&f.chain, &f.tls_key).unwrap();
    tokio::spawn(serve(listener, tls, demo.clone()));

    let ca = std::fs::read(path(files::CA)).unwrap();
    let mut client = ClientConfig::default();
    client.allow_private_addresses = true;
    client.roots = Some(reqwest::Certificate::from_pem_bundle(&ca).unwrap());
    client.hosts = [(NAME.to_string(), at)].into();
    let (net, results) = HttpsTransport::new(client);
    let (events, ble_events) = mpsc::channel(1024);
    let (tx, mut lines) = mpsc::unbounded_channel();
    let (identity, home) = files::device(&dir.0).unwrap();
    let log = Box::new(move |l| drop(tx.send(l)));
    let central = virtual_device::start(&identity, &home, events, log).unwrap();
    central.uplink("21.5");
    let mut machine = Gateway::new(Config::default(), OsRng);
    let gw = record("gw.courier.jsonl", Role::Gateway, false);
    machine.set_tap(Some(Box::new(GatewayTap::new(gw.clone()))));
    tokio::spawn(gateway::run(machine, central, ble_events, net, results));

    let done = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(l) = lines.recv().await {
            if l.contains("response got 21.5") {
                return;
            }
        }
        panic!("the device ended");
    });
    done.await.expect("a response within 20 s");
    gw.close(Instant::ZERO);
    srv.close(Instant::ZERO);

    let (g, s) = (
        read(&path("gw.courier.jsonl")),
        read(&path("srv.courier.jsonl")),
    );
    assert!(matches!(g.header.clock, Clock::Unix { start_ms } if start_ms > 1_700_000_000_000));
    assert!(g.records.last().unwrap().1.t < 30_000);
    let any = |f: fn(&Event) -> bool| g.records.iter().any(|(_, r)| f(&r.event));
    assert!(any(|e| matches!(e, Event::Adv { .. })));
    assert!(any(|e| matches!(e, Event::Connected { .. })));
    assert!(any(|e| matches!(e, Event::Rx { .. })));
    let syncs = s.records.iter();
    let syncs = syncs.filter(|(_, r)| matches!(r.event, Event::Sync { status: 200, .. }));
    assert!(syncs.count() >= 3);

    // Both files have the clock of this computer: no `sync` is before its request.
    let start = |r: &courier_capture::Recording| match r.header.clock {
        Clock::Unix { start_ms } => start_ms,
        Clock::Sim => panic!("a simulated clock"),
    };
    let mut pairs = 0;
    for (_, sync) in &s.records {
        let Event::Sync { body, .. } = &sync.event else {
            continue;
        };
        let first = g.records.iter().find(
            |(_, r)| matches!(&r.event, Event::Request { request: Request::Sync { body: b }, .. } if b == body),
        );
        let (_, request) = first.expect("the request of each sync");
        assert!(start(&g) + request.t <= start(&s) + sync.t);
        pairs += 1;
    }
    assert!(pairs >= 3);

    #[cfg(feature = "keylog")]
    {
        let text = std::fs::read(path("keys.txt")).unwrap();
        let log = courier_capture::keylog::read(&text[..]).unwrap();
        assert_eq!(log.entries.len(), 1);
        let plain = common::decrypt_uplinks(&s, &log);
        assert!(plain.iter().any(|p| p == b"21.5"));
    }
}
