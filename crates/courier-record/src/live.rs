//! The demo gateway and the demo server of the core, with a recording. The two functions repeat
//! the `main` functions of `courier-demo`, because the core cannot depend on this repository.

use crate::{Error, GatewayTap, Recorder, ServerTap};
use courier_core::Instant;
use courier_demo::{bridge, files, gateway, logger, server, virtual_device};
use courier_gateway::{Config, Gateway};
use courier_net::client::{has_internet_access, ClientConfig, HttpsTransport};
use courier_net::server::{serve, tls_config};
use rand_core::OsRng;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

pub struct GatewayOptions {
    pub recorder: Recorder,
    /// Certificates that the gateway trusts, as PEM.
    pub ca: Option<Vec<u8>>,
    /// Fixed addresses of server names.
    pub hosts: Vec<(String, SocketAddr)>,
    pub allow_private: bool,
    pub blob: bool,
    pub verbose: bool,
    pub radio_bridge: Option<SocketAddr>,
    /// Directory with the keys of a virtual device, and the time between two uplinks.
    pub virtual_device: Option<(PathBuf, Duration)>,
}

pub struct ServerOptions {
    /// Observer with the recorder, and with the key log if the operator wants one.
    pub tap: ServerTap,
    pub recorder: Recorder,
    /// Files of `courier-setup`.
    pub files: files::ServerFiles,
    pub listen: String,
}

/// Ends with SIGTERM or SIGINT.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Runs a gateway until SIGTERM, SIGINT or the end of the radio.
pub async fn gateway(o: GatewayOptions) -> Result<(), Error> {
    let mut client = ClientConfig {
        allow_private_addresses: o.allow_private,
        ..Default::default()
    };
    if let Some(pem) = o.ca {
        client.roots = Some(reqwest::Certificate::from_pem_bundle(&pem)?);
    }
    client.hosts.extend(o.hosts);
    logger::start(o.verbose);

    let config = Config {
        allow_private_addresses: o.allow_private,
        blob: o.blob,
        ..Config::default()
    };
    let mut machine = Gateway::new(config, OsRng);
    machine.set_tap(Some(Box::new(GatewayTap::new(o.recorder.clone()))));
    // A server on this host needs no network.
    let local = client.hosts.values().any(|a| a.ip().is_loopback());
    let online = move || local || has_internet_access();
    let (net, results) = HttpsTransport::new(client);
    let (events, ble_events) = mpsc::channel(1024);

    let ended = || Err::<(), Error>("the radio ended".into());
    let result = if let Some((dir, every)) = o.virtual_device {
        let (identity, home) = files::device(&dir)?;
        let log = Box::new(|line| println!("{line}"));
        let central = virtual_device::start(&identity, &home, events, log)?;
        let sender = central.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(every.max(Duration::from_secs(1)));
            let mut n = 0u64;
            loop {
                timer.tick().await;
                n += 1;
                sender.uplink(&format!("reading {n}"));
            }
        });
        tokio::select! {
            () = gateway::run_with(machine, central, ble_events, net, results, online) => ended(),
            () = stop_signal() => Ok(()),
        }
    } else if let Some(at) = o.radio_bridge {
        let central = bridge::open(at, events).await?;
        println!("radio bridge open");
        tokio::select! {
            () = gateway::run_with(machine, central, ble_events, net, results, online) => ended(),
            () = stop_signal() => Ok(()),
        }
    } else {
        let central = courier_ble::open(events).await?;
        println!("scan started");
        tokio::select! {
            () = gateway::run_with(machine, central, ble_events, net, results, online) => ended(),
            () = stop_signal() => Ok(()),
        }
    };
    o.recorder.close(Instant::ZERO);
    // The end of the driver above closes the connections and the scan. Its tasks need a moment.
    tokio::time::sleep(Duration::from_millis(500)).await;
    result
}

/// Runs a server until SIGTERM or SIGINT. The standard input takes the commands of the demo
/// server.
pub async fn server(o: ServerOptions) -> Result<(), Error> {
    let files = o.files;
    let tls = tls_config(&files.chain, &files.tls_key)?;
    let listener = std::net::TcpListener::bind(&o.listen)?;
    logger::start(false);
    let (demo, mut device) = server::create(&files, Box::new(|line| println!("{line}")))?;
    demo.with(|s, _, _| s.set_tap(Some(Box::new(o.tap))))?;
    println!(
        "{} on https://{}",
        files.name.as_str(),
        listener.local_addr()?
    );

    let timers = async {
        loop {
            match demo.tick() {
                Ok(wait) => tokio::time::sleep(wait).await,
                // The state in memory can be half changed. The program ends.
                Err(e) => return Err::<(), Error>(e.into()),
            }
        }
    };
    let sender = demo.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            match server::command(&sender, &mut device, &line) {
                Ok(text) => println!("{text}"),
                Err(e) => println!("{e}"),
            }
        }
    });
    let result = tokio::select! {
        r = serve(listener, tls, demo.clone()) => r.map_err(Error::from),
        r = timers => r,
        () = stop_signal() => Ok(()),
    };
    o.recorder.close(Instant::ZERO);
    result
}
