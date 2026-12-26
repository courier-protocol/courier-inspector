//! Recordings of simulated scenarios. The simulator runs the device, gateway and server code of
//! the core on simulated time. The same seed gives the same files.

use crate::{header, Error, GatewayTap, Recorder, ServerTap, TimeBase};
use courier_capture::{Clock, Role, Writer, DEFAULT_FILE_LIMIT};
use courier_core::{Duration, Instant};
use courier_device::BindingEvent;
use courier_sim::world::{Host, SERVER_EPOCH};
use courier_sim::{apps::PATH_READ, BleLink, World};
use std::path::{Path, PathBuf};

const NAME: &str = "iot.example.com";
const SECOND: Duration = Duration::from_secs(1);
const MIN: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);

pub struct Scenario {
    pub name: &'static str,
    pub about: &'static str,
    seed: u64,
    run: fn(&mut Run) -> Result<(), Error>,
}

pub const SCENARIOS: [Scenario; 7] = [
    Scenario {
        name: "first-contact",
        about: "First handshake and one uplink through an online gateway",
        seed: 1,
        run: first_contact,
    },
    Scenario {
        name: "offline-gateway",
        about: "Uplink through an offline gateway that syncs 4 h later",
        seed: 1,
        run: offline_gateway,
    },
    Scenario {
        name: "downlink",
        about: "Request of the server to the device, and its response",
        seed: 1,
        run: downlink,
    },
    Scenario {
        name: "no-consent",
        about: "The device names a host that does not run Courier",
        seed: 1,
        run: no_consent,
    },
    Scenario {
        name: "lossy-link",
        about: "Lost frames and failed connections",
        seed: 10,
        run: lossy_link,
    },
    Scenario {
        name: "two-gateways",
        about: "The same uplink through two gateways",
        seed: 1,
        run: two_gateways,
    },
    Scenario {
        name: "key-update",
        about: "Key update after 30 days: two context sets",
        seed: 1,
        run: key_update,
    },
];

#[derive(Default)]
pub struct Options {
    /// Directory of the files. The program creates it. Existing files stay, and the run fails.
    pub out: PathBuf,
    /// Seed of all random numbers, the keys included.
    pub seed: Option<u64>,
    /// SECRET. Writes `keys.txt`. The keys of a simulation come from its seed.
    #[cfg(feature = "keylog")]
    pub keylog: bool,
}

/// Runs a scenario. It writes `srv-0.courier.jsonl` and one file `gw-N.courier.jsonl` per
/// gateway. It fails if the scenario does not reach its end, for example with an unlucky seed.
pub fn run(name: &str, options: &Options) -> Result<(), Error> {
    let scenario = SCENARIOS
        .iter()
        .find(|s| s.name == name)
        .ok_or_else(|| format!("unknown scenario {name}"))?;
    std::fs::create_dir_all(&options.out).map_err(|e| at(&options.out, e))?;
    let mut run = Run::new(options, options.seed.unwrap_or(scenario.seed))?;
    let result = (scenario.run)(&mut run);
    run.each_recorder(Recorder::close);
    result
}

fn at(path: &Path, e: std::io::Error) -> Error {
    format!("{}: {e}", path.display()).into()
}

/// A world with server 0, and with an observer at each node.
struct Run {
    w: World,
    out: PathBuf,
    recorders: Vec<Recorder>,
}

impl Run {
    fn new(options: &Options, seed: u64) -> Result<Run, Error> {
        let mut run = Run {
            w: World::new(seed),
            out: options.out.clone(),
            recorders: Vec::new(),
        };
        run.w.add_server(NAME);
        #[cfg(feature = "keylog")]
        let keylog = options.keylog;
        #[cfg(not(feature = "keylog"))]
        let keylog = false;
        // The clock of the simulated servers has another base than the clock of the world.
        let recorder = run.recorder(Role::Server, "srv-0", keylog, SERVER_EPOCH.as_millis())?;
        let tap = ServerTap::new(recorder);
        #[cfg(feature = "keylog")]
        let tap = if options.keylog {
            let path = run.out.join("keys.txt");
            let log = courier_capture::keylog::KeyLogWriter::create(&path);
            tap.with_key_log(log.map_err(|e| at(&path, e))?)
        } else {
            tap
        };
        run.w.servers[0].server().set_tap(Some(Box::new(tap)));
        Ok(run)
    }

    fn recorder(
        &mut self,
        role: Role,
        node: &str,
        keylog: bool,
        minus_ms: u64,
    ) -> Result<Recorder, Error> {
        let path = self.out.join(format!("{node}.courier.jsonl"));
        let header = header(role, Clock::Sim, node, keylog);
        let writer = Writer::create(&path, &header, DEFAULT_FILE_LIMIT).map_err(|e| at(&path, e));
        let recorder = Recorder::new(writer?, TimeBase::Machine { minus_ms });
        self.recorders.push(recorder.clone());
        Ok(recorder)
    }

    fn gateway(&mut self, online: bool) -> Result<usize, Error> {
        // The world tells a new gateway its state at once. It starts offline, so the observer
        // sees the change to online.
        let g = self.w.add_gateway(false);
        let recorder = self.recorder(Role::Gateway, &format!("gw-{g}"), false, 0)?;
        let tap = GatewayTap::new(recorder);
        self.w.gateways[g].gw.set_tap(Some(Box::new(tap)));
        self.w.set_online(g, online);
        Ok(g)
    }

    /// Writes the step into every recording.
    fn step(&mut self, text: &str) {
        self.each_recorder(|r, now| r.mark(now, text));
    }

    /// Calls `f` with each recorder and the present time of its machine. The server is first.
    fn each_recorder(&self, f: impl Fn(&Recorder, Instant)) {
        let now = self.w.now;
        for (i, r) in self.recorders.iter().enumerate() {
            f(r, if i == 0 { now + SERVER_EPOCH } else { now });
        }
    }

    fn until(&mut self, what: &str, limit: Duration, f: impl Fn(&World) -> bool) -> Done {
        if self.w.run_until(limit, f) {
            return Ok(());
        }
        Err(format!("the scenario did not reach: {what}. Try another seed.").into())
    }

    /// A contact in which the device completes its first handshake.
    fn first_handshake(&mut self, d: usize, g: usize) -> Done {
        self.step("the device meets the gateway for the first time");
        self.w.enter(d, g);
        self.until("first handshake", HOUR, |w| {
            w.binding_active(d, 0) && w.devices[d].dev.state() == courier_device::DeviceState::Idle
        })?;
        self.w.leave(d, g);
        self.w.run(MIN);
        Ok(())
    }

    fn meet(&mut self, d: usize, g: usize, length: Duration) {
        self.w.enter(d, g);
        self.w.run(length);
        self.w.leave(d, g);
    }
}

type Done = Result<(), Error>;

fn has_result(d: usize, payload: &'static [u8]) -> impl Fn(&World) -> bool {
    move |w| !w.results(d, payload).is_empty()
}

fn first_contact(r: &mut Run) -> Done {
    let g = r.gateway(true)?;
    let d = r.w.add_device(0);
    r.w.uplink(d, b"temperature 21.5");
    r.first_handshake(d, g)?;
    r.until("response", SECOND, has_result(d, b"temperature 21.5"))
}

fn offline_gateway(r: &mut Run) -> Done {
    let g = r.gateway(true)?;
    let d = r.w.add_device(0);
    r.first_handshake(d, g)?;
    r.step("the gateway goes offline");
    r.w.set_online(g, false);
    r.w.uplink(d, b"door open");
    r.meet(d, g, MIN);
    r.step("the device is gone, the gateway stays offline for 4 h");
    r.w.run(Duration::from_hours(4));
    r.step("the gateway is online again");
    r.w.set_online(g, true);
    r.w.run(MIN);
    r.step("the device comes back");
    r.w.enter(d, g);
    r.until("response", HOUR, has_result(d, b"door open"))?;
    r.w.leave(d, g);
    r.w.run(MIN);
    Ok(())
}

fn downlink(r: &mut Run) -> Done {
    let g = r.gateway(true)?;
    let d = r.w.add_device(0);
    r.first_handshake(d, g)?;
    r.step("the server sends a request to the device");
    let h =
        r.w.downlink(0, d, PATH_READ, b"battery?")
            .map_err(|e| e.to_string())?;
    r.w.enter(d, g);
    let done = move |w: &World| !w.downlink_results(0, h).is_empty();
    r.until("response of the device", HOUR, done)?;
    r.w.leave(d, g);
    r.w.run(MIN);
    Ok(())
}

fn no_consent(r: &mut Run) -> Done {
    // The name leads to a host with a valid certificate and without Courier.
    r.w.dns.insert(NAME.into(), Host::Foreign);
    let g = r.gateway(true)?;
    let d = r.w.add_device(0);
    r.w.uplink(d, b"temperature 21.5");
    r.step("the device names a host that does not run Courier");
    // With a slow link and a fast network the refusal arrives during the first uplink. The
    // gateway then rejects the uplink with a NACK.
    let slow = BleLink {
        bytes_per_ms: 1,
        att_mtu: 23,
        ..BleLink::default()
    };
    r.w.gateways[g].net.latency = (5, 10);
    r.w.enter_with(d, g, slow);
    r.w.run(Duration::from_mins(2));
    r.w.leave(d, g);
    r.w.run(MIN);
    if r.w.foreign.is_empty() {
        return Err("the gateway did not ask the host for its consent".into());
    }
    Ok(())
}

fn lossy_link(r: &mut Run) -> Done {
    let g = r.gateway(true)?;
    let d = r.w.add_device(0);
    r.first_handshake(d, g)?;
    r.step("the link loses frames and connections");
    let bad = BleLink {
        advertisement_loss: 0.3,
        connect_failure: 0.4,
        frame_loss: 0.15,
        ..BleLink::default()
    };
    // Several frames per message, so a loss can leave a part of a message.
    const LONG: &[u8] = &[b'x'; 600];
    r.w.uplink(d, LONG);
    r.w.uplink(d, b"after the long one");
    r.w.enter_with(d, g, bad);
    r.until("both responses", Duration::from_hours(6), |w| {
        has_result(d, LONG)(w) && has_result(d, b"after the long one")(w)
    })?;
    r.w.leave(d, g);
    r.w.run(MIN);
    Ok(())
}

fn two_gateways(r: &mut Run) -> Done {
    let (a, b) = (r.gateway(true)?, r.gateway(true)?);
    let d = r.w.add_device(0);
    r.first_handshake(d, a)?;
    r.step("both gateways go offline, the device meets one after the other");
    r.w.set_online(a, false);
    r.w.set_online(b, false);
    r.w.uplink(d, b"seen twice");
    for g in [a, b] {
        r.meet(d, g, Duration::from_mins(10));
        r.w.run(MIN);
    }
    r.step("both gateways are online again");
    r.w.set_online(b, true);
    r.w.run(MIN);
    r.w.set_online(a, true);
    r.w.run(MIN);
    r.w.enter(d, a);
    r.until(
        "response",
        Duration::from_hours(2),
        has_result(d, b"seen twice"),
    )?;
    r.w.leave(d, a);
    r.w.run(MIN);
    Ok(())
}

fn key_update(r: &mut Run) -> Done {
    let g = r.gateway(true)?;
    let d = r.w.add_device(0);
    r.first_handshake(d, g)?;
    r.w.run(Duration::from_hours(30 * 24));
    r.step("30 days later: the device changes its keys");
    r.w.uplink(d, b"with the old keys");
    r.w.enter(d, g);
    r.until("key update", HOUR, |w| {
        let events = w.devices[d].app.events.iter();
        let active = events.filter(|(_, e)| *e == BindingEvent::ContextActive);
        active.count() == 2 && has_result(d, b"with the old keys")(w)
    })?;
    r.w.uplink(d, b"with the new keys");
    r.until("response", HOUR, has_result(d, b"with the new keys"))?;
    r.w.leave(d, g);
    r.w.run(MIN);
    Ok(())
}
