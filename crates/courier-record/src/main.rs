//! `courier-record`: writes recordings for the Courier Inspector.

// A build without a command uses only a part of the module.
#[cfg_attr(not(any(feature = "sim", feature = "live")), allow(dead_code))]
mod args;

use args::Args;
use courier_record::Error;
use std::process::ExitCode;

const HELP: &str = "\
courier-record: records a Courier gateway or a Courier server

  courier-record sim SCENARIO --out DIR [--seed N]
  courier-record server  --record FILE [--limit-mb N] [--node NAME] [--dir DIR] [--listen ADDR]
  courier-record gateway --record FILE [--limit-mb N] [--node NAME]
                         [--ca FILE] [--resolve NAME=IP:PORT]... [--allow-private] [--no-blob]
                         [--verbose] [--radio-bridge IP:PORT]
                         [--virtual-device DIR [--every SECONDS]]

`sim` needs the cargo feature `sim` (default). `server` and `gateway` need the feature `live`.
`server` and `--virtual-device` read the files that `courier-setup` of the core writes.

The program refuses to write over a file. A recording stops at its size limit (default 64 MiB,
at most 256) and the node continues. The program writes each record at once, so a slow disk
delays the node.

A recording holds BLE addresses, identifiers of devices, server names and times. Treat it as
personal data if the devices or the gateway belong to persons. Courier is experimental. The
protocol and this tool have no cryptographic review.
";

#[cfg(feature = "keylog")]
const HELP_KEYLOG: &str = "
TEST BUILD with the feature `keylog`: `sim` takes `--keylog`, `server` takes `--keylog FILE`.
The key log holds SECRET KEYS of all devices that connect.
";

fn main() -> ExitCode {
    let mut args = Args::from_env();
    let command = args.word();
    let result: Result<(), Error> = match command.as_deref() {
        #[cfg(feature = "sim")]
        Some("sim") => sim(args),
        #[cfg(feature = "live")]
        Some("server") => live::server(args),
        #[cfg(feature = "live")]
        Some("gateway") => live::gateway(args),
        #[cfg(not(feature = "sim"))]
        Some("sim") => Err("this build has no simulator: use the cargo feature `sim`".into()),
        #[cfg(not(feature = "live"))]
        Some("server" | "gateway") => {
            Err("this build has no live nodes: use the cargo feature `live`".into())
        }
        Some("help" | "--help" | "-h") => {
            print!("{HELP}");
            #[cfg(feature = "keylog")]
            print!("{HELP_KEYLOG}");
            #[cfg(feature = "sim")]
            for s in courier_record::sim::SCENARIOS {
                println!("  {:16} {}", s.name, s.about);
            }
            return ExitCode::SUCCESS;
        }
        Some(c) => Err(args::Usage(format!("unknown command {c}")).into()),
        None => Err(args::Usage("a command is missing: see --help".into()).into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("courier-record: {e}");
            ExitCode::from(if e.is::<args::Usage>() { 2 } else { 1 })
        }
    }
}

#[cfg(feature = "sim")]
fn sim(mut args: Args) -> Result<(), Error> {
    use courier_record::sim;
    let options = sim::Options {
        out: args.required("--out")?,
        seed: args.parse("--seed")?,
        #[cfg(feature = "keylog")]
        keylog: args.switch("--keylog"),
    };
    let name = args
        .word()
        .ok_or(args::Usage("a scenario is missing: see --help".into()))?;
    args.end()?;
    #[cfg(feature = "keylog")]
    let warning = options
        .keylog
        .then(|| courier_record::key_log_warning(&options.out.join("keys.txt")));
    #[cfg(feature = "keylog")]
    warning.iter().for_each(|w| eprintln!("{w}"));
    let result = sim::run(&name, &options);
    #[cfg(feature = "keylog")]
    warning.iter().for_each(|w| eprintln!("{w}"));
    result
}

#[cfg(feature = "live")]
mod live {
    use super::args::{Args, Usage};
    use courier_capture::{Role, DEFAULT_FILE_LIMIT, MAX_FILE};
    use courier_record::{live, Error, Recorder, ServerTap};
    use std::path::PathBuf;
    use std::time::Duration;

    /// Creates the recording after all options are valid.
    struct Target {
        path: PathBuf,
        node: String,
        limit: u64,
    }

    impl Target {
        fn new(args: &mut Args, node: &str) -> Result<Target, Error> {
            const MIB: u64 = 1024 * 1024;
            let limit = args.parse::<u64>("--limit-mb")?;
            let limit = limit.map_or(DEFAULT_FILE_LIMIT, |n| n.saturating_mul(MIB));
            if !(MIB..=MAX_FILE).contains(&limit) {
                return Err(Usage("--limit-mb takes 1 to 256".into()).into());
            }
            Ok(Target {
                path: args.required("--record")?,
                node: args.value("--node")?.unwrap_or_else(|| node.into()),
                limit,
            })
        }
        fn create(&self, role: Role, keylog: bool) -> Result<Recorder, Error> {
            Recorder::create(&self.path, role, &self.node, keylog, self.limit)
                .map_err(|e| format!("{}: {e}", self.path.display()).into())
        }
    }

    pub fn server(mut args: Args) -> Result<(), Error> {
        let target = Target::new(&mut args, "srv-0")?;
        let dir = args.value("--dir")?.unwrap_or_else(|| "target/demo".into());
        let listen = args.value("--listen")?;
        #[cfg(feature = "keylog")]
        let keys: Option<PathBuf> = args.parse("--keylog")?;
        args.end()?;

        let files = courier_demo::files::server(dir.as_ref())?;
        #[cfg(feature = "keylog")]
        let has_keys = keys.is_some();
        #[cfg(not(feature = "keylog"))]
        let has_keys = false;
        let recorder = target.create(Role::Server, has_keys)?;
        let tap = ServerTap::new(recorder.clone());
        #[cfg(feature = "keylog")]
        let tap = match &keys {
            Some(path) => {
                let log = courier_capture::keylog::KeyLogWriter::create(path)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                eprintln!("{}", courier_record::key_log_warning(path));
                tap.with_key_log(log)
            }
            None => tap,
        };
        let options = live::ServerOptions {
            tap,
            recorder,
            files,
            listen: listen.unwrap_or_else(|| "127.0.0.1:8443".into()),
        };
        // The task that reads the standard input does not end by itself.
        let runtime = tokio::runtime::Runtime::new()?;
        let result = runtime.block_on(live::server(options));
        runtime.shutdown_background();
        #[cfg(feature = "keylog")]
        if let Some(path) = &keys {
            eprintln!("{}", courier_record::key_log_warning(path));
        }
        result
    }

    pub fn gateway(mut args: Args) -> Result<(), Error> {
        let target = Target::new(&mut args, "gw-0")?;
        let ca = match args.value("--ca")? {
            Some(path) => Some(std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?),
            None => None,
        };
        let mut hosts = Vec::new();
        while let Some(r) = args.value("--resolve")? {
            let host = r.split_once('=');
            let host = host.and_then(|(name, at)| Some((name.into(), at.parse().ok()?)));
            hosts.push(host.ok_or(Usage("--resolve needs NAME=IP:PORT".into()))?);
        }
        let (allow_private, no_blob) = (args.switch("--allow-private"), args.switch("--no-blob"));
        let verbose = args.switch("--verbose");
        let radio_bridge = args.parse("--radio-bridge")?;
        let device: Option<PathBuf> = args.parse("--virtual-device")?;
        let every = Duration::from_secs(args.parse("--every")?.unwrap_or(15));
        args.end()?;
        let options = live::GatewayOptions {
            recorder: target.create(Role::Gateway, false)?,
            ca,
            hosts,
            allow_private,
            blob: !no_blob,
            verbose,
            radio_bridge,
            virtual_device: device.map(|dir| (dir, every)),
        };
        tokio::runtime::Runtime::new()?.block_on(live::gateway(options))
    }
}
