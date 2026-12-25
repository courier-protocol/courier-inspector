//! `courier-inspect`: shows recordings. It never writes into a recording and never talks to a
//! gateway or a server.
#![forbid(unsafe_code)]

mod view;

use courier_capture::{keylog, read_all, Event, Next, Reader};
use courier_decode::{decode, escape, Decoded, Filter, Input, Item, Options, Stream};
use std::fs::File;
use std::io::{BufReader, Write};
use std::process::ExitCode;
use std::time::Duration;

const HELP: &str = "\
courier-inspect: shows recordings of Courier gateways and servers

  courier-inspect summary FILE... [--keys KEYLOG]
  courier-inspect list    FILE... [--keys KEYLOG] [--filter EXPR] [--limit N] [--json]
  courier-inspect show    FILE... [--keys KEYLOG] ID [--json]
  courier-inspect follow  FILE    [--keys KEYLOG] [--filter EXPR]
  courier-inspect view    FILE... [--keys KEYLOG] [--port N]

This version shows records without decoded content.
";
const COLUMNS: &str = "    ID      TIME  SRC CONN DIR   KIND              LEN  SUMMARY";
const POLL: Duration = Duration::from_millis(200);

enum Failure {
    /// Exit status 2.
    Usage(String),
    /// Exit status 1.
    Run(String),
    /// The reader of the output ended, for example `head`. Exit status 0.
    Output,
}
use Failure::{Run, Usage};

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Failure {
        match e.kind() {
            std::io::ErrorKind::BrokenPipe => Failure::Output,
            _ => Run(e.to_string()),
        }
    }
}

#[derive(Default)]
struct Args {
    words: Vec<String>,
    keys: Option<String>,
    filter: Option<String>,
    limit: Option<usize>,
    port: Option<u16>,
    json: bool,
}

impl Args {
    fn parse(allowed: &[&str], args: &[String]) -> Result<Args, Failure> {
        let mut out = Args::default();
        let mut args = args.iter();
        while let Some(a) = args.next() {
            if !a.starts_with("--") {
                out.words.push(a.clone());
                continue;
            }
            if !allowed.contains(&a.as_str()) {
                return Err(Usage(format!("unknown option {}", escape(a))));
            }
            if a == "--json" {
                out.json = true;
                continue;
            }
            let v = args.next().ok_or(Usage(format!("{a} needs a value")))?;
            let wrong = |_| Usage(format!("{a}: wrong value"));
            match a.as_str() {
                "--keys" => out.keys = Some(v.clone()),
                "--filter" => out.filter = Some(v.clone()),
                "--limit" => out.limit = Some(v.parse().map_err(wrong)?),
                _ => out.port = Some(v.parse().map_err(wrong)?),
            }
        }
        Ok(out)
    }

    fn filter(&self) -> Result<Filter, Failure> {
        let text = self.filter.as_deref().unwrap_or_default();
        text.parse().map_err(Usage)
    }

    fn keys(&self) -> Result<Vec<keylog::Entry>, Failure> {
        let Some(path) = &self.keys else {
            return Ok(Vec::new());
        };
        let file = open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.metadata()?.permissions().mode();
            if mode & 0o077 != 0 {
                let path = escape(path);
                eprintln!(
                    "warning: other users can read the key log {path} (mode {:o})",
                    mode & 0o777
                );
            }
        }
        let log = keylog::read(BufReader::new(file))?;
        if log.bad_lines > 0 {
            eprintln!("warning: {} bad lines in the key log", log.bad_lines);
        }
        if log.truncated {
            eprintln!("warning: the key log has too many lines, the rest is not used");
        }
        Ok(log.entries)
    }

    fn decode(&self) -> Result<Decoded, Failure> {
        if self.words.is_empty() {
            return Err(Usage("a file is missing".into()));
        }
        let mut inputs = Vec::new();
        for path in &self.words {
            let recording = read_all(BufReader::new(open(path)?))
                .map_err(|e| Run(format!("{}: {e}", escape(path))))?;
            let name = path.clone();
            inputs.push(Input { name, recording });
        }
        let keys = self.keys()?;
        decode(inputs, Options { keys }).map_err(|e| Run(e.to_string()))
    }
}

fn open(path: &str) -> Result<File, Failure> {
    File::open(path).map_err(|e| Run(format!("{}: {e}", escape(path))))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) | Err(Failure::Output) => ExitCode::SUCCESS,
        Err(Run(e)) => {
            eprintln!("courier-inspect: {e}");
            ExitCode::from(1)
        }
        Err(Usage(e)) => {
            eprintln!("courier-inspect: {e}, see --help");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<(), Failure> {
    let Some((command, rest)) = args.split_first() else {
        return Err(Usage("a command is missing".into()));
    };
    let mut out = std::io::stdout().lock();
    match command.as_str() {
        "help" | "--help" | "-h" => write!(out, "{HELP}")?,
        "summary" => {
            let d = Args::parse(&["--keys"], rest)?.decode()?;
            write!(out, "{}", d.summary_text())?;
        }
        "list" => {
            let a = Args::parse(&["--keys", "--filter", "--limit", "--json"], rest)?;
            let filter = a.filter()?;
            let d = a.decode()?;
            let t0 = d.summary.t_first_ms;
            if !a.json {
                writeln!(out, "{COLUMNS}")?;
            }
            let items = d.items.iter().filter(|i| filter.matches(i, t0));
            for i in items.take(a.limit.unwrap_or(usize::MAX)) {
                if a.json {
                    writeln!(out, "{}", i.to_json(false))?;
                } else {
                    writeln!(out, "{}", i.row(t0))?;
                }
            }
        }
        "show" => {
            let mut a = Args::parse(&["--keys", "--json"], rest)?;
            let id = a.words.pop().and_then(|w| w.parse::<usize>().ok());
            let id = id.ok_or(Usage("the item number is missing".into()))?;
            let d = a.decode()?;
            let item = d.items.get(id).ok_or(Run(format!("no item {id}")))?;
            if a.json {
                writeln!(out, "{}", item.to_json(true))?;
            } else {
                show(&mut out, item, d.summary.t_first_ms)?;
            }
        }
        "follow" => follow(&mut out, &Args::parse(&["--keys", "--filter"], rest)?)?,
        "view" => {
            let a = Args::parse(&["--keys", "--port"], rest)?;
            view::serve(a.decode()?, a.port.unwrap_or(7878))?;
        }
        c => return Err(Usage(format!("unknown command {}", escape(c)))),
    }
    Ok(())
}

fn show(out: &mut impl Write, item: &Item, t0: u64) -> std::io::Result<()> {
    fn node(out: &mut impl Write, n: &courier_decode::Node, level: usize) -> std::io::Result<()> {
        write!(out, "{:1$}{2}", "", 2 * level, n.label)?;
        for text in [&n.value, &n.hex].into_iter().flatten() {
            write!(out, "  {text}")?;
        }
        writeln!(out)?;
        n.children.iter().try_for_each(|c| node(out, c, level + 1))
    }
    writeln!(out, "{}", item.row(t0).trim_start())?;
    node(out, &item.tree, 0)
}

/// Prints the items of a file that another process still writes.
fn follow(out: &mut impl Write, a: &Args) -> Result<(), Failure> {
    let [path] = &a.words[..] else {
        return Err(Usage("follow takes one file".into()));
    };
    let filter = a.filter()?;
    let failed = |e| Run(format!("{}: {e}", escape(path)));
    let mut reader = Reader::new(BufReader::new(open(path)?)).map_err(failed)?;
    let mut stream = Stream::new(path, reader.header());
    stream.add_keys(a.keys()?);
    let mut t0 = None;
    writeln!(out, "{COLUMNS}")?;
    loop {
        match reader.next().map_err(failed)? {
            Next::Record(r) => {
                let end = matches!(r.event, Event::End { .. });
                for i in stream.push(reader.line(), r) {
                    let t0 = *t0.get_or_insert(i.t_ms);
                    if filter.matches(&i, t0) {
                        writeln!(out, "{}", i.row(t0))?;
                    }
                }
                if end {
                    return Ok(());
                }
            }
            Next::Bad => eprintln!("warning: line {} is damaged", reader.line()),
            Next::End { .. } => {
                out.flush()?;
                std::thread::sleep(POLL);
            }
        }
    }
}
