//! Observers that write recordings of a Courier gateway and a Courier server.
//!
//! [`GatewayTap`] and [`ServerTap`] implement the observer traits of the core. A program
//! installs them with `set_tap` before the node handles its first event. They write to the disk
//! in the call of the node: a slow disk delays the node. For development and tests.
//!
//! The feature `keylog` adds the export of secret keys. It is for test builds only.
#![forbid(unsafe_code)]

mod gateway;
#[cfg(feature = "live")]
pub mod live;
mod server;
#[cfg(feature = "sim")]
pub mod sim;

pub use gateway::GatewayTap;
#[cfg(feature = "keylog")]
pub use server::key_log_warning;
pub use server::ServerTap;

use courier_capture::{Clock, EndReason, Event, Header, Record, Role, Writer};
use courier_core::Instant;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Where the time of a record comes from.
#[derive(Clone, Copy, Debug)]
pub enum TimeBase {
    /// Monotonic clock of this process, from the `start_ms` of the header. For `Clock::Unix`.
    Process,
    /// The time value of the machine minus this number of milliseconds. For `Clock::Sim`.
    Machine { minus_ms: u64 },
}

struct Inner {
    writer: Writer,
    time: TimeBase,
    start: std::time::Instant,
    /// Time between `start_ms` of the header and `start`, less than 1 ms.
    offset: Duration,
}

/// A recording that several observers can share.
#[derive(Clone)]
pub struct Recorder(Arc<Mutex<Inner>>);

impl Recorder {
    pub fn new(writer: Writer, time: TimeBase) -> Recorder {
        Recorder::starting(writer, time, std::time::Instant::now(), Duration::ZERO)
    }

    fn starting(
        writer: Writer,
        time: TimeBase,
        start: std::time::Instant,
        offset: Duration,
    ) -> Recorder {
        Recorder(Arc::new(Mutex::new(Inner {
            writer,
            time,
            start,
            offset,
        })))
    }

    /// Creates the file of a node that runs in real time.
    pub fn create(
        path: &Path,
        role: Role,
        node: &str,
        keylog: bool,
        limit_bytes: u64,
    ) -> std::io::Result<Recorder> {
        let (start, wall) = clocks();
        let start_ms = wall.as_millis() as u64;
        let offset = wall.saturating_sub(Duration::from_millis(start_ms));
        let header = header(role, Clock::Unix { start_ms }, node, keylog);
        let writer = Writer::create(path, &header, limit_bytes)?;
        Ok(Recorder::starting(writer, TimeBase::Process, start, offset))
    }

    /// Writes a text into the recording, for example the step of a test.
    pub fn mark(&self, machine_now: Instant, text: &str) {
        let text = text.into();
        self.lock().write(machine_now, Event::Mark { text });
    }

    /// Writes the `end` record. With the time base `Process` the argument has no effect.
    pub fn close(&self, machine_now: Instant) {
        let why = EndReason::Closed;
        self.lock().write(machine_now, Event::End { why });
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Inner {
    fn t(&self, machine_now: Instant) -> u64 {
        match self.time {
            TimeBase::Process => (self.offset + self.start.elapsed()).as_millis() as u64,
            TimeBase::Machine { minus_ms } => machine_now.as_millis().saturating_sub(minus_ms),
        }
    }

    fn write(&mut self, machine_now: Instant, event: Event) {
        if !self.writer.is_open() {
            return;
        }
        let t = self.t(machine_now);
        let end = matches!(event, Event::End { .. });
        let result = self.writer.write(&Record { t, event });
        if let Err(e) = result {
            eprintln!("the recording stopped: {e}");
        } else if !end && !self.writer.is_open() {
            eprintln!("the recording stopped at its size limit");
        }
    }
}

/// The monotonic clock and the time since the Unix epoch, at the same point. The scheduler can
/// stop the process between the two readings, so the closest pair of several is used.
fn clocks() -> (std::time::Instant, Duration) {
    let read = |_| {
        let start = std::time::Instant::now();
        let wall = SystemTime::now().duration_since(UNIX_EPOCH);
        (start.elapsed(), start, wall.unwrap_or_default())
    };
    let first = read(0);
    let best = (1..5)
        .map(read)
        .fold(first, |a, b| if b.0 < a.0 { b } else { a });
    (best.1, best.2)
}

/// Header with the name of this program.
pub fn header(role: Role, clock: Clock, node: &str, keylog: bool) -> Header {
    Header {
        role,
        clock,
        node: node.into(),
        tool: concat!("courier-record ", env!("CARGO_PKG_VERSION")).into(),
        keylog,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recordings of one computer agree on the time, so a cause does not follow its effect.
    #[test]
    fn two_recordings_of_one_computer() {
        let dir = std::env::temp_dir().join(format!("courier-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let times = |path: &Path| -> Vec<u64> {
            let r = courier_capture::read_all(&std::fs::read(path).unwrap()[..]).unwrap();
            let Clock::Unix { start_ms } = r.header.clock else {
                panic!("clock");
            };
            r.records.iter().map(|(_, r)| start_ms + r.t).collect()
        };
        for i in 0..20 {
            let (first, second) = (dir.join(format!("{i}-a")), dir.join(format!("{i}-b")));
            let create = |path| {
                std::thread::sleep(Duration::from_micros(370 * i));
                Recorder::create(path, Role::Gateway, "", false, 1 << 20).unwrap()
            };
            let (a, b) = (create(&first), create(&second));
            for _ in 0..50 {
                a.mark(Instant::ZERO, "cause");
                b.mark(Instant::ZERO, "effect");
            }
            let (a, b) = (times(&first), times(&second));
            assert_eq!((a.len(), b.len()), (50, 50));
            assert!(a.iter().zip(&b).all(|(a, b)| a <= b), "{a:?} {b:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
