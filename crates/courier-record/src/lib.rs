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
use std::time::{SystemTime, UNIX_EPOCH};

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Where the time of a record comes from.
#[derive(Clone, Copy, Debug)]
pub enum TimeBase {
    /// Monotonic clock of this process, 0 at the creation of the recorder. For `Clock::Unix`.
    Process,
    /// The time value of the machine minus this number of milliseconds. For `Clock::Sim`.
    Machine { minus_ms: u64 },
}

struct Inner {
    writer: Writer,
    time: TimeBase,
    start: std::time::Instant,
}

/// A recording that several observers can share.
#[derive(Clone)]
pub struct Recorder(Arc<Mutex<Inner>>);

impl Recorder {
    pub fn new(writer: Writer, time: TimeBase) -> Recorder {
        Recorder(Arc::new(Mutex::new(Inner {
            writer,
            time,
            start: std::time::Instant::now(),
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
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let start_ms = now.map_or(0, |d| d.as_millis() as u64);
        let header = header(role, Clock::Unix { start_ms }, node, keylog);
        let writer = Writer::create(path, &header, limit_bytes)?;
        Ok(Recorder::new(writer, TimeBase::Process))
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
            TimeBase::Process => self.start.elapsed().as_millis() as u64,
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
