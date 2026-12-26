//! Recording format of the Courier Inspector, version 1. `docs/design.md`, Sections 2 and 3,
//! define it.
//!
//! A recording is a JSON Lines file: one header line, then one line per record. This crate does
//! not depend on the Courier core. It checks the form of a file and does not decode messages.
//!
//! A recording holds BLE addresses, EIDs and server names. Treat it as personal data.
#![forbid(unsafe_code)]

// The writer of the key log exports secret keys. A release build must not contain it.
#[cfg(all(feature = "keylog", not(debug_assertions)))]
compile_error!("the feature `keylog` is for test builds: build without --release");
#[cfg(all(feature = "keylog", not(unix)))]
compile_error!("the feature `keylog` needs file modes and exists only on Unix");

pub mod hex;
pub mod keylog;
mod lines;
mod read;
mod write;

pub use read::{read_all, Next, ReadError, Reader, Recording};
pub use write::Writer;

/// Version of the format that this crate reads and writes.
pub const VERSION: u32 = 1;
/// Largest line in bytes without the LF. Two bodies of 65536 bytes in one `sync` record need
/// 262144 hexadecimal digits. The rest is for the other fields.
pub const MAX_LINE: usize = 266_240;
/// Most records that [`read_all`] keeps.
pub const MAX_RECORDS: usize = 2_000_000;
/// Most bytes that [`read_all`] reads.
pub const MAX_FILE: u64 = 256 * 1024 * 1024;
/// Largest value of a number, 2^53 - 1. A program that reads JSON numbers as floating point
/// values, for example the page of the viewer, changes a larger one. The writer does not check
/// it: `t` is a time, and the drivers of the core count connections and requests from 1.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;
/// Most bad lines before the reader stops.
pub const MAX_BAD_LINES: u32 = 1000;
pub const DEFAULT_FILE_LIMIT: u64 = 64 * 1024 * 1024;

/// Limits of the values in bytes. The writer cuts a longer value. The reader rejects the line.
pub const MAX_ADV: usize = 64;
pub const MAX_FRAME: usize = 512;
pub const MAX_BODY: usize = 65_536;
pub const MAX_NAME: usize = 100;
pub const MAX_NODE: usize = 64;
pub const MAX_MARK: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Gateway,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    /// `t` counts from the creation of the file at this Unix time.
    Unix { start_ms: u64 },
    /// `t` is the time of the simulator.
    Sim,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub role: Role,
    pub clock: Clock,
    /// Name that the operator gave to the node.
    pub node: String,
    /// Name and version of the writer.
    pub tool: String,
    /// The process also writes a key log. Only a server has one.
    pub keylog: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Milliseconds, see [`Clock`].
    pub t: u64,
    pub event: Event,
}

/// Bytes with the length before a cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bytes {
    pub data: Vec<u8>,
    pub len: usize,
}

impl Bytes {
    /// The first `max` bytes of `data`.
    pub fn cut(data: &[u8], max: usize) -> Bytes {
        Bytes {
            data: data[..data.len().min(max)].to_vec(),
            len: data.len(),
        }
    }
    pub fn is_cut(&self) -> bool {
        self.len > self.data.len()
    }
}

impl From<&[u8]> for Bytes {
    fn from(data: &[u8]) -> Bytes {
        Bytes::cut(data, usize::MAX)
    }
}

/// Section 2.3 of the design describes each kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Adv {
        addr: [u8; 6],
        data: Bytes,
        rssi: Option<i16>,
        connectable: bool,
        repeats: u32,
    },
    Connect {
        addr: [u8; 6],
    },
    Connected {
        addr: [u8; 6],
        conn: u64,
        att_mtu: u16,
    },
    ConnectFailed {
        addr: [u8; 6],
    },
    Mtu {
        conn: u64,
        att_mtu: u16,
    },
    Rx {
        conn: u64,
        frame: Bytes,
    },
    Tx {
        conn: u64,
        frame: Bytes,
    },
    Disconnect {
        conn: u64,
    },
    Disconnected {
        conn: u64,
    },
    Online {
        on: bool,
    },
    PrepareOffline {
        carry_s: u32,
    },
    Request {
        id: u64,
        name: String,
        request: Request,
    },
    Response {
        id: u64,
        result: Result<Response, Failure>,
    },
    Sync {
        source: String,
        body: Bytes,
        status: u16,
        reply: Option<Bytes>,
        retry_s: Option<u32>,
    },
    Mark {
        text: String,
    },
    End {
        why: EndReason,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Consent,
    Sync {
        body: Bytes,
    },
    BlobMap {
        blob: [u8; 16],
    },
    BlobData {
        blob: [u8; 16],
        offset: u32,
        count: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    Consent { body: Bytes },
    Sync { body: Bytes },
    Blob { size: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub kind: FailureKind,
    pub retry_s: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    Connect,
    Rejected,
    TooLarge,
    Overloaded,
    Failed,
    Offline,
}

/// Failure kinds and their names in a file.
const FAILURES: [(FailureKind, &str); 6] = [
    (FailureKind::Connect, "connect"),
    (FailureKind::Rejected, "rejected"),
    (FailureKind::TooLarge, "too-large"),
    (FailureKind::Overloaded, "overloaded"),
    (FailureKind::Failed, "failed"),
    (FailureKind::Offline, "offline"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The writer closed the file.
    Closed,
    /// The file reached its size limit.
    Limit,
}
