//! Observer of a server, and the key log.

use crate::Recorder;
use courier_capture::{Bytes, Event};
use courier_core::Instant;
use courier_server::{SourcePrefix, SyncReply, Tap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Writes the sync requests and replies of one server. With a key log it also writes the keys.
pub struct ServerTap {
    recorder: Recorder,
    #[cfg(feature = "keylog")]
    keys: Option<courier_capture::keylog::KeyLogWriter>,
}

impl ServerTap {
    pub fn new(recorder: Recorder) -> ServerTap {
        ServerTap {
            recorder,
            #[cfg(feature = "keylog")]
            keys: None,
        }
    }

    /// SECRET. Writes the keys of every new context set to `log`.
    #[cfg(feature = "keylog")]
    pub fn with_key_log(mut self, log: courier_capture::keylog::KeyLogWriter) -> ServerTap {
        self.keys = Some(log);
        self
    }
}

/// The text that a program prints on standard error at the start and at the end.
#[cfg(feature = "keylog")]
pub fn key_log_warning(path: &std::path::Path) -> String {
    let line = "*".repeat(72);
    format!(
        "{line}\n\
         WARNING: this server writes SECRET KEYS to {}\n\
         Each device that connects is exposed. The file lets its holder read\n\
         and forge the messages of these devices and follow them by their\n\
         advertisements. This build is for tests with test devices only.\n\
         After the test, delete the file. Give each device that connected new\n\
         keys (key update), or remove it from the server.\n\
         {line}",
        path.display()
    )
}

/// Network of a gateway: IPv4 /24, IPv6 /48.
fn prefix(source: IpAddr) -> String {
    match SourcePrefix::from(source) {
        SourcePrefix::V4([a, b, c]) => format!("{}/24", Ipv4Addr::new(a, b, c, 0)),
        SourcePrefix::V6(p) => {
            let mut all = [0; 16];
            all[..6].copy_from_slice(&p);
            format!("{}/48", Ipv6Addr::from(all))
        }
    }
}

impl Tap for ServerTap {
    fn sync(&mut self, now: Instant, source: IpAddr, body: &[u8], reply: &SyncReply) {
        let (status, reply, retry_s) = match reply {
            SyncReply::Ok(r) => {
                let bytes = r.encode().unwrap_or_default();
                (200, Some(Bytes::from(&bytes[..])), None)
            }
            SyncReply::Rejected => (400, None, None),
            SyncReply::TooLarge => (413, None, None),
            SyncReply::Overloaded { retry_after_s } => (503, None, Some(*retry_after_s)),
        };
        let event = Event::Sync {
            source: prefix(source),
            body: Bytes::cut(body, courier_capture::MAX_BODY),
            status,
            reply,
            retry_s,
        };
        self.recorder.lock().write(now, event);
    }

    #[cfg(feature = "keylog")]
    fn context_set(&mut self, _: Instant, k: &courier_server::KeyExport<'_>) {
        use courier_capture::{hex, keylog::Entry};
        let Some(log) = &mut self.keys else { return };
        let entry = Entry {
            message_1_hash: *k.message_1_hash,
            c_i: k.c_i.to_vec(),
            c_r: k.c_r.to_vec(),
            kid_i: k.device.to_vec(),
            keys: k.keys.to_bytes(),
        };
        match log.write(&entry) {
            Ok(()) => eprintln!(
                "key log: wrote the keys of context set {} of device {}",
                hex::encode(k.c_r),
                hex::encode(k.device)
            ),
            Err(e) => eprintln!("key log: the keys are missing: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_prefixes() {
        let p = |s: &str| prefix(s.parse().unwrap());
        assert_eq!(p("192.0.2.17"), "192.0.2.0/24");
        assert_eq!(p("::ffff:192.0.2.17"), "192.0.2.0/24");
        assert_eq!(p("2001:db8:1:2::3"), "2001:db8:1::/48");
    }
}
