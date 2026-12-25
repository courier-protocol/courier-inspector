use courier_capture::{read_all, Recording};
use std::path::{Path, PathBuf};

/// Directory below the target directory that the test removes at its end.
pub struct Dir(pub PathBuf);
impl Dir {
    pub fn new(name: &str) -> Dir {
        let d =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Dir(d)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Reads a complete recording. It has no bad line, and its time does not go back.
pub fn read(path: &Path) -> Recording {
    let file = std::fs::File::open(path).unwrap();
    let r = read_all(std::io::BufReader::new(file)).unwrap();
    let state = (r.closed, r.cut, r.truncated, r.bad_lines);
    assert_eq!(state, (true, false, false, 0), "{}", path.display());
    assert!(r.records.windows(2).all(|w| w[0].1.t <= w[1].1.t));
    r
}

/// Opens every protected uplink in the recording of a server. Returns the inner payloads.
#[cfg(feature = "keylog")]
pub fn decrypt_uplinks(server: &Recording, keys: &courier_capture::keylog::KeyLog) -> Vec<Vec<u8>> {
    use courier_capture::Event;
    use courier_core::coap::Message;
    use courier_core::sync::SyncRequest;
    use courier_security::keys::Direction;
    use courier_security::oscore::OscoreContext;
    use courier_security::{transport, ContextSet};

    let mut out = Vec::new();
    for (_, record) in &server.records {
        let Event::Sync { body, .. } = &record.event else {
            continue;
        };
        for u in SyncRequest::decode(&body.data).unwrap().uplinks {
            let m = Message::parse(&u.msg).unwrap();
            // A response has an empty option, `message_1` has none.
            let Some(option) = m.oscore_option().filter(|o| !o.is_empty()) else {
                continue;
            };
            let mut found = None;
            for e in &keys.entries {
                let set = ContextSet::from_bytes(&e.keys);
                let (context, ciphertext) = match transport::split_combined(&m) {
                    Ok(c) if c.c_r == e.c_r => (
                        OscoreContext::base(&set, &e.c_i, &e.c_r).unwrap(),
                        c.ciphertext,
                    ),
                    Ok(_) => continue,
                    Err(_) => {
                        let kid = |i: &u32| set.kid(Direction::Uplink, *i) == option[2..];
                        let Some(i) = (0..128).find(kid) else {
                            continue;
                        };
                        (
                            OscoreContext::derived(&set, Direction::Uplink, i),
                            m.body.payload(),
                        )
                    }
                };
                let mut work = vec![0; ciphertext.len() + 16];
                let mut plain = vec![0; ciphertext.len() + 16];
                let p = context.unprotect_request(option, ciphertext, &mut work, &mut plain);
                found = Some(p.unwrap().body.payload().to_vec());
            }
            out.push(found.expect("a key for each message"));
        }
    }
    out
}
