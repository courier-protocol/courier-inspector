//! Keys of the key log (Section 5.4 of the design). Nothing of this module prints a key.

use crate::Dir;
use courier_capture::keylog::Entry;
use courier_core::coap::{Body, Message};
use courier_core::consts::MSG_MAX;
use courier_core::Eid;
use courier_security::keys::Direction;
use courier_security::oscore::{OscoreContext, OscoreError, Plain};
use courier_security::{transport, ContextSet};
use std::collections::{BTreeSet, HashMap};

/// Context sets that the decoder uses.
pub(crate) const MAX_SETS: usize = 8192;
/// First size of the table of a context set, and its growth.
const STEP: u32 = 128;
/// Size of the tables after the first message that no table knows. A recording can start long
/// after the handshake.
const WIDE: u32 = 4096;
/// Most context sets for the wide tables.
const WIDE_SETS: usize = 64;
const MAX_INDEX: u32 = 65_536;
/// Values of `n` below and above a known one.
const EID_BELOW: u32 = 96;
const EID_ABOVE: u32 = 4096;
/// Most EIDs that the decoder computes.
const MAX_EIDS: u32 = 2 * 1024 * 1024;

pub(crate) struct Set {
    keys: ContextSet,
    pub c_i: Vec<u8>,
    pub c_r: Vec<u8>,
    pub kid_i: Vec<u8>,
    pub message_1_hash: [u8; 32],
    /// The table has the indexes below this value.
    indexes: u32,
    /// Ranges of `n` with computed EIDs, both ends inclusive.
    ranges: Vec<(u32, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Context {
    Base,
    /// Direction of the request and its index.
    Derived(Dir, u32),
}

/// A verified message.
pub(crate) struct Opened {
    pub set: usize,
    pub context: Context,
    pub code: u8,
    /// Inner options and payload.
    pub plain: Vec<u8>,
}

impl Opened {
    pub fn body(&self) -> Body<'_> {
        Body::parse(&self.plain).unwrap_or(Body::EMPTY)
    }
}

pub(crate) struct Keys {
    pub sets: Vec<Set>,
    /// `kid`, context set, direction, index. A `kid` can appear in several context sets.
    kids: BTreeSet<([u8; 7], usize, u8, u32)>,
    c_r: HashMap<Vec<u8>, Vec<usize>>,
    /// SHA-256(`message_1`) to context set.
    handshakes: HashMap<[u8; 32], usize>,
    /// First 6 bytes of an EID to context set and `n`.
    eids: HashMap<[u8; 6], (usize, u32)>,
    eids_left: u32,
    wide: bool,
    /// The key log has more than [`MAX_SETS`] context sets.
    pub truncated: bool,
}

pub(crate) fn short(eid: &Eid) -> [u8; 6] {
    let mut out = [0; 6];
    out.copy_from_slice(&eid.as_slice()[..6]);
    out
}

impl Keys {
    pub fn new() -> Keys {
        Keys {
            sets: Vec::new(),
            kids: BTreeSet::new(),
            c_r: HashMap::new(),
            handshakes: HashMap::new(),
            eids: HashMap::new(),
            eids_left: MAX_EIDS,
            wide: false,
            truncated: false,
        }
    }

    /// Adds context sets. A line that is known already has no effect.
    pub fn add(&mut self, entries: Vec<Entry>) {
        for e in entries {
            let same = self.c_r.get(&e.c_r).into_iter().flatten();
            let mut same = same.map(|s| &self.sets[*s]);
            if same.any(|s| s.message_1_hash == e.message_1_hash && s.keys.to_bytes() == e.keys) {
                continue;
            }
            if self.sets.len() == MAX_SETS {
                self.truncated = true;
                return;
            }
            let set = self.sets.len();
            self.c_r.entry(e.c_r.clone()).or_default().push(set);
            self.handshakes.insert(e.message_1_hash, set);
            self.sets.push(Set {
                keys: ContextSet::from_bytes(&e.keys),
                c_i: e.c_i,
                c_r: e.c_r,
                kid_i: e.kid_i,
                message_1_hash: e.message_1_hash,
                indexes: 0,
                ranges: Vec::new(),
            });
            self.grow(set, STEP);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Computes the `kid` values of the indexes below `to`.
    fn grow(&mut self, set: usize, to: u32) {
        let s = &mut self.sets[set];
        for i in s.indexes..to.min(MAX_INDEX) {
            for dir in [Direction::Uplink, Direction::Downlink] {
                self.kids.insert((s.keys.kid(dir, i), set, dir as u8, i));
            }
        }
        s.indexes = s.indexes.max(to.min(MAX_INDEX));
    }

    fn find_kid(&mut self, kid: [u8; 7]) -> Vec<(usize, Context)> {
        let find = |kids: &BTreeSet<_>| -> Vec<(usize, u8, u32)> {
            let range = kids.range((kid, 0, 0, 0)..=(kid, usize::MAX, u8::MAX, u32::MAX));
            range.map(|(_, set, dir, i)| (*set, *dir, *i)).collect()
        };
        let mut found = find(&self.kids);
        if found.is_empty() && !self.wide && self.sets.len() <= WIDE_SETS {
            self.wide = true;
            (0..self.sets.len()).for_each(|s| self.grow(s, WIDE));
            found = find(&self.kids);
        }
        for (set, _, i) in &found {
            let known = self.sets[*set].indexes;
            if i + STEP / 2 >= known {
                self.grow(*set, known + STEP);
            }
        }
        let context = |(set, dir, i)| {
            let up = dir == Direction::Uplink as u8;
            let dir = if up { Dir::Up } else { Dir::Down };
            (set, Context::Derived(dir, i))
        };
        found.into_iter().map(context).collect()
    }

    /// The contexts that a protected request names, and its ciphertext.
    fn contexts<'a>(&mut self, m: &Message<'a>) -> (Vec<(usize, Context)>, &'a [u8]) {
        if let Ok(c) = transport::split_combined(m) {
            let sets = self.c_r.get(c.c_r).into_iter().flatten();
            return (sets.map(|s| (*s, Context::Base)).collect(), c.ciphertext);
        }
        let kid = match m.oscore_option() {
            Some([0x09, 0x00, kid @ ..]) => <[u8; 7]>::try_from(kid).ok(),
            _ => None,
        };
        let found = kid.map_or(Vec::new(), |k| self.find_kid(k));
        (found, m.body.payload())
    }

    /// Verifies a request with every context that it names.
    pub fn open_request(&mut self, m: &Message<'_>) -> Option<Opened> {
        let (contexts, ciphertext) = self.contexts(m);
        self.open(contexts, |c, work, plain| {
            c.unprotect_request(m.oscore_option()?, ciphertext, work, plain)
                .ok()
        })
    }

    /// Verifies a response with the contexts of a request.
    pub fn open_response(&mut self, request: &Message<'_>, m: &Message<'_>) -> Option<Opened> {
        let (contexts, _) = self.contexts(request);
        self.open(contexts, |c, work, plain| {
            c.unprotect_response(m.oscore_option()?, m.body.payload(), work, plain)
                .ok()
        })
    }

    fn open(
        &self,
        contexts: Vec<(usize, Context)>,
        f: impl for<'p> Fn(&OscoreContext, &mut [u8], &'p mut [u8]) -> Option<Plain<'p>>,
    ) -> Option<Opened> {
        contexts.into_iter().find_map(|(set, context)| {
            let c = self.oscore(set, context).ok()?;
            // The library needs the ciphertext and 16 bytes. A message has at most 1152 bytes,
            // so a longer ciphertext does not come here.
            let mut work = [0; MSG_MAX + 32];
            let mut plain = [0; MSG_MAX + 32];
            let p = f(&c, &mut work, &mut plain)?;
            let code = p.code;
            let (options, payload) = (p.body.options_raw(), p.body.payload());
            let mut plain = options.to_vec();
            if !payload.is_empty() {
                plain.push(0xff);
                plain.extend_from_slice(payload);
            }
            Some(Opened {
                set,
                context,
                code,
                plain,
            })
        })
    }

    fn oscore(&self, set: usize, context: Context) -> Result<OscoreContext, OscoreError> {
        let s = &self.sets[set];
        match context {
            Context::Base => OscoreContext::base(&s.keys, &s.c_i, &s.c_r),
            Context::Derived(dir, i) => {
                let dir = match dir {
                    Dir::Up => Direction::Uplink,
                    Dir::Down => Direction::Downlink,
                };
                Ok(OscoreContext::derived(&s.keys, dir, i))
            }
        }
    }

    /// A verified `ctl-up` states the counter `n` of the device.
    pub fn saw_n(&mut self, set: usize, n: u32) {
        let known = |(a, b): &(u32, u32)| (*a..=*b).contains(&n);
        if !self.sets[set].ranges.iter().any(known) {
            self.eid_range(
                set,
                n.saturating_sub(EID_BELOW),
                n.saturating_add(EID_ABOVE),
            );
        }
    }

    /// Gives a range to each context set without a known `n`.
    pub fn complete_eids(&mut self) {
        let empty = |s: &usize| self.sets[*s].ranges.is_empty();
        let sets: Vec<usize> = (0..self.sets.len()).filter(empty).collect();
        let Some(each) = self.eids_left.checked_div(sets.len() as u32) else {
            return;
        };
        for set in sets {
            self.eid_range(set, 0, each.clamp(1, 65_536) - 1);
        }
    }

    fn eid_range(&mut self, set: usize, from: u32, to: u32) {
        for n in from..=to {
            if self.eids_left == 0 {
                break;
            }
            self.eids_left -= 1;
            let eid = self.sets[set].keys.eid(n);
            self.eids.insert(short(&eid), (set, n));
        }
        self.sets[set].ranges.push((from, to));
    }

    /// Context set and `n` of an EID.
    pub fn find_eid(&self, eid: &Eid) -> Option<(usize, u32)> {
        self.eids.get(&short(eid)).copied()
    }

    /// The context set of a handshake.
    pub fn find_handshake(&self, message_1_hash: &[u8; 32]) -> Option<usize> {
        self.handshakes.get(message_1_hash).copied()
    }
}
