//! Order of the items of several files.

use crate::know::{bodies, MsgId};
use crate::split::{Extra, Raw, What};
use courier_capture::Event;
use courier_core::ids::msg_id;
use std::collections::{HashMap, VecDeque};

/// What an item is in an exchange between a gateway and a server.
#[derive(Clone, Copy)]
enum Step {
    Request(MsgId),
    Sync(MsgId),
    Response(MsgId),
}

/// Sorts by time. Items of the same time keep the order of the files and lines, with one
/// exception: a `sync` of a server follows the gateway request with the same body, and the
/// response of the gateway follows the `sync`. On one computer the three often have the same
/// millisecond.
pub(crate) fn merge(mut raws: Vec<Raw>, sources: usize) -> Vec<Raw> {
    // The sort is stable.
    raws.sort_by_key(|r| r.t_ms);
    if sources < 2 {
        return raws;
    }
    let mut requests = HashMap::new();
    let mut out = Vec::with_capacity(raws.len());
    let mut raws = raws.into_iter().peekable();
    while let Some(first) = raws.next() {
        let t_ms = first.t_ms;
        let mut group = vec![first];
        while let Some(r) = raws.next_if(|r| r.t_ms == t_ms) {
            group.push(r);
        }
        let steps: Vec<Option<Step>> = group.iter().map(|r| step(r, &mut requests)).collect();
        if steps.iter().any(|s| matches!(s, Some(Step::Sync(_)))) {
            order(group, steps, sources, &mut out);
        } else {
            out.extend(group);
        }
    }
    out
}

/// `requests` has the bodies of the open requests, by file and `seq`.
fn step(raw: &Raw, requests: &mut HashMap<(usize, usize), MsgId>) -> Option<Step> {
    let What::Event(event, extra) = &raw.what else {
        return None;
    };
    match (event, extra) {
        (Event::Request { .. }, _) => {
            let id = msg_id(bodies(event).0?);
            requests.insert((raw.src, raw.seq), id);
            Some(Step::Request(id))
        }
        (Event::Sync { .. }, _) => bodies(event).0.map(msg_id).map(Step::Sync),
        (Event::Response { .. }, Extra::Asked(a)) => {
            requests.remove(&(raw.src, a.seq)).map(Step::Response)
        }
        _ => None,
    }
}

/// Counts of the steps with one body: all of the group, and those before the current item.
#[derive(Clone, Copy, Default)]
struct Count {
    all: usize,
    before: usize,
}

impl Count {
    /// Step number `n` waits for step number `n` of this count, if the group has it.
    fn blocks(self, n: usize) -> bool {
        self.before <= n && n < self.all
    }
}

fn order(group: Vec<Raw>, steps: Vec<Option<Step>>, sources: usize, out: &mut Vec<Raw>) {
    // Requests, syncs and responses.
    let mut counts: HashMap<MsgId, [Count; 3]> = HashMap::new();
    let place = |s: Step| match s {
        Step::Request(id) => (id, 0),
        Step::Sync(id) => (id, 1),
        Step::Response(id) => (id, 2),
    };
    let mut files: Vec<VecDeque<_>> = (0..sources).map(|_| VecDeque::new()).collect();
    for (raw, step) in group.into_iter().zip(steps) {
        let step = step.map(place);
        if let Some((id, kind)) = step {
            counts.entry(id).or_default()[kind].all += 1;
        }
        files[raw.src].push_back((raw, step));
    }
    loop {
        let ready = |f: &VecDeque<(Raw, Option<(MsgId, usize)>)>| match f.front() {
            None => false,
            Some((_, None | Some((_, 0)))) => true,
            Some((_, Some((id, kind)))) => counts
                .get(id)
                .is_none_or(|c| !c[kind - 1].blocks(c[*kind].before)),
        };
        // Files that wait for each other: no order fits, so the order of the files counts.
        let next = files.iter().position(ready);
        let Some(next) = next.or_else(|| files.iter().position(|f| !f.is_empty())) else {
            return;
        };
        let Some((raw, step)) = files[next].pop_front() else {
            return;
        };
        if let Some(c) = step.and_then(|(id, kind)| Some(&mut counts.get_mut(&id)?[kind])) {
            c.before += 1;
        }
        out.push(raw);
    }
}
