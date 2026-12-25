//! Text and tree helpers. Every string of a file passes [`escape`] before it enters an item.

use crate::{Node, MAX_DEPTH, MAX_NODES, MAX_SUMMARY};
use courier_capture::hex;
use std::fmt::Display;

/// Makes a string from a file safe for a terminal and a page: characters outside printable
/// ASCII become `\u{..}`.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

/// A summary line: escaped and at most [`MAX_SUMMARY`] characters.
pub(crate) fn line(text: &str) -> String {
    let mut s = escape(text);
    if s.len() > MAX_SUMMARY {
        // Only ASCII is left, so every index is a character boundary.
        s.truncate(MAX_SUMMARY - 3);
        s.push_str("...");
    }
    s
}

/// Bytes as quoted text if all of them are printable ASCII.
pub(crate) fn printable(b: &[u8]) -> Option<String> {
    let ok = !b.is_empty() && b.iter().all(|c| (b' '..=b'~').contains(c));
    ok.then(|| format!("\"{}\"", String::from_utf8_lossy(b)))
}

pub(crate) fn addr(a: &[u8; 6]) -> String {
    a.map(|b| hex::encode(&[b])).join(":")
}

pub(crate) fn seconds(ms: u64) -> String {
    format!("{}.{:03} s", ms / 1000, ms % 1000)
}

/// "1 uplink", "2 uplinks".
pub(crate) fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// Unix milliseconds as UTC text, for example `2026-12-26T00:00:00.000Z`.
pub fn utc(ms: u64) -> String {
    let (days, rest) = (ms / 86_400_000, ms % 86_400_000);
    // Years of 400-year cycles that start on 1 March of the year 0.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (
        doy - (153 * mp + 2) / 5 + 1,
        if mp < 10 { mp + 3 } else { mp - 9 },
    );
    let year = era * 400 + yoe + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

impl Node {
    pub(crate) fn new(label: &str) -> Node {
        Node {
            label: escape(label),
            ..Node::default()
        }
    }
    pub(crate) fn value(mut self, value: impl Display) -> Node {
        self.value = Some(escape(&value.to_string()));
        self
    }
    pub(crate) fn hex(mut self, bytes: &[u8]) -> Node {
        self.hex = Some(hex::encode(bytes));
        self
    }
    pub(crate) fn with(mut self, children: impl IntoIterator<Item = Node>) -> Node {
        self.children.extend(children);
        self
    }

    /// Cuts the tree at the limits of an item. Returns the number of nodes that are left.
    pub(crate) fn limit(&mut self) -> usize {
        fn cut(n: &mut Node, level: usize, left: &mut usize) {
            if n.children.is_empty() {
                return;
            }
            if level == MAX_DEPTH {
                n.children.clear();
                return;
            }
            let total = n.children.len();
            let mut kept = 0;
            for c in &mut n.children {
                // One node stays free for the note below at each level.
                if *left <= MAX_DEPTH {
                    break;
                }
                *left -= 1;
                kept += 1;
                cut(c, level + 1, left);
            }
            if kept < total {
                n.children.truncate(kept);
                let text = format!("{} more, not shown", total - kept);
                n.children.push(Node::new("note").value(text));
                *left = left.saturating_sub(1);
            }
        }
        let mut left = MAX_NODES - 1;
        cut(self, 1, &mut left);
        MAX_NODES - left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_text() {
        for (ms, text) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (1_798_243_200_123, "2026-12-26T00:00:00.123Z"),
            (4_102_444_799_999, "2099-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(utc(ms), text);
        }
        utc(u64::MAX);
    }

    #[test]
    fn limits_of_a_tree() {
        fn size(n: &Node, level: usize) -> usize {
            assert!(level <= MAX_DEPTH);
            1 + n.children.iter().map(|c| size(c, level + 1)).sum::<usize>()
        }
        let mut deep = Node::new("x");
        for _ in 0..20 {
            deep = Node::new("x").with([deep]);
        }
        assert_eq!(deep.limit(), MAX_DEPTH);
        assert_eq!(size(&deep, 1), MAX_DEPTH);
        let leaf = |_| Node::new("y").with((0..30).map(|_| Node::new("z")));
        let mut wide = Node::new("x").with((0..500).map(leaf));
        assert_eq!(wide.limit(), size(&wide, 1));
        assert!(size(&wide, 1) <= MAX_NODES);
        assert_eq!(wide.children.last().unwrap().label, "note");
        assert_eq!(line(&"\u{1b}".repeat(500)).len(), MAX_SUMMARY);
    }
}
