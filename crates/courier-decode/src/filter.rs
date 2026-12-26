//! Filter expressions (Section 6.2 of the design).

use crate::{escape, Dir, Item, Node, FLAGS, KINDS};

enum Term {
    Kind(String),
    Src(usize),
    Conn(u64),
    Dir(Dir),
    /// Label of tree nodes, and the digits.
    Hex(&'static str, String),
    Server(String),
    Flag(String),
    /// Milliseconds after the first record.
    From(u64),
    To(u64),
    Text(String),
}

/// Terms separated by spaces. All must match. A term with a leading `-` must not match.
pub struct Filter(Vec<(bool, Term)>);

impl std::str::FromStr for Filter {
    type Err = String;
    fn from_str(text: &str) -> Result<Filter, String> {
        let term = |w: &str| match w.strip_prefix('-') {
            Some(w) => Ok((false, term(w)?)),
            None => Ok((true, term(w)?)),
        };
        text.split_whitespace()
            .map(term)
            .collect::<Result<_, _>>()
            .map(Filter)
    }
}

fn term(word: &str) -> Result<Term, String> {
    let wrong = |what: &str| format!("{}: {what}", escape(word));
    if word.is_empty() {
        return Err("a term is missing after -".into());
    }
    if let Some(f) = word.strip_prefix("is:") {
        return if FLAGS.contains(&f) {
            Ok(Term::Flag(f.into()))
        } else {
            Err(wrong(&format!("the flags are {}", FLAGS.join(", "))))
        };
    }
    let seconds = |v: &str| {
        let s: f64 = v.parse().map_err(|_| wrong("a number is missing"))?;
        if s.is_finite() && s >= 0.0 {
            Ok((s * 1000.0).round() as u64)
        } else {
            Err(wrong("the time is a number of seconds"))
        }
    };
    if let Some(v) = word.strip_prefix("t>=") {
        return seconds(v).map(Term::From);
    }
    if let Some(v) = word.strip_prefix("t<=") {
        return seconds(v).map(Term::To);
    }
    let Some((key, v)) = word.split_once('=') else {
        return Ok(Term::Text(word.to_ascii_lowercase()));
    };
    let hex = |label| {
        let v = v.to_ascii_lowercase();
        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Term::Hex(label, v))
        } else {
            Err(wrong("the value has hexadecimal digits"))
        }
    };
    match key {
        "kind" if KINDS.contains(&v) => Ok(Term::Kind(v.into())),
        "kind" => Err(wrong(&format!("the kinds are {}", KINDS.join(", ")))),
        "src" => v.parse().map(Term::Src).map_err(|_| wrong("no number")),
        "conn" => v.parse().map(Term::Conn).map_err(|_| wrong("no number")),
        "dir" => match v {
            "up" => Ok(Term::Dir(Dir::Up)),
            "down" => Ok(Term::Dir(Dir::Down)),
            _ => Err(wrong("the directions are up, down")),
        },
        "eid" => hex("EID"),
        "device" => hex("device"),
        "msg" => hex("msg-id"),
        "server" => Ok(Term::Server(v.to_ascii_lowercase())),
        _ => Err(wrong(
            "unknown term. The terms are kind=, src=, conn=, dir=, eid=, server=, device=, msg=, \
             is:, t>=, t<= and text",
        )),
    }
}

/// True if a node with this label satisfies `f`. An item can name several EIDs, devices,
/// messages and servers. Its columns hold a value only if it is the only one.
fn any(n: &Node, f: &dyn Fn(&Node) -> bool) -> bool {
    f(n) || n.children.iter().any(|c| any(c, f))
}

impl Term {
    fn matches(&self, i: &Item, t0_ms: u64) -> bool {
        match self {
            Term::Kind(k) => i.kind == k,
            Term::Src(s) => i.src == *s,
            Term::Conn(c) => i.conn == Some(*c),
            Term::Dir(d) => i.dir == Some(*d),
            Term::Hex(label, v) => {
                let column = match *label {
                    "EID" => &i.eid,
                    "device" => &i.device,
                    _ => &i.msg_id,
                };
                // An EID has 6 bytes in the form of Profile L and 8 in full. Its first 6 bytes
                // identify it in both.
                let eid = *label == "EID";
                let short = if eid && v.len() <= 16 {
                    v.get(..12)
                } else {
                    None
                };
                let v = short.unwrap_or(v);
                let found = |x: &Option<String>| x.as_ref().is_some_and(|x| x.starts_with(v));
                // The node of an EID names its device in its text.
                let device = format!("device {v}");
                found(column)
                    || any(&i.tree, &|n| {
                        ((n.label == *label || (eid && n.label == "EID_hs")) && found(&n.hex))
                            || (*label == "device"
                                && n.label == "EID"
                                && n.value.as_ref().is_some_and(|t| t.starts_with(&device)))
                    })
            }
            Term::Server(s) => {
                let same = |x: &Option<String>| x.as_deref() == Some(s);
                same(&i.server)
                    || any(&i.tree, &|n| {
                        (n.label == "hint" || n.label.starts_with("entry"))
                            && n.value
                                .as_ref()
                                .is_some_and(|v| v.split(", ").any(|v| v == s))
                    })
            }
            Term::Flag(f) => i.flags.contains(&f.as_str()),
            Term::From(t) => i.t_ms.saturating_sub(t0_ms) >= *t,
            Term::To(t) => i.t_ms.saturating_sub(t0_ms) <= *t,
            Term::Text(s) => i.summary.to_ascii_lowercase().contains(s),
        }
    }
}

impl Filter {
    /// `t0_ms` is the time of the first item of the timeline.
    pub fn matches(&self, item: &Item, t0_ms: u64) -> bool {
        self.0.iter().all(|(yes, t)| t.matches(item, t0_ms) == *yes)
    }
}
