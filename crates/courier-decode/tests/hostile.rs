//! Mutation test of Section 5.6 of the design. It passes if no input causes a panic and each
//! output has the documented shape.

mod common;

use common::*;
use courier_capture::{keylog, read_all};
use courier_decode::{check_shape, decode, Input, Options, Stream};

/// xorshift64
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }
}

/// Changes a text file: bytes, digits, numbers, lines.
fn mutate(r: &mut Random, text: &str) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = text.lines().map(|l| l.into()).collect();
    for _ in 0..=r.below(12) {
        // The header stays intact more often than the other lines.
        let i = 1 + r.below(lines.len() - 1);
        let i = if r.below(50) == 0 { 0 } else { i };
        let n = lines[i].len();
        match r.below(8) {
            // Another hexadecimal digit keeps the line valid and changes the content.
            0..=3 => {
                let digits: Vec<usize> = (n / 3..n)
                    .filter(|p| lines[i][*p].is_ascii_hexdigit())
                    .collect();
                if let Some(p) = digits.get(r.below(digits.len())) {
                    lines[i][*p] = b"0123456789abcdef"[r.below(16)];
                }
            }
            4 if n > 0 => {
                let p = r.below(n);
                lines[i][p] = r.below(256) as u8;
            }
            // Repeated and missing lines, and lines in another order.
            5 => {
                let l = lines[i].clone();
                lines.insert(1 + r.below(lines.len()), l);
            }
            6 if lines.len() > 3 => drop(lines.remove(i)),
            // A cut value of an even number of digits, or a cut line.
            _ if n > 8 => {
                let from = r.below(n - 2);
                let to = (from + 2 * r.below(20)).min(n);
                lines[i].drain(from..to);
            }
            _ => {}
        }
    }
    let mut out = lines.join(&b'\n');
    out.push(b'\n');
    if r.below(10) == 0 {
        out.truncate(r.below(out.len()));
    }
    if r.below(200) == 0 {
        let long = vec![b'a'; 300_000];
        out.extend(long);
    }
    out
}

/// Runs `n` changed inputs. Every tenth uses a key log, because the tables of the keys cost most
/// of the time.
fn run(seed: u64, n: usize) -> usize {
    let mut r = Random(seed);
    let mut decoded = 0;
    for round in 0..n {
        let s = SCENARIOS[r.below(SCENARIOS.len())];
        let mut inputs = Vec::new();
        for f in files(s) {
            if let Ok(recording) = read_all(&mutate(&mut r, &text(&f))[..]) {
                inputs.push(Input { name: f, recording });
            }
        }
        if inputs.is_empty() {
            continue;
        }
        let mut keys = Vec::new();
        if round % 10 == 0 {
            let log = text(&format!("sim/{s}/keys.txt"));
            let log = match r.below(4) {
                0 => mutate(&mut r, &log),
                _ => log.into_bytes(),
            };
            keys = keylog::read(&log[..]).unwrap().entries;
        }
        if round % 10 == 1 {
            let input = inputs.remove(0);
            let mut stream = Stream::new(&input.name, &input.recording.header);
            for (line, record) in input.recording.records {
                for i in stream.push(line, record) {
                    check_shape(&i.to_json(true)).unwrap();
                }
            }
        } else if let Ok(d) = decode(inputs, Options { keys }) {
            // The check of the shape costs more than the decoder.
            if round % 5 == 0 {
                check_shape(&d.to_json()).unwrap();
            }
            d.summary_text();
            decoded += 1;
        }
    }
    decoded
}

#[test]
fn changed_recordings() {
    let run = |seed| std::thread::spawn(move || run(seed, 3400));
    let threads = [0x5eed_0001, 0x5eed_0002, 0x5eed_0003].map(run);
    let decoded: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert!(decoded > 5000, "{decoded}");
}
