# Contribute

Run `scripts/get-courier.sh` once. It puts the released version of the core that
`courier.ref` names beside this repository. Run `scripts/ci.sh` before a change goes to
review. CI runs the same script.

Rules:

- No `unsafe` code.
- Give the reason for each new dependency in `Cargo.toml`.
- A parser of untrusted input has size limits and does not panic.
- The viewer loads nothing from the network and escapes all content.
- Never add a key log or a recording of a real device.
- A change of the core is as small as possible and goes to the core repository.
- Run `scripts/make-samples.sh` if a change alters the samples.
- Write short, factual sentences in documents and messages. Do not claim a security property
  that no test or review shows.

Contributions are under the licence Apache-2.0.
