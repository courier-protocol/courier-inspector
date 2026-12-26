# Contribute

Put the core repository beside this one, see the [README](README.md#before-you-start).

Run these commands before a change goes to review. CI runs the same ones.

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p courier-record --all-targets --features keylog,live -- -D warnings
cargo test --workspace
cargo test --workspace --features courier-record/keylog,courier-record/live
scripts/make-samples.sh --check
scripts/check-keylog.sh
```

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
