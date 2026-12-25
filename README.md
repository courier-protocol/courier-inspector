# Courier Inspector

A tool for developers of [Courier](../courier/README.md) devices, gateways and servers. It
records what a gateway and a server send and receive, and shows the recording. It has the role
that Wireshark has for IP networks.

Courier is experimental. The protocol, its implementation and this tool have no cryptographic
review.

State: `courier-record` writes recordings and key logs. `courier-inspect` lists the records. It
does not decode messages yet, and it has no viewer yet. [docs/design.md](docs/design.md)
describes version 1.

## Build

The core repository is expected in `../courier`. The build needs Rust 1.88, a C compiler and
libclang, as the core does.

```
cargo build
cargo test --workspace
cargo test --workspace --features courier-record/keylog,courier-record/live
scripts/make-samples.sh --check
scripts/check-keylog.sh
```

## Record

Without hardware, with the simulator of the core:

```
cargo run -p courier-record -- --help
cargo run -p courier-record -- sim first-contact --out target/first-contact
cargo run -p courier-inspect -- list target/first-contact/*.jsonl
```

With the demo programs of the core. `courier-setup` of the core creates the keys in `demo`:

```
cargo run -p courier-record --features live -- server --record srv.courier.jsonl --dir demo
cargo run -p courier-record --features live -- gateway --record gw.courier.jsonl \
    --ca demo/ca.pem --resolve iot.example.com=127.0.0.1:8443 --allow-private \
    --virtual-device demo
```

A recording holds Bluetooth addresses, identifiers of devices, server names and times. Treat it
as personal data if the devices or the gateway belong to persons. Delete it after the diagnosis.

## Key log

A gateway has no keys, and each handshake creates new ones. A recording shows discovery,
routing, sizes and times. To read the content of the messages, a test server can write a key
log. This needs a build with the cargo feature `keylog` and the option `--keylog`. A release
build with this feature fails.

```
cargo run -p courier-record --features live,keylog -- server --record srv.courier.jsonl \
    --keylog keys.txt --dir demo
```

The key log exposes every device that completes a handshake with the server while it runs. A
holder of the file can read and forge the messages of these devices and follow the devices by
their advertisements. Use it only with test devices. After the test, delete the file, and give
each device new keys or remove it from the server.

## Licence

Apache-2.0
