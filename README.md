# Courier Inspector

A tool for developers of [Courier](https://codeberg.org/fschuette/courier) devices, gateways and
servers. It records what a gateway and a server send and receive, and shows the recording. It
has the role that Wireshark has for IP networks.

**Experimental.** The protocol, its implementation and this tool have no cryptographic review.

| Program | Function |
|---------|----------|
| `courier-record` | Writes recordings from the simulator, a test gateway or a test server |
| `courier-inspect` | Shows recordings in the terminal and in a local viewer |

A gateway has no keys. A recording without a key log shows discovery, routing, sizes and times.
The content of protected messages stays encrypted.

## Before you start

The build needs Rust 1.88 or later, a C compiler and libclang. On Linux, the feature `live` also
needs `libdbus-1-dev` and `pkg-config`.

The core repository must be beside this one, in `../courier`:

```
some-directory/
  courier/            the core
  courier-inspector/  this repository
```

**The inspector needs hooks in the core that are not published yet.** They are on the core
branch `inspector-hooks`. The branch `main` on Codeberg does not have them, and with it the
build fails with `package courier-server does not have that feature`. Until the branch is
published, you need a copy of the core that has it.

Run all commands in the directory of this repository.

## First result with a sample

The repository has recordings of the simulator with their key logs. A first build of
`courier-inspect` took one minute on macOS with `CARGO_BUILD_JOBS=3`, with the dependencies
already downloaded.

```
cargo run -p courier-inspect -- summary samples/sim/first-contact/*.courier.jsonl
cargo run -p courier-inspect -- list samples/sim/first-contact/*.courier.jsonl
```

The messages after the handshake show `encrypted, no key log`. Add the key log of the sample:

```
cargo run -p courier-inspect -- list samples/sim/first-contact/*.courier.jsonl \
    --keys samples/sim/first-contact/keys.txt
```

A part of the output:

```
warning: other users can read the key log samples/sim/first-contact/keys.txt (mode 644)
    ID      TIME  SRC CONN DIR   KIND              LEN  SUMMARY
    22     0.367    0    1 up    message            78  combined request, C_R f693e57b; ctl-up n 16
    32     0.476    0    1 up    message            52  ctl-up n 16
    35     0.488    0    1 up    message            43  0.02 POST /m, 16 bytes "temperature 21.5"
```

The warning is correct for a sample: git does not keep the mode 0600. The keys of the samples
come from a public seed and protect nothing.

Show one item, then open the viewer:

```
cargo run -p courier-inspect -- show samples/sim/first-contact/*.courier.jsonl \
    --keys samples/sim/first-contact/keys.txt 22
cargo run -p courier-inspect -- view samples/sim/first-contact/*.courier.jsonl \
    --keys samples/sim/first-contact/keys.txt
```

`view` prints an address with a random token:

```
viewer: http://127.0.0.1:7878/dbaca75b8ce4e3921a3b1c79051f812f/
The page shows decrypted content. Close the program with Ctrl-C.
```

Open the address in a browser on the same computer. The viewer listens on 127.0.0.1 only.

## Your own gateway and test server

This run needs no Bluetooth. The demo gateway of the core has a virtual device in its process.
`courier-setup` of the core creates the keys and certificates in `target/demo`:

```
cargo run --manifest-path ../courier/Cargo.toml -p courier-demo --bin courier-setup -- \
    --dir target/demo
mkdir -p target/rec
```

Terminal 1, the server on `127.0.0.1:8443`. The first build of `courier-record` with the feature
`live` took three minutes on the same computer:

```
cargo run -p courier-record --features live -- server --record target/rec/srv.courier.jsonl
```

Wait until the server prints `iot.example.com on https://127.0.0.1:8443`. A gateway that starts
before this line prints `request to a server: no trusted connection to the server`. In a run of
20 s it did not send the request again. In that case, stop both programs and start again with
new file names.

Terminal 2, the gateway with the virtual device:

```
cargo run -p courier-record --features live -- gateway --record target/rec/gw.courier.jsonl \
    --ca target/demo/ca.pem --resolve iot.example.com=127.0.0.1:8443 --allow-private \
    --virtual-device target/demo
```

The gateway prints `device: response got reading 1` after a few seconds. Stop both programs
with Ctrl-C. Then read the two files together:

```
cargo run -p courier-inspect -- summary target/rec/gw.courier.jsonl target/rec/srv.courier.jsonl
```

A part of the output of a run of 20 s:

```
servers    iot.example.com  consent ok, 5 sync requests, 0 failed
devices    2 EIDs without a known device
sessions   2 connections, 0 failed attempts
messages   5 from devices, 5 to devices; 0 decrypted, 8 encrypted without a key, 2 not protected
           The content of protected messages is encrypted. Only a key log opens it.
problems   0
```

The programs do not write over a file. Use new file names for the next run.
[docs/recording.md](docs/recording.md) has the options, also for a gateway with a radio.

## With the key log

A test server can write a key log. It needs a build with the cargo feature `keylog` **and** the
option `--keylog`. **The key log holds secret keys. Use it only with test devices.** Read
[docs/key-log.md](docs/key-log.md) first.

Terminal 1:

```
cargo run -p courier-record --features live,keylog -- server \
    --record target/rec/srv2.courier.jsonl --keylog target/rec/keys.txt
```

Terminal 2, after the server printed its address:

```
cargo run -p courier-record --features live -- gateway --record target/rec/gw2.courier.jsonl \
    --ca target/demo/ca.pem --resolve iot.example.com=127.0.0.1:8443 --allow-private \
    --virtual-device target/demo
```

Terminal 3 shows the items while the gateway writes them:

```
cargo run -p courier-inspect -- follow target/rec/gw2.courier.jsonl --keys target/rec/keys.txt
```

After Ctrl-C in terminals 1 and 2:

```
cargo run -p courier-inspect -- list target/rec/gw2.courier.jsonl target/rec/srv2.courier.jsonl \
    --keys target/rec/keys.txt --filter kind=message
```

A part of the output:

```
    20     0.054    0    1 up    message            78  combined request, C_R 9cd7da62; ctl-up n 16
    27     0.056    0    1 down  message            19  2.04 to #20; ctl-down (empty)
    30     0.056    0    1 up    message            52  ctl-up n 16
    33     0.056    0    1 up    message            39  0.02 POST /text, 9 bytes "reading 1"
    40     0.062    0    1 down  message            19  2.04 to #30; ctl-down (empty)
    42     0.062    0    1 down  message            29  2.05 to #33; 13 bytes "got reading 1"
```

After the test, delete the key log, the recordings and the demo keys:

```
rm -r target/rec target/demo
```

## Commands

```
courier-inspect summary FILE... [--keys KEYLOG]
courier-inspect list    FILE... [--keys KEYLOG] [--filter EXPR] [--limit N] [--json] [--utc]
courier-inspect show    FILE... [--keys KEYLOG] ID [--json]
courier-inspect follow  FILE    [--keys KEYLOG] [--filter EXPR]
courier-inspect view    FILE... [--keys KEYLOG] [--port N]
```

`cargo run -p courier-inspect -- --help` lists the filter terms.

## Limits of this version

- No test used a radio, a real device or a second computer.
- The programs ran on macOS. Linux and Windows are not tested.
- The key log writer exists only on Unix.
- The decoder has no limit for its run time. A crafted recording can use much time and memory.
- A local process without the token can block the viewer. It cannot read it.

## Documents

- [docs/recording.md](docs/recording.md): how to record and read
- [docs/key-log.md](docs/key-log.md): how to decrypt, and the risks
- [docs/design.md](docs/design.md): design of version 1, formats, threats
- [samples/README.md](samples/README.md): the sample recordings
- [CONTRIBUTING.md](CONTRIBUTING.md): how to change the code

## Licence

Apache-2.0
