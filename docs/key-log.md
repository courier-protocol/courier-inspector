# Key log

**A key log holds secret keys. Use it only with test devices.** Courier and this tool are
experimental and have no cryptographic review.

## Why

A gateway has no keys. Each handshake creates new keys (EDHOC, RFC 9528), and OSCORE protects
the messages with them. A long-term key of a device or of a server does not decrypt a
recording. The inspector decrypts only with a key log: a file that the server writes during the
test, like `SSLKEYLOGFILE` of a browser.

## Two switches

The key log is off by default. It needs both:

1. a build with the cargo feature `keylog`,
2. the option `--keylog`.

No environment variable switches it on. A release build with the feature fails:

```
error: courier-capture@0.2.0: the feature `keylog` is for test builds: build without --release
error: build script logged errors
```

## Write a key log

With the simulator. The file is `keys.txt` in the output directory:

```
cargo run -p courier-record --features keylog -- sim downlink --out target/downlink --keylog
```

With a test server:

```
cargo run -p courier-record --features live,keylog -- server --record target/srv.courier.jsonl \
    --keylog target/keys.txt
```

The server command needs the keys of `courier-setup`, see the
[guide for recordings](recording.md#your-own-gateway-and-test-server).

The program creates the file with mode 0600 and refuses an existing path. It prints this warning
at the start and at the end:

```
************************************************************************
WARNING: this server writes SECRET KEYS to target/downlink/keys.txt
Each device that connects is exposed. The file lets its holder read
and forge the messages of these devices and follow them by their
advertisements. This build is for tests with test devices only.
After the test, delete the file. Give each device that connected new
keys (key update), or remove it from the server.
************************************************************************
```

It also prints one line for each set of keys that it writes:

```
key log: wrote the keys of context set f693e57b of device 21cacc72ec5e6cda
```

## Decrypt

Give the file to `courier-inspect` with `--keys`:

```
cargo run -p courier-inspect -- list target/downlink/*.courier.jsonl \
    --keys target/downlink/keys.txt --filter 'kind=message dir=down'
```

```
    ID      TIME  SRC CONN DIR   KIND              LEN  SUMMARY
    19     0.319    0    1 down  message            56  EDHOC message_2, response to #11
    29     0.453    0    1 down  message            19  2.04 to #22; ctl-down (empty)
    39     0.533    0    1 down  message            19  2.04 to #32; ctl-down (empty)
    56    64.437    0    2 down  message            41  0.02 POST /r, 8 bytes "battery?"
```

The inspector never prints key bytes. It warns if other users can read the key log.

## What the holder of a key log can do

One line stands for one context set, the keys of one handshake and their derivatives. With it
a person can:

- read and verify all messages of this context set, in both directions,
- create messages that verify, because OSCORE keys are symmetric,
- compute all identifiers of the device for this context set, and thus link its advertisements.

A key log of a server exposes all devices that complete a handshake with the server while it
runs.

## What stays hidden

- The static private keys of device and server.
- The content of `message_2` and `message_3` of EDHOC. The key log has no EDHOC keys.
- Messages of context sets that existed before the key log. The server writes only the
  handshakes that complete while the key log is open.
- A response whose request is not in the files.
- The content key of a firmware image and the claim code. The inspector prints their length
  only.

## After the test

1. Delete the key log.
2. Give each device that connected new keys (key update), or remove its binding from the server.
   The logged keys stay valid until then.
3. Delete the recordings if you do not need them.

With the demo of the core, delete `target/demo` and run `courier-setup` again. Do not put a key
log of a real device into a repository, a ticket or a chat.

## Check of the build

```
scripts/check-keylog.sh
```

The script checks that no default build has the feature, that a release build with it fails and
that the programs without it contain no code of the key log writer. It does not stop a person
who ships a test build or changes the source. A cargo profile that inherits from `dev` counts
as a test build. [design.md](design.md), Section 3, has the rules and the file format.
