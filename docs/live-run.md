# Record a gateway and a test server

Run all commands in the directory of this repository.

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
[recording.md](recording.md) has the options, also for a gateway with a radio.

## With the key log

A test server can write a key log. It needs a build with the cargo feature `keylog` **and** the
option `--keylog`. **The key log holds secret keys. Use it only with test devices.** Read
[key-log.md](key-log.md) first.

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
