# Record and read

Courier and this tool are experimental and have no cryptographic review.

A recording is a text file with one JSON object per line. Its name ends with `.courier.jsonl`.
One file holds the events of one node, a gateway or a server.
[design.md](design.md), Section 2, defines the format.

Run all commands in the directory of this repository. The core must be in `../courier`, see the
[README](../README.md#quick-start).

## From the simulator

The simulator runs the device, gateway and server code of the core with simulated time.

```
cargo run -p courier-record -- sim first-contact --out target/first-contact
cargo run -p courier-inspect -- list target/first-contact/*.courier.jsonl
```

The first lines of the output:

```
    ID      TIME  SRC CONN DIR   KIND              LEN  SUMMARY
     0     0.000    0    - -     online              -  the gateway is online
     1     0.000    0    - -     mark                -  the device meets the gateway for the first time
     2     0.000    1    - -     mark                -  the device meets the gateway for the first time
     3     0.091    0    - up    adv                31  Profile L, DATA_READY, hint 7f263f (iot.example.com), EID 0da3a26afa80 (EID_hs), -70 dBm
```

| Scenario | Content |
|----------|---------|
| `first-contact` | First handshake and one uplink through an online gateway |
| `offline-gateway` | Uplink through an offline gateway that syncs 4 h later |
| `downlink` | Request of the server to the device, and its response |
| `no-consent` | The device names a host that does not run Courier |
| `lossy-link` | Lost frames and failed connections |
| `two-gateways` | The same uplink through two gateways |
| `key-update` | Key update after 30 days: two context sets |

`--seed N` changes the random numbers. A scenario can fail to reach its end with another seed.

## From a test server and a gateway

The commands `server` and `gateway` run the demo programs of the core with a recorder. They need
the feature `live`. The section
[Your own gateway and test server](#your-own-gateway-and-test-server) has a complete run with a
virtual device.

The server reads the files of `courier-setup` from `--dir` (default `target/demo`). It listens
on `127.0.0.1:8443`. `--listen ADDR` changes the address. A line on its standard input goes to
the device, after the device completed a handshake.

The gateway has three sources for the radio:

| Option | Radio | State |
|--------|-------|-------|
| `--virtual-device DIR` | A virtual device in the gateway process. `--every SECONDS` sets the time between two uplinks (default 15). | Tested |
| `--radio-bridge IP:PORT` | The radio bridge of the core demo | Not tested with this tool |
| none of the two | Bluetooth of the computer | Not tested with this tool |

`--ca FILE` names the certificates that the gateway trusts. `--resolve NAME=IP:PORT` sets the
address of a server name. `--allow-private` permits private and loopback addresses.

## Options of both

| Option | Effect |
|--------|--------|
| `--record FILE` | The new file. The program refuses an existing file. |
| `--limit-mb N` | Size limit, 1 to 256, default 64. At the limit the recording stops and the node continues. |
| `--node NAME` | Name of the node in the file, default `gw-0` or `srv-0` |

The program creates the file with mode 0600 and writes each record at once. A slow disk delays
the node. A file without an `end` record was cut, for example because the process was killed.

## Read

| Command | Output |
|---------|--------|
| `summary` | Sources, servers, devices, messages and the first 20 problems |
| `list` | One line per item |
| `show ... ID` | One item with all its layers |
| `follow FILE` | The items of one file while a node writes it, until its `end` record or Ctrl-C |
| `view` | The viewer in a browser. It shows the files as they were at its start. |

Give the gateway file and the server file together. The program merges them into one timeline
and links equal messages. The column `SRC` is the position of the file on the command line.
`ID` stays the same for the same files in the same order.

Failed connections and incomplete messages of the sample `lossy-link`:

```
$ cargo run -p courier-inspect -- list samples/sim/lossy-link/*.courier.jsonl --filter is:error
    ID      TIME  SRC CONN DIR   KIND              LEN  SUMMARY
    48    60.899    0    - -     connect-failed      -  address 40:00:00:00:00:01: no connection
    54    66.156    0    - -     connect-failed      -  address 40:00:00:00:00:01: no connection
    64    71.538    0    2 up    message           627  incomplete message of 627 bytes after 2 segments: a new message started
   157   405.062    0    4 up    message           627  incomplete message of 627 bytes after 2 segments: the connection ended
```

Every place where one message appears (`msg-id`, from `show`):

```
cargo run -p courier-inspect -- list samples/sim/first-contact/*.courier.jsonl \
    --filter msg=a1f15361d5293a70
```

Other terms are `kind=`, `src=`, `conn=`, `dir=`, `eid=`, `server=`, `device=`, `is:`, `t>=`,
`t<=` and free text. All terms must match. A leading `-` negates a term.

For other tools, `list --json` prints one JSON object per item. The exit status is 0 for
success, 1 for a file that cannot be read and 2 for wrong arguments. A cut end and damaged
lines give status 0. `summary` reports them.

## Time

Files of one computer use the same time base. Files of two computers are compared by their wall
clocks, and the tool does not correct a difference. A correction of the wall clock between the
start of two recordings has the same effect. The tool does not merge simulated and real time.

## Personal data

A recording without a key log holds Bluetooth addresses, identifiers of devices, server names,
times and complete protected messages. It can hold the position of the gateway, if the operator
switched location on. Treat it as personal data if the devices or the gateway belong to persons.
Record on test sites. Delete the file after the diagnosis. The tool cannot remove identifiers
from a recording.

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
The other sections of this page have the options, also for a gateway with a radio.
