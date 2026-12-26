# Courier Inspector: design of version 1

State: the work packages A, B and C (9.6) are implemented. Section 9.7
lists what no test covers. Date: 2026-12-26.

The Courier Inspector is a tool for developers. It records what a Courier
gateway and a Courier server send and receive, and it shows the recording.
It has the role that Wireshark has for IP networks.

This document refers to `spec.md` and `ARCHITECTURE.md` of the Courier core
repository. "Section" without a document name means a section of `spec.md`.
The core repository is expected next to this repository, in `../courier`.

Courier is experimental. The protocol and its implementation have no
cryptographic review. This tool makes no security claim about the protocol.
It shows bytes and the result of the checks that the core library runs.

## 1. Users and questions

Three kinds of users exist.

| User | Has | Wants to know |
|------|-----|---------------|
| Firmware developer | A device or a simulated device, a test gateway, a test server | Why does my device not connect? Why does the handshake not finish? |
| Gateway developer | A gateway, devices and servers of other parties, no keys | What did my gateway see? Which decision did it take, and when? |
| Server and application developer | A test server with its key log | What does the server answer? Why is a message late? |

Version 1 answers these questions:

1. **Why does my device not connect?** The tool shows the advertisements
   with their flags, the connection attempts, the failed attempts, the
   `info` message, the consent check for the server name, and each NACK
   with its reason.
2. **Why is a message late?** The tool gives each message its `msg-id`
   (Section 3.5). It shows every place where the same bytes appear: the BLE
   session, the sync request, the server. It shows the time between these
   places, the offline times of the gateway, the status values 1 and 2 of
   the server, and each repeated offer of the device.
3. **What does the server answer?** The tool shows the sync response:
   status per uplink, downlinks, tags, TTL, sighting interval. With a key
   log it shows the inner CoAP code, the options and the payload.
4. **What did a gateway see?** The tool shows exactly the data that a
   gateway has. Section 5.5 lists the data that stays hidden without keys.

The tool does not answer questions about the radio. It has no access to
link-layer packets. Its lowest layer is the interface between the BLE
driver and the gateway logic.

## 2. Recording format

### 2.1 Decision: JSON Lines

A recording is a text file in the JSON Lines form: UTF-8, one JSON object
per line, lines end with LF. The file name ends with `.courier.jsonl`.

Reasons:

- The form is in common use. `jq`, `grep`, `tail -f` and every JSON library
  read it. No new container is defined.
- The file is append-only. The writer never changes a byte that it wrote.
- A cut end damages one line at most. The reader drops a last line that is
  incomplete or is not valid JSON, and reports the cut.
- A new record kind or a new field does not break an old reader. The reader
  ignores unknown kinds and unknown fields.
- The writer needs no JSON library. It writes numbers, fixed keys, hex
  strings and escaped strings.

Costs:

- Bytes are hexadecimal strings. A recording is about 2.2 times as large as
  the bytes that it holds. A Courier message has at most 1152 bytes and a
  sync body is small, so the size is acceptable. Section 2.6 has limits.

Rejected containers:

- CBOR sequence (RFC 8742). It has the same properties and is smaller. It
  is not readable without a tool, and the viewer would need a CBOR decoder.
- pcapng as the native container. See 2.7.
- A database file (SQLite). It is not append-only on the byte level, and it
  adds a large dependency.

### 2.2 Header

The first line is the header.

```json
{"courier-recording":1,"role":"gateway","clock":"unix","start_ms":1798243200000,"node":"gw-0","tool":"courier-record 0.1.0"}
```

| Key | Type | Content |
|-----|------|---------|
| `courier-recording` | uint | Format version. This document defines 1. A reader refuses a file with another value. |
| `role` | string | `gateway` or `server`. One file holds the events of one node. |
| `clock` | string | `unix` or `sim`. See 2.5. |
| `start_ms` | uint or null | Unix time in milliseconds at the creation of the file. Null with the clock `sim`. |
| `node` | string | Name that the operator gave to the node, at most 64 bytes. |
| `tool` | string | Name and version of the writer, at most 64 bytes. |
| `keylog` | bool | Only for a server: the process also writes a key log (Section 3). Absent means false. |

### 2.3 Records

Every other line is one record: `{"t":<uint>,"k":"<kind>", ...}`. `t` is
the time in milliseconds (2.5). `t` never decreases in a file. Byte strings
are lowercase hexadecimal. A field that does not apply is absent.

Records of a gateway. The source is the input (`Event`) and the output
(`Action`) of the gateway state machine `courier_gateway::Gateway`.

| `k` | Source | Fields |
|-----|--------|--------|
| `adv` | `Event::Advertisement` | `addr` (6 bytes), `data` (advertising data, at most 64 bytes), `rssi` (int, optional), `conn` (bool, connectable), `rep` (uint, see below) |
| `connect` | `Action::Connect` | `addr` |
| `connected` | `Event::Connected` | `addr`, `conn` (uint, handle of the connection), `mtu` |
| `connect-failed` | `Event::ConnectFailed` | `addr` |
| `mtu` | `Event::MtuChanged` | `conn`, `mtu` |
| `rx` | `Event::Frame` | `conn`, `data` (one frame from the device), `len` (optional, see below) |
| `tx` | `Action::Write` | `conn`, `data` (one frame to the device), `len` (optional) |
| `disconnect` | `Action::Disconnect` | `conn` |
| `disconnected` | `Event::Disconnected` | `conn` |
| `online` | `Event::Online` | `on` (bool) |
| `prepare-offline` | `Event::PrepareOffline` | `carry_s` |
| `req` | `Action::Net` | `id` (uint), `name` (server name), `res` (`consent`, `sync`, `blob-map`, `blob-data`), `body` (CBOR of the sync request), `blob` (16 bytes), `offset`, `count` |
| `res` | `Event::Net` | `id`, then either `ok` (`consent`, `sync`, `blob`) with `body` (CBOR of the consent or of the sync response) or `size` (bytes of a blob answer), or `err` (`connect`, `rejected`, `too-large`, `overloaded`, `failed`, `offline`) with `retry_s` (optional) |

Records of a server. The source is `courier_server::Server::sync`.

| `k` | Fields |
|-----|--------|
| `sync` | `src` (source prefix of the gateway: IPv4 /24 or IPv6 /48, as text), `body` (request body as received), `len` (optional), `status` (200, 400, 413, 503), `reply` (CBOR of the sync response, only with 200), `reply_len` (optional), `retry_s` (only with 503) |

`status` is the HTTP status that Section 6.4 gives for the reply of the
state machine. 503 stands for the overload reply. A request that the HTTP
front end refuses itself, for example after its time limit, does not
reach the state machine and is not recorded.

Records of both roles.

| `k` | Fields |
|-----|--------|
| `mark` | `text` (at most 200 bytes). The recording program writes it, for example at a restart of the node or at a step of a scenario. |
| `end` | `why` (`closed` or `limit`). It is the last line of a file that the writer closed. A file without it was cut. |

Rules of the writer:

- **Repeated advertisements.** A device repeats the same advertisement at
  intervals down to 152.5 ms (Section 4.1). The writer writes an advertisement if the
  pair (`addr`, `data`) is new, if the connectable flag changed, or if 5 s
  passed since it wrote this pair. `rep` is the number of equal
  advertisements that it did not write since the last record of this pair.
  The table of pairs has 1024 entries. A full table is cleared. The
  number of advertisements that were not written since the last record of
  a pair is then lost, as at the end of the file.
- **Blob data.** A BLOB data frame (frame type 2, Section 7.3) is recorded
  with its first 5 bytes: header, unit and offset. `len` is the full
  length of the frame. The data is encrypted firmware and is not useful
  for diagnosis.
- **Long values.** A value above its limit (2.6) is cut. `len` then holds
  the full length. The full length of a `reply` is in `reply_len`.
- **Bodies of the gateway.** The gateway machine holds a sync request and a
  sync response as values, not as bytes. The writer encodes them with
  `SyncRequest::encode`, `SyncResponse::encode` and `Consent::encode` of
  `courier-core`. The HTTPS adapter uses the same encoder for the request,
  so the request bytes equal the bytes on the wire. For a response the
  bytes are the canonical form of what the gateway understood. Map keys
  that the gateway does not know are lost. A body that the gateway could
  not parse appears as `err: failed`. The server recording has the exact
  request bytes.
- **Start of the recording.** The observer must be in place before the
  node handles its first event. A recording that starts later has no
  `online` record.
- **Not recorded.** `Event::Tick`, `Event::WritesDone`, `Event::Position`.
  The position of the gateway is location data of its operator. It appears
  in a recording only inside a sync request, and only if the operator
  switched location on (Section 6.3).

Example of a gateway recording (shortened values):

```json
{"courier-recording":1,"role":"gateway","clock":"sim","start_ms":null,"node":"gw-0","tool":"courier-record 0.1.0"}
{"t":1000000,"k":"online","on":true}
{"t":1000152,"k":"adv","addr":"400000000001","data":"0201061b21...","conn":true,"rep":0}
{"t":1000152,"k":"connect","addr":"400000000001"}
{"t":1000231,"k":"connected","addr":"400000000001","conn":1,"mtu":247}
{"t":1000238,"k":"rx","conn":1,"data":"20fe002ba3..."}
{"t":1000238,"k":"tx","conn":1,"data":"4100"}
{"t":1000239,"k":"req","id":1,"name":"iot.example.com","res":"consent"}
{"t":1000301,"k":"res","id":1,"ok":"consent","body":"a2008101..."}
{"t":1002410,"k":"end","why":"closed"}
```

### 2.4 Rules of the reader

- The reader works on a stream. It needs no seek. It can read a file that
  another process still writes.
- A line has at most 266240 bytes without the LF. The reader skips a
  longer line up to the next LF and counts it as a bad line.
- A line in the middle that is not a JSON object, or that has no valid `t`
  and `k`, is a bad line. The reader counts it and continues. At bad line
  1001 it stops and reports the file as damaged.
- A last line without LF is the cut end. The reader drops it and sets the
  flag `cut`.
- A record with a known kind and a missing or malformed field is a bad
  line. A value above its limit of 2.6 is a malformed field.
- A number above 2^53 - 1 is a malformed field. The page of the viewer reads
  JSON numbers as floating point values, and a larger one would change
  there. The drivers of the core count connections and requests from 1.
- A line with an unknown kind has no effect and is not counted. The line
  numbers count it.
- The reader does not check that `t` does not decrease. The decoder sorts
  the records by time.
- `Reader` holds one line in memory. `read_all` keeps all records. It stops
  after 2,000,000 records or 256 MiB and sets the flag `truncated`.
- No input makes the reader panic. The JSON parser builds a tree of the
  line. The tree can be larger than the line by a constant factor, and it
  is freed before the next line.

### 2.5 Clock

`t` is in milliseconds. Its base depends on the header.

- `clock: unix`. The writer takes `t` from a monotonic clock of its
  process. At the creation of the file it reads the wall clock and the
  monotonic clock together. `start_ms` is the wall clock in whole
  milliseconds. `t` counts from `start_ms`, so that the absolute time of a
  record is `start_ms + t`, cut to whole milliseconds once. Recordings of
  one computer therefore agree on the time. A step of the wall clock
  during the recording has no effect on the order or on the intervals.
- `clock: sim`. `t` is the simulated time of `courier_sim::World` in
  milliseconds. All files of one simulation have the same base.

The time values of the state machines are not used for `unix` files. Their
bases differ: the gateway driver counts from its start, and the server
adapter uses Unix time.

Several files are merged by absolute time. Records with the same time keep
the order of the files on the command line and the order inside each file.
One exception: a `sync` of a server follows the gateway request with the
same body, and the response of the gateway follows the `sync`. On one
computer the three often have the same millisecond. The tool refuses to
merge `unix` files with `sim` files.

Limit: `unix` files of two computers are compared by the wall clocks of
these computers at the start of each recording. The tool does not correct
a difference of the clocks. The `msg-id` links between a gateway file and
a server file show such a difference: a request that the server received
before the gateway sent it.

The same limit holds in a smaller form on one computer. The system can
correct the wall clock between the start of two recordings, in a step or
slowly. The two files then differ by this correction, and a `sync` can
appear before its request. The tool does not move an item to another time.

### 2.6 Limits

| Item | Limit | Action at the limit |
|------|-------|---------------------|
| Size of one file | 64 MiB by default, option of the recording program, 1 to 256 MiB | The writer writes `end` with `why: limit` and stops. The node continues its work. |
| `data` of `adv` | 64 bytes | Cut, `len` set |
| `data` of `rx`, `tx` | 512 bytes (largest attribute value, Section 4.3) | Cut, `len` set |
| `body` of `req`, `res`, `sync`; `reply` | 65536 bytes (Section 6.3) | Cut, `len` set. The decoder does not parse a cut body. |
| `name` | 100 bytes (Section 3.1) | The value comes from a validated `ServerName`. |
| `node`, `tool`, `src` | 64 bytes | Cut at a character |
| `text` of `mark` | 200 bytes | Cut at a character |
| Line | 266240 bytes | A writer never produces a longer line. A `sync` record with two bodies of 65536 bytes has 262144 hexadecimal digits and the other fields. |

The writer makes one `write` call per record and uses no buffer of its
own. If a write fails, the writer stops, and the node logs the failure
once. The file can then have a cut end. A recording never stops or
delays the node on purpose. A slow disk delays the node, because the write
is synchronous. This is acceptable for a development tool and is stated in
the help text.

The writer creates the file with `create_new`. It refuses to write over an
existing file. On Unix the mode is 0600.

### 2.7 Export to pcapng: not in version 1

pcapng needs a link type per interface. No registered link type fits the
data:

- The Bluetooth LE link-layer types need link-layer PDUs with access
  address and CRC. The recording has attribute values and advertising
  data, not PDUs.
- The HCI types could carry synthetic HCI events and ACL packets. The tool
  would have to invent connection handles, L2CAP headers and attribute
  handles. Wireshark would then dissect ATT, and it would show the Courier
  frames as opaque values.
- The sync bodies travel inside TLS. An export would need invented
  Ethernet, IP and TCP headers, or a user link type.

In each case Wireshark needs a Courier dissector to show more than bytes.
A dissector is a second decoder in Lua or C with the reassembly, the key
log and OSCORE. The value of the export is small without it, and the cost
of both is higher than the cost of the whole viewer. Version 1 has no
pcapng export and no dissector. The JSON output of `courier-inspect list
--json` is the interface for other tools.

## 3. Key log

### 3.1 Why

A gateway has no keys. Each handshake creates new keys (EDHOC, Section
8.2). The long-term key of a device or of a server does not decrypt a
recording with this tool. The tool decrypts only with a key log: a file
that an endpoint writes during the test, like `SSLKEYLOGFILE` of browsers.

Version 1 has one writer of the key log: the server. The server stores a
context set for every handshake that it verified, so its key log covers
all protected messages of its devices, in both directions. A key log of a
simulated device is not in version 1 (Section 10).

### 3.2 Format

A text file, UTF-8, lines end with LF. A line that starts with `#` is a
comment. Every other line has a label and space-separated hexadecimal
fields.

```
# Courier key log, version 1. SECRET. Test use only.
# A line lets its holder read and forge all messages of one context set.
COURIER_CONTEXT_SET_V1 <message_1_hash> <c_i> <c_r> <kid_i> <keys>
```

| Field | Bytes | Content |
|-------|-------|---------|
| `message_1_hash` | 32 | SHA-256(`message_1`) of the handshake. It links the line to the `message_1` in a recording. |
| `c_i` | 1 | `C_I` as OSCORE identifier |
| `c_r` | 4 | `C_R`. It is the `kid` of the combined request. |
| `kid_i` | 1 to 16 | `kid` of the device credential. It names the device. |
| `keys` | 56 | `ContextSet::to_bytes` of `courier-security`: Master Secret (16), Master Salt (8), `K_eid` (16), `K_kid` (16), Section 8.4 |

A reader ignores a line with an unknown label. It counts a line with a
known label and a wrong field as a bad line, and also a line above 1024
bytes. It keeps at most 65536 entries.

What a line allows:

- Decryption and verification of the combined request, of its response,
  and of every request and response under the derived contexts of this
  context set, in both directions.
- Computation of every `EID(n)` and every `kid` of this context set. This
  links all advertisements and all messages of the device for the lifetime
  of the context set.
- Creation of valid messages under this context set. OSCORE keys are
  symmetric. A key log line is therefore also a risk for integrity, not
  only for confidentiality.

What the key log does not hold:

- The static private keys of device and server.
- The intermediate keys of EDHOC. The tool cannot decrypt `message_2` and
  `message_3`. `ID_CRED_R`, `ID_CRED_I` and the EDHOC MACs stay hidden.
- Context sets that the server restored from its store. Only handshakes
  that complete while the key log is open are written.
- The content key of a firmware image and the claim code. They can appear
  inside decrypted payloads. The decoder replaces them with their length
  (Section 5.4).

### 3.3 Rules

1. **Off by default, two switches.** The code that exports keys exists
   only with the cargo feature `keylog`. The feature is not a default
   feature of any crate. A program with the feature writes a key log only
   with the option `--keylog FILE`. No environment variable switches it
   on.
2. **Not in a release build.** `courier-capture`, the crate that has the
   writer of the key log, has this item:

   ```rust
   #[cfg(all(feature = "keylog", not(debug_assertions)))]
   compile_error!("the feature `keylog` is for test builds: build without --release");
   ```

   Its build script `build.rs` refuses the feature for every cargo profile
   that inherits from `release`. The item alone is not sufficient: a
   changed profile or the environment variable
   `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true` switches the debug
   assertions on in a release build. Neither changes the variable
   `PROFILE` that the build script reads.

   The feature `keylog` of `courier-server` in the core only gives the
   keys to an observer that the program installed. It writes no file.
   `scripts/check-keylog.sh` checks three facts. The resolved features of
   every crate of this repository and of the core programs have no
   `keylog` by default. A release build with the feature fails, with and
   without debug assertions. The
   programs `courier-record` (debug and release) and `courier-server` of
   the core, built without the feature, contain no function name and no
   text of the key log writer. The script finds the same names in a build
   with the feature, so the search itself is checked.

   Limit: a profile that inherits from `dev` counts as a test build, also
   if it switches the optimization on. The checks do not stop a person who
   ships a test build or changes the source.
3. **File.** The writer creates the file with `create_new` and mode 0600.
   It refuses an existing path. It does not follow a symbolic link,
   because `create_new` fails on one. A build with the feature fails on a
   system that is not Unix.
4. **Loud warning.** At the start the program prints a block of several
   lines on standard error. It names the file and states that the keys of
   all devices that connect are exposed, and that the build is for tests.
   It prints one line for each context set that it writes. It prints the
   block again when it ends. The header of the server recording has
   `keylog: true`, and `courier-inspect summary` repeats the fact.
5. **Write order.** The server gives the keys to the observer after its
   own commit of the context set. A failed write of the key log is
   reported on standard error. It does not change the behaviour of the
   server.
6. **Reader.** `courier-inspect` warns if a key log is readable by the
   group or by others. It never prints key bytes, in no output format.
7. **After the test.** The documentation tells the user to delete the key
   log, and to start a key update or to remove the binding of each device
   that connected. The keys of a logged context set stay valid until then.

## 4. Hooks in the core

The inspector needs three changes of the core, on the branch
`inspector-hooks`. They add 103 lines and remove 8, without the tests. No
crate gets a new dependency. `courier-gateway` still does not depend on
`courier-security`. `courier-security`, `courier-device`, `courier-core`,
`courier-net` and `courier-demo` do not change.

### 4.1 `courier-gateway`: observer of the machine

All data of a gateway passes `Gateway::handle`. One observer there covers
every driver: the demo loop, the simulator, and a driver that does not
exist yet.

`crates/courier-gateway/src/lib.rs`, new:

```rust
/// Observer of a [`Gateway`]: each event that the machine handles and each action that it
/// returns, in this order. For recording tools. The data holds no key (Section 2.2). It
/// holds BLE addresses, EIDs, server names and messages.
pub trait Tap: Send {
    fn event(&mut self, now: Instant, event: &Event<'_>);
    fn action(&mut self, now: Instant, action: &Action);
}
```

`crates/courier-gateway/src/machine.rs`:

```rust
// new field of `Gateway<R>`
tap: Option<Box<dyn Tap>>,

/// Installs or removes the observer. Returns the previous one.
pub fn set_tap(&mut self, tap: Option<Box<dyn Tap>>) -> Option<Box<dyn Tap>>;
```

`Gateway::handle` keeps its signature. Its present body moves to a private
function. The public function calls `tap.event` before that function and
`tap.action` for each action that the function appended to `out`. Without
an observer the cost is one comparison per event.

### 4.2 `courier-server`: observer of the sync, and the key export

`crates/courier-server/Cargo.toml`, new feature:

```toml
# SECRET DATA. Gives the keys of each new context set to the observer (`Tap`). For test
# servers that write a key log. Never enable it in a product.
keylog = []
```

`crates/courier-server/src/lib.rs`, new:

```rust
/// Observer of a [`Server`]. For recording tools.
pub trait Tap: Send {
    /// One call of [`Server::sync`]: the body as received, and the reply.
    fn sync(&mut self, now: Instant, source: IpAddr, body: &[u8], reply: &SyncReply);
    /// SECRET. The server stored this context set.
    #[cfg(feature = "keylog")]
    fn context_set(&mut self, _now: Instant, _keys: &KeyExport<'_>) {}
}

/// SECRET. The keys of one context set (Section 8.4).
#[cfg(feature = "keylog")]
pub struct KeyExport<'a> {
    /// SHA-256(`message_1`) of the handshake.
    pub message_1_hash: &'a [u8; 32],
    /// `kid_I` of the device.
    pub device: &'a [u8],
    pub c_i: &'a [u8],
    pub c_r: &'a [u8],
    pub keys: &'a courier_security::ContextSet,
}
```

`crates/courier-server/src/server.rs`:

```rust
// new field of `Server<R, S>`
tap: Option<Box<dyn Tap>>,

/// Installs or removes the observer. Returns the previous one.
pub fn set_tap(&mut self, tap: Option<Box<dyn Tap>>) -> Option<Box<dyn Tap>>;
```

- `Server::sync` keeps its signature. Its present body moves to a private
  function. The public function calls `tap.sync` with the reply before it
  returns. This covers every return path, also `Overloaded` and
  `TooLarge`.
- `Server::combined` is the one place that stores a new context set
  (`ServerContexts::install_next`). Directly after the match on
  `installed` that returns on every error, it calls
  `tap.context_set` under `#[cfg(feature = "keylog")]`. The values are
  `session_key.message_1`, `key` (the `kid_I`), `handshake.c_i`,
  `handshake.c_r` and `handshake.keys`. The first handshake and the key
  update both pass this place.

`KeyExport` has no `Debug` implementation. `ContextSet` already prints no
key in its `Debug` output.

### 4.3 `courier-sim`: three small changes

`crates/courier-sim/src/world.rs`:

- `World::restart_gateway` and `World::restart_server` create a new
  machine. Each moves the observer of the old machine to the new one with
  `set_tap`, before the new machine handles its first event. Two lines
  each.
- `const SERVER_EPOCH` becomes `pub const SERVER_EPOCH`. The simulated
  server counts its time from another base than the world. The recorder
  subtracts the constant (2.5).
- `World::link_down` reported `Disconnected` and `ConnectFailed` for each
  connection. A driver reports one of them. The recording showed a failed
  attempt after each connection. The function now reports `Disconnected`
  for a connection that was ready, and `ConnectFailed` for another one.

`World::add_gateway` tells the new gateway its state before a caller can
install an observer. The recording program therefore adds each gateway as
offline, installs the observer, and then switches the gateway online.

`GatewayNode::gw` and `ServerNode::server()` are public. The recording
program installs the observers through them.

### 4.4 What needs no hook

- Decryption. `ContextSet::from_bytes`, `ContextSet::eid`,
  `ContextSet::kid`, `OscoreContext::derived`, `OscoreContext::base`,
  `unprotect_request` and `unprotect_response` are public and keep no
  state.
- Parsing. `courier_core::adv::parse`, `frame::Frame::parse`,
  `frame::Reassembler`, `coap::Message::parse`, `cbor::Info`, `CtlUp`,
  `CtlDown`, `sync::*`, `fw::*` and
  `courier_security::transport::split_combined` are public.
- The demo programs. `courier_demo::gateway::run_with` takes a `Gateway`
  that the caller made, and `courier_net::server::Shared::with` gives
  access to the `Server`. The recording program installs the observers
  before it starts the loops.

## 5. Decoder

The decoder turns records into items. An item is one row of the timeline.
It has a summary line and a tree of fields (Section 9.4). The decoder
uses the parsers of the core. It writes no parser for a format that the
core can parse, and no cryptographic code.

### 5.1 Layers

| # | Layer | Input | Parser | Output |
|---|-------|-------|--------|--------|
| 1 | Advertisement | `adv.data` | `adv::parse` | Profile, version, flags `CLAIM`, `BLOB_WANTED`, `DATA_READY`, hint, EID. Data of other products gives the summary "not Courier". |
| 2 | Connection | `connect`, `connected`, `connect-failed`, `mtu`, `disconnect`, `disconnected` | none | State per `conn`: address, ATT_MTU, start, end, side that ended it |
| 3 | Frame | `rx.data`, `tx.data` | `Frame::parse` | MSG first or next segment (`num`, `entry`, `length`), ACK, NACK with reason, END, WAIT, BLOB-WANT, BLOB-STATUS, BLOB data, ignored frame, malformed frame |
| 4 | Reassembly | MSG frames of one connection and one direction | `Reassembler<1152>` | One item `message` at the time of the last segment. A discarded message gives an item with the flag `incomplete`. |
| 5 | `info` | Message with entry 254 from the device | `Info::decode` | Entries (server name, EID), limit, blob support, claim. The decoder checks the advertised hint and EID against the entries, as the gateway does. |
| 6 | Outer message | Each complete message, and each `msg` of a sync body | `Message::parse` | Code, token, options, payload length, `msg-id`. Class of the message, see 5.2. |
| 7 | Sync and consent | `req.body`, `res.body`, `sync.body`, `sync.reply` | `SyncRequest::decode`, `SyncResponse::decode`, `Consent::decode` | Sightings, uplinks, budget, carry time; results per `msg-id`, downlinks with tags, TTL, wake, `response-to`; sighting interval, blob hints. Each `msg` passes layer 6 and later. |
| 8 | EDHOC | Messages of the classes `message_1`, `message_2`, combined request | Fixed layout of Section 8.2, `split_combined` | `message_1`: method, suite, `G_X`, `C_I`, presence of EAD, `EID_hs`. `message_2`: `G_Y`, length of the ciphertext. Combined request: `C_R`, length of `message_3`. |
| 9 | OSCORE | Protected messages, with the key log | `OscoreContext` | Context set, direction, index, verification result, inner code, inner options, inner payload |
| 10 | Inner CoAP | Plaintext of layer 9 | `Body` | Uri-Path, Content-Format, Echo, other options, payload as hex and as text |
| 11 | Control resource | Inner payload on `/.well-known/courier` | `CtlUp::decode`, `CtlDown::decode` | `n`, home record version, release, limit, claim result; rekey, home record |
| 12 | Firmware status | Inner payload on `/.well-known/courier/fw` | `fw::FwStatus`, `FwOffer`, `FwControl` | `fw-status`: sequence number, state with its name, digest, blocks, error code. `fw-offer`: length of the SUIT envelope, install mode, server check. `fw-control`: action, sequence number. |

### 5.2 Classes of a message without keys

The outer message shows its class:

| Class | Sign |
|-------|------|
| `info` | Entry 254 |
| Claim message | Entry 255. Not decoded in version 1. |
| `message_1` | Request, no OSCORE option, Content-Format 65 |
| `message_2` | Response 2.04, no OSCORE option |
| Combined request | EDHOC option and OSCORE option |
| Protected request | OSCORE option of 9 bytes: `09 00` and a `kid` of 7 bytes |
| Protected response | Empty OSCORE option |
| Unprotected 4.01 | Response 4.01 without OSCORE option (hint for recovery, Section 8.5) |
| Other | Shown as CoAP with the note "not expected in version 1 of the protocol" |

In a key update (Section 8.5) `message_1` and `message_2` travel inside
OSCORE. Without keys they are a protected request and a protected
response. With keys, layer 10 shows the path `/.well-known/edhoc`, and
layer 8 reads the inner payload.

### 5.3 Links

- **Same bytes.** Messages with the same `msg-id` are linked: the BLE
  session, the sync request of the gateway, the `sync` of the server, and
  a later offer.
- **Request and response.** A response is linked to the request with the
  same token. A downlink with key 5 (`response-to`) is linked to the
  uplink with this `msg-id`.
- **EID and tag.** The decoder computes the tag of each EID that it saw,
  in both forms (6 and 8 bytes). A tag in a downlink is shown with the EID
  that it names, if the recording has that EID.
- **Hint and name.** A hint is shown with the server names of `info`
  messages whose hash gives this hint.
- **EID and device, with keys.** For each context set of the key log the
  decoder computes `EID(n)` for a range of `n`. The range starts at the
  `n` of the first decrypted `ctl-up` of this context set and covers 96
  values below and 4096 values above it. Without a decrypted `ctl-up` it
  covers 0 to 65535. The decoder computes at most 2,097,152 EIDs. The
  context sets without a decrypted `ctl-up` share the rest of this number
  in equal parts. A match names the device (`kid_i`) and `n`.
- **Two forms of an EID.** Profile L advertises the first 6 bytes of an
  EID, and `info` states 6 or 8 bytes. The decoder compares the first 6
  bytes.
- **`message_1` and context set, with keys.** SHA-256 of a recorded
  `message_1` is compared with `message_1_hash` of the key log.

### 5.4 Decryption

For each line of the key log the decoder holds a `ContextSet` and a table
from `kid` to (direction, index). The table is filled for the indexes 0 to
127 of both directions. When an index above the highest known index minus
64 matches, the table grows by 128 indexes, up to 65536.

A recording can start long after the handshake. At the first message that
no table knows, all tables grow once to 4096 indexes, if the key log has at
most 64 context sets. A context set whose first recorded index is above
the table is not decrypted. The limit is 4096 or, with more than 64 context
sets, 128.

The decoder uses at most 8192 context sets. A note states that the rest of
the key log is not used.

| Message | Context | Steps |
|---------|---------|-------|
| Combined request | Base context | Find the key log line by `C_R`. `OscoreContext::base(keys, c_i, c_r)`, `unprotect_request` on the OSCORE part. |
| Protected request | Derived context | Find (line, direction, index) by `kid`. Two lines can have the same `kid` (Section 8.4): try each. `OscoreContext::derived`, `unprotect_request`. |
| Protected response | Context of its request | Find the requests with the same token in the loaded recordings. Try the context of each with `unprotect_response`. |

A response whose request is not in the loaded recordings is not
decrypted in version 1. Its summary says "request not in the recording".

The verification result is part of the item: "verified with context set
`<c_r>`, uplink index 12" or "no key of the key log verifies this
message". The second text has several causes: no key log line for this
handshake, a changed message, or a message of another device. The tool
does not guess the cause.

Flags: a protected message without plaintext has the flag `nokey`, also
without a key log. It has the flag `error` only if a key log is loaded and
no key verifies it.

Redaction: the decoder never puts these values into an item, a JSON
output or a terminal: the bytes of the key log, the content key of a
`fw-offer` (key 2), the claim code of a `ctl-down` (key 3). It shows the
length and the text "redacted". The item has the flag `redacted`.

### 5.5 Visible without keys, visible with keys, never visible

| Data | Without keys | With key log |
|------|--------------|--------------|
| Advertisement: profile, flags, hint, EID, address, RSSI, time | yes | yes, plus device and `n` |
| Connection: attempts, failures, ATT_MTU, duration, side that ended it | yes | yes |
| Frames: type, number, entry, length, ACK, NACK reason, END, WAIT, blob frames | yes | yes |
| `info`: server names, EIDs, limit | yes | yes |
| Message: size, `msg-id`, outer code, token, OSCORE option with `kid`, class | yes | yes |
| `message_1`: `G_X`, `C_I`, `EID_hs`; `message_2`: `G_Y`, size | yes | yes, plus the device after the handshake completed |
| Sync and consent: every field | yes | yes |
| Timing and sizes of everything above | yes | yes |
| Which messages belong to one device across EID changes | only by equal bytes and by `EID_hs` | yes |
| Inner code, inner options, path, payload | no | yes |
| `ctl-up`, `ctl-down`, `fw-status`, `fw-offer`, `fw-control` | no | yes, with the redactions of 5.4 |
| Index and direction of a request | no | yes |
| Content of `message_2` and `message_3` (`ID_CRED`, MAC) | no | no |
| Content of the SUIT envelope | no | not decoded in version 1 |
| Firmware image | no | no. The recording has no blob data. |
| Reason of the server for status 0 | no | no. The server does not report it (Section 6.4). |

### 5.6 Rules for hostile input

A recording and a key log are untrusted files. A recording also carries
bytes that any BLE node near the gateway chose.

- Every length comes from the reader limits of 2.4 or from a parser of the
  core with a fixed bound. The decoder allocates no buffer from a length
  field of the input.
- State per connection exists for at most 4096 connections per file. The
  decoder drops the oldest state first.
- The trees of all items together have at most 4,000,000 nodes. Later items
  have no details, and the filter terms that search the tree (6.2) miss
  them.
- No limit exists for the run time. A crafted file at the limits of the
  reader needed 144 s and 1.9 GB of memory in a release build on a busy
  computer.
- The decoder checks sizes before each call of the OSCORE functions:
  `work` has the ciphertext length plus 16 bytes, and a ciphertext above
  1152 bytes is not passed on. `ARCHITECTURE.md` 4.2 lists a panic of
  `liboscore` for a buffer that is too small.
- The decoder does not call `lakers`. EDHOC messages are read by their
  fixed layout only.
- Every string that comes from a file passes one function before it
  enters an item: bytes outside printable ASCII become `\u{..}`. This
  covers control characters, terminal escape sequences and bidirectional
  marks. Server names are checked a second time with `ServerName::new`.
- A test feeds each sample recording with random changes of bytes, cut
  lines and long lines to the reader and the decoder. The test passes if
  no panic occurs.

## 6. Program `courier-inspect`

The program only reads. It never writes into a recording and never talks
to a gateway or a server.

```
courier-inspect summary FILE... [--keys KEYLOG]
courier-inspect list    FILE... [--keys KEYLOG] [--filter EXPR] [--limit N] [--json] [--utc]
courier-inspect show    FILE... [--keys KEYLOG] ID [--json]
courier-inspect follow  FILE    [--keys KEYLOG] [--filter EXPR]
courier-inspect view    FILE... [--keys KEYLOG] [--port N]
```

Exit status: 0 success, 1 a file cannot be read or is not a recording, 2
wrong arguments. A cut end and bad lines are reported and give status 0.

The item number `ID` is the position in the merged timeline. It is stable
for the same files in the same order.

The outputs in 6.1 to 6.3 come from the program and the samples in
`samples/sim`. Three dots stand for lines or bytes that are left out.

### 6.1 `summary`

```
$ cd samples/sim/lossy-link
$ courier-inspect summary gw-0.courier.jsonl srv-0.courier.jsonl --keys keys.txt
sources
  0  gw-0.courier.jsonl  gateway  gw-0  310 records  closed
  1  srv-0.courier.jsonl  server  srv-0  10 records  closed, the server wrote a key log
clock      sim, 1000.000 s to 2371.932 s
keys       1 context set
servers    iot.example.com  consent ok, 7 sync requests, 0 failed
devices    kid_I 289b0ee53e059afb, 3 EIDs, 2 addresses
           0 EIDs without a known device
sessions   5 connections, 2 failed attempts
messages   5 from devices, 5 to devices; 8 decrypted, 0 encrypted without a key, 2 not protected
problems   4
  #48  address 40:00:00:00:00:01: no connection
  #54  address 40:00:00:00:00:01: no connection
  #64  connection 2: incomplete message of 627 bytes after 2 segments: a new message started
  #157  connection 4: incomplete message of 627 bytes after 2 segments: the connection ended
```

The list of problems has at most 20 entries. A problem is an item with the
flag `error`: a failed connection attempt, a NACK, a discarded message, a
failed request, an HTTP status other than 200, a status 1 for an uplink, a
malformed frame or body, a message that no key verifies although a key
log is loaded.

### 6.2 `list`

```
$ cd samples/sim/first-contact
$ courier-inspect list gw-0.courier.jsonl --keys keys.txt --filter 'conn=1'
    ID      TIME  SRC CONN DIR   KIND              LEN  SUMMARY
     4     0.196    0    1 -     connected           -  address 40:00:00:00:00:01, ATT_MTU 247
     5     0.219    0    1 up    frame              39  MSG first, num 0, entry 254, length 35
     6     0.219    0    1 up    message            35  info: iot.example.com EID 0da3a26afa80, limit 512, blob
     7     0.219    0    1 down  frame               2  ACK 0
     9     0.222    0    1 up    frame              67  MSG first, num 1, entry 0, length 63
    10     0.222    0    1 up    message            63  EDHOC message_1, C_I 00, EID_hs 0da3a26afa80d421
    11     0.222    0    1 down  frame               2  ACK 1
    12     0.222    0    1 up    frame               1  END
    16     0.319    0    1 down  frame              60  MSG first, num 0, entry 0, length 56
    17     0.319    0    1 down  message            56  EDHOC message_2, response to #10
...
    20     0.367    0    1 up    message            78  combined request, C_R f693e57b; ctl-up n 16
...
    26     0.453    0    1 down  message            19  2.04 to #20; ctl-down (empty)
...
    46     0.614    0    1 -     disconnected        -  ended by the device or by a loss of the link, after 0.418 s
```

`TIME` is in seconds from the first record of the merged timeline.
`--utc` prints absolute times for `unix` files. `--json` prints one JSON
object per item and line, in the shape of 9.4 without `tree`.

Filter. An expression has terms separated by spaces. All terms must match.
A term with a leading `-` must not match.

| Term | Matches |
|------|---------|
| `kind=K` | Item kind (9.4) |
| `src=N` | Source file |
| `conn=N` | Connection |
| `dir=up`, `dir=down` | Direction: from the device, to the device |
| `eid=HEX` | EID with this prefix, also `EID_hs`. Of a value with more than 6 bytes the first 6 count (5.3). |
| `server=NAME` | Server name |
| `device=HEX` | `kid_I` with this prefix (needs keys) |
| `msg=HEX` | `msg-id` with this prefix |
| `is:FLAG` | Flag: `error`, `decrypted`, `nokey`, `plain`, `incomplete`, `redacted`, `cut` |
| `t>=S`, `t<=S` | Time in seconds, as in the column `TIME` |
| other text | Substring of the summary, without regard to case |

### 6.3 `show`

```
$ courier-inspect show gw-0.courier.jsonl srv-0.courier.jsonl --keys keys.txt 22
#22  0.367 s  source 0 (gw-0), line 18  connection 1  from the device
message: combined request, C_R f693e57b; ctl-up n 16
flags: decrypted
links: segment #21, same-bytes #25, same-bytes #26, response #29, handshake #11

message                      78 bytes  0202b452960900f693e57...
  frame layer
    entry                    0 (iot.example.com)
    segments                 1
    EID                      device 21cacc72ec5e6cda, EID_hs of its handshake  0da3a26afa80
  msg-id                     a1f15361d5293a70
    #25                      source 0, 0.000 s after
    #26                      source 1, 0.027 s after
  outer CoAP
    code                     0.02 POST  02
    token                    b452
    option 9 OSCORE          0900f693e57b
    option 21 EDHOC          (empty)
    payload                  65 bytes
  EDHOC
    class                    combined request (RFC 9668)
    C_R                      f693e57b
    message_3                28 bytes, not decrypted (a key log has no EDHOC keys)
  OSCORE
    context                  base context of context set f693e57b
    device                   21cacc72ec5e6cda
    result                   verified
    inner code               0.02 POST  02
    inner option 11 Uri-Path ".well-known"  2e77656c6c2d6b6e6f776e
    inner option 11 Uri-Path "courier"  636f7572696572
    inner option 12 Content-Format 60 (application/cbor)  3c
    inner payload            5 bytes
  control resource
    ctl-up
      1 n                    16
      2 home record version  1
```

`--json` prints the item in the shape of 9.4 with `tree`.

### 6.4 `follow`

`follow` reads one file that a node still writes. It prints the items as
`list` does, and then each new item when its record is complete. It reads
new lines of the key log before each batch. It ends at an `end` record or
with Ctrl-C. Version 1 follows one file.

`follow` keeps the messages of the file in memory. It does not print an
item again: a message that it printed before the key log had its line stays
encrypted on the screen. A later `list` decrypts it.

### 6.5 `view`

`view` decodes the files once and serves the viewer (Section 7).

```
$ courier-inspect view gw.courier.jsonl srv.courier.jsonl --keys keys.txt
viewer: http://127.0.0.1:7878/3f9c0d52a7e14b6f8a02c5d17b9e4f60/
The page shows decrypted content. Close the program with Ctrl-C.
```

## 7. Local viewer

### 7.1 Server side

- The program binds `127.0.0.1` only. The default port is 7878. No option
  binds another address.
- The first path segment of every URL is a random token of 128 bits. The
  program creates it at each start and prints the URL. A request without
  the token gets 404. The token stops other users of the same computer
  and stops pages of other origins that guess the port.
- The program checks the `Host` header. It accepts `127.0.0.1:<port>` and
  `localhost:<port>`. Every other value gets 421. This stops DNS
  rebinding.
- The program accepts GET only. A request with an `Origin` header that is
  not its own origin gets 403. It sends no CORS header.
- Limits: request line and headers together 8 KiB, 5 s to send them, 8
  connections at a time, `Connection: close`.
- Headers of every response: `Content-Security-Policy: default-src 'none';
  script-src 'self'; style-src 'self'; connect-src 'self'; base-uri
  'none'; form-action 'none'; frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy:
  same-origin`.
- The HTTP code is written for this purpose on `std::net`, one thread per
  connection. It parses the request line and the headers that it needs.
  A web framework would bring an asynchronous runtime for three routes.

Resources below `/<token>/`:

| Path | Content |
|------|---------|
| `/` | `index.html`, compiled into the program |
| `app.js`, `style.css` | Compiled into the program |
| `api/summary` | `version`, `sources` and `summary` of 9.4, and `total`, the number of items |
| `api/items?filter=EXPR&after=ID&limit=N` | Rows that match, at most `limit` (default 500, at most 2000), after the item `after` |
| `api/item?id=ID` | One item with its tree |

The filter runs in the program. The page has no second implementation of
it.

### 7.2 Page

One page, three files, written by hand: HTML, CSS, JavaScript. No build
step, no framework, no library, no font and no image from the network. The
page works without Internet access.

- **Filter line** at the top. It takes the expressions of 6.2. A filter
  error from the program appears below the line. Buttons add common terms:
  `is:error`, `kind=message`, `dir=up`, `dir=down`.
- **Timeline** on the left: a table with the columns of `list`, and a
  column for the time since the previous row. A click on a row selects it.
  A click on a `conn`, `eid`, `server` or `msg-id` value adds the term to
  the filter. Rows with the flag `error` have a mark in the first column
  and a text label, not only a colour. The table loads 500 rows and loads
  the next 500 when the user scrolls to its end.
- **Detail** on the right: the tree of the selected item, built from
  `details` elements. Each node shows label and value. A node with more than 16
  bytes shows them as hex with an offset column, 8 bytes per line on a
  narrow screen. Links to other items are
  buttons that select the item.
- **Header**: sources, clock, number of items, the facts of `summary`, and
  the warning "decrypted content" when keys are loaded.
- **Keyboard**: arrow keys move the selection, `/` moves to the filter
  line.

Rules for the script:

- It creates text only with `textContent` and `createTextNode`. It never
  uses `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or
  `eval`. A test searches `app.js` for these names.
- It requests only relative URLs.
- It keeps nothing in `localStorage` or in cookies.

Version 1 of the page shows files that are complete at the start. It does
not follow a growing file.

## 8. Threats and privacy

### 8.1 Recording without key log

A recording has the knowledge of a gateway (Section 8.9), stored for an
unlimited time and with exact times.

| Content | Risk |
|---------|------|
| BLE addresses, EIDs, hints, `EID_hs`, times, RSSI | Presence of devices near the gateway. A party that knows an EID sequence, or that gets the key log later, can find a device in an old recording. |
| Server names | Which products or operators are near the gateway |
| Tags of downlinks | Recognition of a device for the covered time (Section 8.9) |
| Complete protected messages | A recorded downlink request can be sent to a device again. Only the target answers (Section 8.9). A recording is a store of such requests. |
| Location in sync requests | Position of the gateway and of its operator, if the operator switched location on |
| Source prefix in a server recording | Network of a gateway |

Measures: the file mode is 0600. The repetition rule for advertisements
reduces the density of the presence data and does not remove it. The
position event of the gateway is not recorded. The documentation states
that a recording is personal data when the devices or the gateway belong
to persons, that it is for test sites, and that the user removes it after
the diagnosis. Version 1 has no function that removes identifiers from a
recording (Section 10).

A recording without key log gives its holder no plaintext. This statement
rests on the protocol. The protocol has no cryptographic review.

### 8.2 Key log

| Threat | Measure |
|--------|---------|
| A product server writes a key log by mistake | Feature and option (3.3, rules 1 and 2), no environment variable, release build fails, check script |
| Another user of the computer reads the key log | Mode 0600, `create_new` |
| The key log leaves the test site with a recording | Separate file, never inside a recording. The sample key logs in this repository come from the simulator, whose keys are derived from a public seed. |
| A holder of a line forges messages | Stated in the file comment, in the warning and in the documentation. Rule 7 of 3.3. |
| A holder of a line follows the device by its EIDs | Same |
| The inspector leaks keys in its output | Rule 6 of 3.3. A test searches every output of the sample runs for the key bytes. |
| Keys stay in the memory of the inspector | Not handled in version 1. The inspector is a short-lived local program. |

A key log of a server exposes all devices that complete a handshake with
this server while it runs. It is for a test server with test devices.

### 8.3 Inspector as a target

| Threat | Measure |
|--------|---------|
| A recording that is made to crash or to fill the memory of the reader | Limits of 2.4 and 5.6, mutation test |
| Bytes of a BLE node that reach the terminal or the page as code | One escape function for all strings (5.6), `textContent` only, content security policy |
| A web page of another origin reads the viewer | Loopback only, token, `Host` check, no CORS header |
| DNS rebinding | `Host` check |
| Another local user reads the viewer | Token in the URL. The URL is visible in the process list of browsers on some systems. The measure is partial. |
| A local process blocks the viewer: 8 connections that send nothing hold all threads for 5 s, and it can open them again | Accepted. The process needs no token. It can stop the display and cannot read it. A larger number of threads only raises the number of connections that it needs. The viewer answers again when the connections end. |
| The viewer loads something from the network | No external URL in the page, content security policy `default-src 'none'` |

### 8.4 Statements about the protocol

The tool reports facts: a message verified under a key of the key log, or
it did not. It does not state that a recording is complete, that a device
is authentic, or that a session is secure.

## 9. Crates, interfaces and work plan

### 9.1 Layout

```
courier-inspector/
  Cargo.toml              workspace, edition 2021, rust-version 1.88, unsafe_code = "forbid"
  docs/design.md
  samples/                recordings and key logs from the simulator
  scripts/check-keylog.sh
  crates/
    courier-capture/      format: records, writer, reader, key log reader and writer
    courier-record/       library: observers that write recordings; program: courier-record
    courier-decode/       decoder: records and keys to items, filter, JSON
    courier-inspect/      program: summary, list, show, follow, view; viewer files
```

Dependencies between the crates:

```
courier-capture   -> serde_json
courier-record    -> courier-capture, courier-core, courier-gateway, courier-server
                     feature sim:    courier-sim, courier-device (default feature)
                     feature live:   courier-demo, courier-net, courier-ble, tokio, reqwest,
                                     rand_core
                     feature keylog: courier-server/keylog, courier-capture/keylog
courier-decode    -> courier-capture, courier-core, courier-security, serde_json
courier-inspect   -> courier-decode, courier-capture, serde_json, getrandom
```

Third-party dependencies and their reasons:

| Crate | Reason |
|-------|--------|
| `serde_json` (without `serde_derive`) | Reader of JSON from untrusted files, and the JSON output. A JSON parser is not written here. |
| `getrandom` | Token of the viewer. It is already in the tree of the core. |
| `tokio` | Only with the feature `live`: the demo loops of the core need it. |
| `reqwest`, `rand_core` | Only with the feature `live`: the types `Certificate` and `OsRng` in the interfaces of the core. |

Not used: an argument parser (the programs have few options), a
hexadecimal crate, a time crate (UTC text from Unix milliseconds needs 20
lines), a web framework, a logging framework in `courier-inspect`.

`courier-decode` pulls `lakers` and `liboscore` into the tree through
`courier-security`. The build needs a C compiler and libclang
(`ARCHITECTURE.md` 4.3).

The root `Cargo.toml` of this repository needs these entries.
`courier-security` requires the first two in every workspace that builds
it:

```toml
[profile.dev.package.lakers-shared]
overflow-checks = false
[profile.release.package.lakers-shared]
overflow-checks = false
[profile.dev.package."*"]
opt-level = 2
```

The first `Cargo.lock` is a copy of the lock file of the core, so that the
shared crates have the same versions. The lock file is committed.

### 9.2 Interface of `courier-capture`

```rust
pub const VERSION: u32 = 1;
pub const MAX_NUMBER: u64 = (1 << 53) - 1;        // largest number in a recording
pub const MAX_LINE: usize = 266_240;
pub const MAX_RECORDS: usize = 2_000_000;
pub const MAX_FILE: u64 = 256 * 1024 * 1024;      // bytes that read_all reads
pub const MAX_BAD_LINES: u32 = 1000;
// Limits of 2.6: MAX_ADV, MAX_FRAME, MAX_BODY, MAX_NAME, MAX_NODE, MAX_MARK
pub const DEFAULT_FILE_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role { Gateway, Server }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock { Unix { start_ms: u64 }, Sim }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub role: Role,
    pub clock: Clock,
    pub node: String,
    pub tool: String,
    pub keylog: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Milliseconds, see `Clock`.
    pub t: u64,
    pub event: Event,
}

/// Bytes with the length before a cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bytes { pub data: Vec<u8>, pub len: usize }
impl Bytes {
    pub fn cut(data: &[u8], max: usize) -> Bytes;
    pub fn is_cut(&self) -> bool;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Adv { addr: [u8; 6], data: Bytes, rssi: Option<i16>, connectable: bool, repeats: u32 },
    Connect { addr: [u8; 6] },
    Connected { addr: [u8; 6], conn: u64, att_mtu: u16 },
    ConnectFailed { addr: [u8; 6] },
    Mtu { conn: u64, att_mtu: u16 },
    Rx { conn: u64, frame: Bytes },
    Tx { conn: u64, frame: Bytes },
    Disconnect { conn: u64 },
    Disconnected { conn: u64 },
    Online { on: bool },
    PrepareOffline { carry_s: u32 },
    Request { id: u64, name: String, request: Request },
    Response { id: u64, result: Result<Response, Failure> },
    Sync { source: String, body: Bytes, status: u16, reply: Option<Bytes>, retry_s: Option<u32> },
    Mark { text: String },
    End { why: EndReason },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Consent,
    Sync { body: Bytes },
    BlobMap { blob: [u8; 16] },
    BlobData { blob: [u8; 16], offset: u32, count: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response { Consent { body: Bytes }, Sync { body: Bytes }, Blob { size: usize } }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure { pub kind: FailureKind, pub retry_s: Option<u32> }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind { Connect, Rejected, TooLarge, Overloaded, Failed, Offline }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason { Closed, Limit }

/// Writes one recording. No function of it panics or blocks longer than one `write` call.
pub struct Writer { /* private */ }
impl Writer {
    /// Creates the file (`create_new`, mode 0600 on Unix) and writes the header.
    pub fn create(path: &Path, header: &Header, limit_bytes: u64) -> io::Result<Writer>;
    /// Appends one record. A failed write closes the writer and is the only error. At the
    /// limit the writer writes `end` and closes. Later calls do nothing.
    pub fn write(&mut self, record: &Record) -> io::Result<()>;
    pub fn is_open(&self) -> bool;
    /// Writes the `end` record with the time of the last record.
    pub fn close(self) -> io::Result<()>;
}

#[derive(Debug)]
pub enum ReadError { Io(io::Error), NoHeader, Version(u64), Damaged }

pub enum Next {
    Record(Record),
    /// A line that is not a valid record. The reader skipped it.
    Bad,
    /// No complete line is available now. `pending` is true if bytes of a cut line wait.
    End { pending: bool },
}

/// Reads one recording from a stream. It can continue after `Next::End` when the file grew.
pub struct Reader<R: BufRead> { /* private */ }
impl<R: BufRead> Reader<R> {
    /// Reads the header line.
    pub fn new(input: R) -> Result<Reader<R>, ReadError>;
    pub fn header(&self) -> &Header;
    pub fn next(&mut self) -> Result<Next, ReadError>;
    /// Line number of the last result, counted from 1.
    pub fn line(&self) -> u64;
}

#[derive(Clone, Debug)]
pub struct Recording {
    pub header: Header,
    /// Records with their line numbers.
    pub records: Vec<(u64, Record)>,
    pub cut: bool,
    pub closed: bool,
    pub truncated: bool,
    pub bad_lines: u32,
}
pub fn read_all(input: impl BufRead) -> Result<Recording, ReadError>;

pub mod hex {
    pub fn encode(bytes: &[u8]) -> String;
    pub fn decode(text: &str) -> Option<Vec<u8>>;
    pub fn decode_array<const N: usize>(text: &str) -> Option<[u8; N]>;
}

pub mod keylog {
    #[derive(Clone, PartialEq, Eq)]           // `Debug` prints only `c_r`
    pub struct Entry {
        pub message_1_hash: [u8; 32],
        pub c_i: Vec<u8>,
        pub c_r: Vec<u8>,
        pub kid_i: Vec<u8>,
        pub keys: [u8; 56],
    }
    pub struct KeyLog { pub entries: Vec<Entry>, pub bad_lines: u32, pub truncated: bool }
    /// At most 65536 entries and 1024 bytes per line.
    pub fn read(input: impl BufRead) -> io::Result<KeyLog>;

    #[cfg(feature = "keylog")]
    pub struct KeyLogWriter { /* private */ }
    #[cfg(feature = "keylog")]
    impl KeyLogWriter {
        /// Creates the file (`create_new`, mode 0600) and writes the comment lines.
        pub fn create(path: &Path) -> io::Result<KeyLogWriter>;
        pub fn write(&mut self, entry: &Entry) -> io::Result<()>;
    }
}
```

### 9.3 Interface of `courier-record`

```rust
/// Where the time of a record comes from.
#[derive(Clone, Copy, Debug)]
pub enum TimeBase {
    /// Monotonic clock of this process, 0 at the creation of the recorder. For `Clock::Unix`.
    Process,
    /// The time value of the machine minus this number of milliseconds. For `Clock::Sim`.
    Machine { minus_ms: u64 },
}

/// A recording that several observers can share.
#[derive(Clone)]
pub struct Recorder { /* Arc<Mutex<..>> */ }
impl Recorder {
    pub fn new(writer: courier_capture::Writer, time: TimeBase) -> Recorder;
    /// Creates the file of a node that runs in real time.
    pub fn create(path: &Path, role: Role, node: &str, keylog: bool, limit_bytes: u64)
        -> io::Result<Recorder>;
    pub fn mark(&self, machine_now: courier_core::Instant, text: &str);
    pub fn close(&self, machine_now: courier_core::Instant);
}

/// Implements `courier_gateway::Tap`. Holds the table of repeated advertisements.
pub struct GatewayTap { /* private */ }
impl GatewayTap { pub fn new(recorder: Recorder) -> GatewayTap; }

/// Implements `courier_server::Tap`.
pub struct ServerTap { /* private */ }
impl ServerTap {
    pub fn new(recorder: Recorder) -> ServerTap;
    #[cfg(feature = "keylog")]
    pub fn with_key_log(self, log: courier_capture::keylog::KeyLogWriter) -> ServerTap;
}
```

Program:

```
courier-record sim SCENARIO --out DIR [--seed N] [--keylog]
courier-record server  --record FILE [--node NAME] [--limit-mb N] [--keylog FILE]
                       [--dir DIR] [--listen ADDR]
courier-record gateway --record FILE [--node NAME] [--limit-mb N]
                       [the options of the core program courier-gateway]
```

`sim` needs the feature `sim`. It writes one file per gateway and server
into `DIR`, and `keys.txt` with `--keylog`. `server` and `gateway` need the
feature `live`. They are the demo programs of the core with an observer.
Their `main` functions repeat about 170 lines of `courier-demo`, because
the core cannot depend on this repository.

Scenarios of `sim`, each with a fixed default seed. A scenario fails if it
does not reach its end, which can happen with another seed.

| Name | Content | Question that it shows |
|------|---------|------------------------|
| `first-contact` | First handshake and one uplink through an online gateway | Baseline |
| `offline-gateway` | Uplink through an offline gateway that syncs 4 h later | Why is a message late? |
| `downlink` | Request of the server with `wake`, response of the device | What does the server answer? |
| `no-consent` | The device names a host that fails the consent check. The link is slow, so the refusal arrives during the first uplink and the gateway answers with NACK reason 2. | Why does my device not connect? |
| `lossy-link` | Frame loss and failed connections | Incomplete messages, repeated offers |
| `two-gateways` | The same uplink through two gateways | Links by `msg-id` |
| `key-update` | Key update after 30 days | Two context sets in one key log |

### 9.4 JSON shape of the decoder

This shape is the interface between the decoder, the commands and the
viewer. Keys are always present. A value that does not apply is `null`.

```json
{
  "format": "courier-inspect",
  "version": 1,
  "sources": [
    { "index": 0, "name": "gw.courier.jsonl", "role": "gateway", "node": "gw-0",
      "clock": "sim", "start_ms": null, "records": 412, "closed": true, "cut": false,
      "truncated": false, "bad_lines": 0, "keylog": false }
  ],
  "summary": {
    "t_first_ms": 1000000, "t_last_ms": 8200410,
    "keys": 1,
    "servers": [ { "name": "iot.example.com", "consent": "ok", "syncs": 6, "failed": 0 } ],
    "devices_with_keys": [ { "kid_i": "0102030405060708", "eids": 3, "addresses": 3 } ],
    "eids_without_keys": 0,
    "connections": 4, "failed_attempts": 1,
    "messages": { "up": 9, "down": 5, "decrypted": 12, "nokey": 0, "plain": 2 },
    "problems": [ 231, 305 ]
  },
  "items": [ ]
}
```

One item:

```json
{
  "id": 31,
  "src": 0,
  "line": 33,
  "t_ms": 1000402,
  "kind": "message",
  "dir": "up",
  "conn": 1,
  "eid": "5d0c41a09e77b312",
  "server": "iot.example.com",
  "device": "0102030405060708",
  "msg_id": "7c1f0be2a9d04455",
  "len": 80,
  "flags": ["decrypted"],
  "summary": "combined request, C_R 9a41c07e; ctl-up n 5, limit 1152",
  "links": [ { "id": 40, "rel": "response" }, { "id": 33, "rel": "same-bytes" } ],
  "tree": {
    "label": "message", "value": "80 bytes", "hex": null,
    "children": [
      { "label": "outer CoAP", "value": null, "hex": null, "children": [
        { "label": "code", "value": "0.02 POST", "hex": "02", "children": [] }
      ] }
    ]
  }
}
```

| Key | Type | Content |
|-----|------|---------|
| `id` | uint | Position in the merged timeline, from 0 |
| `src`, `line` | uint | Source file and line of the record. A `message` has the line of its last segment. |
| `t_ms` | uint | Unix milliseconds for `unix` files, simulated milliseconds for `sim` files |
| `kind` | string | `adv`, `connect`, `connected`, `connect-failed`, `mtu`, `frame`, `message`, `disconnect`, `disconnected`, `online`, `prepare-offline`, `request`, `response`, `sync`, `mark`, `end`, `note` |
| `dir` | string or null | `up` from the device, `down` to the device |
| `conn` | uint or null | Connection handle of the source |
| `eid`, `msg_id`, `device` | hex string or null | |
| `server` | string or null | |
| `len` | uint or null | Bytes of the frame, message or body |
| `flags` | array of strings | `error`, `decrypted`, `nokey`, `plain`, `incomplete`, `redacted`, `cut` |
| `summary` | string | One line, at most 200 characters, escaped (5.6) |
| `links` | array | `rel` is `request`, `response`, `same-bytes`, `segment`, `message`, `handshake` |
| `tree` | node | `label` string, `value` string or null, `hex` string or null, `children` array of nodes. At most 6 levels and 2000 nodes per item. |

A `note` is an item that the decoder adds, for example "the file ends
without an end record". A row of `api/items` and of `list --json` is an
item without `tree`. `api/items` answers:

```json
{ "total": 1289, "matched": 44, "rows": [ ], "next": 531, "error": null }
```

`next` is the `after` value of the next request, or `null` at the end.
`error` is the text of a filter error. `rows` is then empty.

### 9.5 Interface of `courier-decode`

```rust
pub struct Input { pub name: String, pub recording: courier_capture::Recording }

#[derive(Default)]
pub struct Options { pub keys: Vec<courier_capture::keylog::Entry> }

pub struct Decoded { pub sources: Vec<Source>, pub summary: Summary, pub items: Vec<Item> }
// `Source`, `Summary`, `Link` and `Dir` have the fields of 9.4, all public.

/// Decodes complete recordings. Fails only if the clocks of the inputs differ.
pub fn decode(inputs: Vec<Input>, options: Options) -> Result<Decoded, DecodeError>;

/// Decoder of one growing file, for `follow`.
pub struct Stream { /* private */ }
impl Stream {
    pub fn new(name: &str, header: &courier_capture::Header) -> Stream;
    pub fn add_keys(&mut self, keys: Vec<courier_capture::keylog::Entry>);
    /// Items of this record: the record itself and, for a last segment, the message.
    pub fn push(&mut self, line: u64, record: courier_capture::Record) -> Vec<Item>;
}

pub struct Item { /* fields of 9.4, all public */ }
pub struct Node { pub label: String, pub value: Option<String>, pub hex: Option<String>,
                  pub children: Vec<Node> }
impl Item {
    pub fn to_json(&self, with_tree: bool) -> serde_json::Value;
    /// The columns of `list`.
    pub fn row(&self, t0_ms: u64) -> String;
}
impl Decoded {
    pub fn to_json(&self) -> serde_json::Value;
    pub fn summary_text(&self) -> String;
}

pub struct Filter { /* private */ }
impl core::str::FromStr for Filter { type Err = String; /* ... */ }
impl Filter { pub fn matches(&self, item: &Item, t0_ms: u64) -> bool; }

/// Checks a JSON value against the shape of 9.4. The tests of the decoder and of the viewer
/// use it.
pub fn check_shape(value: &serde_json::Value) -> Result<(), String>;
```

Interface of the viewer module in `courier-inspect`:

```rust
// crates/courier-inspect/src/view.rs, with viewer/index.html, viewer/app.js, viewer/style.css
pub fn serve(decoded: courier_decode::Decoded, port: u16) -> std::io::Result<()>;
```

### 9.6 Work plan

Order: A1, then A2, B and C at the same time.

**A1: format crate and skeleton.** It unblocks B and C. State: done.

- `courier-capture` complete, with unit tests.
- Workspace, the four crates, `courier-decode` with the types of 9.5 and a
  `decode` that gives one item per record with `kind`, `t_ms`, `conn` and a
  summary that is the kind. `courier-inspect` with argument handling and
  the call of `view::serve`.
- `samples/hand/minimal.courier.jsonl`, written by hand from 2.3, and
  `samples/hand/items.json` in the shape of 9.4.

Acceptance:

1. A round trip test writes every `Event` variant and reads the same
   values.
2. Tests of the reader: cut last line, line of 300000 bytes, 1001 bad
   lines, unknown kind, unknown field, wrong version, empty file, a file
   of random bytes. None panics. The flags have the values of 2.4.
3. A test creates a recording and a key log and reads their mode: 0600. A
   second `create` on the same path fails.
4. `cargo tree -p courier-capture -e normal` shows `serde_json` and its
   dependencies, and no crate of the core.
5. `check_shape` accepts `samples/hand/items.json`.

**A2: hooks, observers, samples.** State: done.

- The changes of Section 4 on the branch `inspector-hooks` of the core.
- `courier-record` with `sim`, `server`, `gateway`, and
  `scripts/check-keylog.sh`.
- `samples/sim/<scenario>/` for the seven scenarios, with `keys.txt`, and
  `samples/sim-no-keylog/first-contact/` from a build without the feature.
  `scripts/make-samples.sh` writes them, and compares them with `--check`.
- `samples/damaged/`: a sample with a cut end, and one with a bad line in
  the middle.

Acceptance:

1. In the core: `cargo test --workspace` and `cargo clippy --workspace
   --all-targets -- -D warnings` pass as before. `cargo clippy -p
   courier-server --features keylog -- -D warnings` passes. `cargo tree -p
   courier-gateway -e normal` has no `courier-security`, `lakers` or
   `liboscore`. `git diff --stat` of the branch against its base shows
   only the files of Section 4.
2. A test in the core shows that the gateway observer sees each event
   before its actions, and that the server observer sees a reply for each
   kind of `SyncReply`.
3. `courier-record sim first-contact --out D --keylog` gives the same
   bytes in two runs with the same seed. A test compares a new run with
   the committed samples.
4. Each sample has a header, an `end` record and no bad line. The
   scenario `first-contact` has at least: one `adv`, one `connected`, an
   `rx` with entry 254, a `req` and a `res` of the kind `sync`, and one
   line in `keys.txt`.
5. `scripts/check-keylog.sh` passes: no `keylog` in default features, the
   release build with the feature fails, the core programs have no
   `keylog`.
6. Without `--keylog` no key file exists and the header has
   `keylog: false`. With the feature off, `--keylog` is an unknown option.
7. A test with the feature `live` runs server, gateway and virtual device
   in one process on the loopback interface, as
   `courier-demo/tests/end_to_end.rs` does. It records both sides, and
   the files pass the reader without a bad line.
8. A test opens every protected uplink in server recordings with the key
   log and finds the payloads that the device sent.

**B: decoder and commands.** State: done. Needs A1. Uses the samples of
A2 when they exist, and `samples/hand` before.

- Layers 1 to 12 of Section 5, links, decryption, redaction, filter,
  `summary`, `list`, `show`, `follow`.

Acceptance:

1. Without keys, `first-contact` gives: an `info` item with the server
   name, `message_1` with 63 bytes, `message_2` with 56 bytes, a combined
   request, and no item with the flag `decrypted`.
2. With keys, the same sample gives a decrypted `ctl-up` in the combined
   request and the payload of the uplink as the simulator sent it. Every
   protected message whose request is in the recording has the flag
   `decrypted`.
3. With the key log of another scenario, every protected message has the
   flag `nokey` and no plaintext.
4. `offline-gateway`: the uplink item of the BLE session and the uplink in
   the later sync request are linked, and the times differ by the offline
   time.
5. `no-consent`: `summary` lists the failed consent request and the NACK
   with reason 2 as problems.
6. `two-gateways`: one `msg-id` links items of two source files.
7. Mutation test of 5.6 over all samples: no panic in 10000 changed
   inputs.
8. A test runs `summary`, `list`, `show` and `list --json` with keys over
   all samples and searches the output for every 16-byte window of every
   key of the key logs. No match.
9. `list --json` passes `check_shape` for every sample.
10. `follow` on a file that a test writes in steps prints each item once
    and handles a half-written last line.

**C: viewer.** State: done. Needs A1. Works against
`samples/hand/items.json` until B delivers.

- `view.rs` and the three files of the page.

Acceptance:

1. Tests with a TCP client against `serve`: a request without the token
   gets 404, with a foreign `Host` 421, with a foreign `Origin` 403, POST
   405, a header block of 9 KiB closes the connection, a client that
   sends nothing is closed after 5 s. Every response has the headers of
   7.1.
2. The listener address is `127.0.0.1`. A test reads it from the socket.
3. `app.js` does not contain the names that 7.2 forbids. The three files
   contain no `http:` or `https:` URL.
4. An item whose summary and tree labels contain `<script>`, quotes and a
   terminal escape sequence appears as text in the page. The check is
   made by hand in a browser and recorded in the commit message, because
   the repository has no browser test.
5. `api/items` with `filter`, `after` and `limit` gives the rows that
   `list --json` gives for the same filter.
6. The page shows `first-contact` with keys: timeline, filter by a click
   on a connection, detail tree of the combined request.

### 9.7 Tests that version 1 does not have

- No test with a radio, a real device or a second computer.
- No test with Linux or Windows, with Firefox or Safari.
- No sample has a firmware message or a claim code. Tests of the decoder
  make them.
- No browser automation. Acceptance C4 and C6 are manual.
- No long fuzzing run. The mutation test is short.
- No measurement of the cost of a recording on a small gateway computer.

## 10. Left out of version 1

| Item | Reason |
|------|--------|
| Key log of a device or of a simulated device | It needs a key export in `courier-device`, the crate that firmware uses. The server key log covers the same context sets. The key log format has room for it: the label says nothing about the writer. |
| Option `--record` in the core programs `courier-gateway` and `courier-server` | The core would need the format crate. `courier-record` has its own programs. A decision of the owner can move the format crate into the core later. |
| Recording on a phone gateway | No phone gateway exists in the core. |
| pcapng export and Wireshark dissector | 2.7 |
| Decryption of `message_2` and `message_3` | It needs EDHOC keys in the key log and decoder code on `lakers` internals. |
| Decryption of a response without its request | 5.4. A later version can try the indexes of the window. |
| Local claim messages (entry 255) | The core has no claim tool. |
| Content of the SUIT envelope, generic CBOR view of application payloads | Version 1 decodes the resources of the specification. Other payloads are hex and text. |
| Ranging profile (Appendix C), blob hints, block-wise transfer | Optional or not implemented in the core |
| Reasons of the server for a rejected uplink | It needs more observer calls inside the server. |
| Consent and blob requests in the server recording | They do not pass `Server::sync`. The gateway recording has them. |
| Live view in the browser, `follow` of several files | The viewer shows complete files. |
| Removal of identifiers from a recording for sharing | Needs a design of its own: equal bytes link messages. |
| Compression and rotation of recordings | The size limit stops a recording. |
| Correction of clock differences between computers | 2.5 |
| Windows: key log writer, file modes | `cfg(unix)` only |
| Graphical sequence diagram | The timeline table has a direction column. |
