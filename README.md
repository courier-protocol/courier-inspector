<p align="center">
  <img src=".github/assets/banner.png" alt="Courier Inspector" width="100%">
</p>

<p align="center">
  <a href="docs/recording.md">Record</a>
  · <a href="docs/key-log.md">Decrypt</a>
  · <a href="docs/live-run.md">Live run</a>
  · <a href="docs/design.md">Design</a>
  · <a href="https://github.com/courier-protocol/courier">Protocol</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-Apache--2.0-00747a" alt="License: Apache-2.0">
  <img src="https://img.shields.io/badge/status-alpha-b83219" alt="Status: alpha">
  <img src="https://img.shields.io/badge/Rust-1.89%2B-1f3148" alt="Rust 1.89 or later">
</p>

Courier Inspector records what a Courier gateway or server sends and receives. It
shows the recording in the terminal and in a local viewer. Use it to find faults
in Courier devices, gateways and servers, as you use Wireshark for IP networks.

```
    ID      TIME  SRC CONN DIR   KIND              LEN  SUMMARY
    22     0.367    0    1 up    message            78  combined request, C_R f693e57b; ctl-up n 16
    32     0.476    0    1 up    message            52  ctl-up n 16
    35     0.488    0    1 up    message            43  0.02 POST /m, 16 bytes "temperature 21.5"
```

> [!WARNING]
> This tool is alpha software. A key log contains secret keys. Record a key log
> only with test devices.

## Programs

| Program | Function |
|---------|----------|
| `courier-record` | Writes recordings from the simulator, a test gateway or a test server |
| `courier-inspect` | Shows recordings in the terminal and in a local viewer |

A gateway has no keys. A recording without a key log shows discovery, routing,
sizes and times. The content of protected messages stays encrypted.

## Quick start

The [releases](https://github.com/courier-protocol/courier-inspector/releases) contain
the two programs and the samples for Linux and macOS. With them you need no build:
use `./courier-inspect` in place of `cargo run -p courier-inspect --`. The programs of
a release cannot write a key log.

You need Rust 1.89 or later, a C compiler and libclang. On Linux, the feature
`live` also needs `libdbus-1-dev` and `pkg-config`.

1. Get the code. The script puts the protocol core beside this repository.

   ```
   git clone https://github.com/courier-protocol/courier-inspector
   cd courier-inspector
   scripts/get-courier.sh
   ```

2. Show a sample recording with its key log.

   ```
   cargo run -p courier-inspect -- list samples/sim/first-contact/*.courier.jsonl \
       --keys samples/sim/first-contact/keys.txt
   ```

3. Open the viewer.

   ```
   cargo run -p courier-inspect -- view samples/sim/first-contact/*.courier.jsonl \
       --keys samples/sim/first-contact/keys.txt
   ```

4. Open the address that the program prints in a browser on the same computer.

The program gives a warning because other users can read the key log. This is
correct for the samples. Their keys come from a public seed and protect no data.

To record your own gateway and server, do the procedure in
[Live run](docs/live-run.md).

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
- On Linux only the automatic tests ran. Windows is not tested.
- The key log writer exists only on Unix.
- The decoder has no limit for its run time. A crafted recording can use much time and memory.
- A local process without the token can block the viewer. It cannot read it.

## Documentation

| Document | Content |
|----------|---------|
| [Recording](docs/recording.md) | How to record and read |
| [Live run](docs/live-run.md) | A gateway and a test server on one computer |
| [Key log](docs/key-log.md) | How to decrypt, and the risks |
| [Design](docs/design.md) | Formats, design and threats |
| [Samples](samples/README.md) | The sample recordings |
| [Changelog](CHANGELOG.md) | Changes of each version |
| [Release](RELEASING.md) | Procedure of a release |

## Contribute

Read the [contribution guide](CONTRIBUTING.md) before you
open a pull request. To report a vulnerability, follow the
[security policy](https://github.com/courier-protocol/.github/blob/main/SECURITY.md). Do not open a public issue
for a vulnerability.

## License

This repository has the license [Apache-2.0](LICENSE).
