# Changelog

The version is the value `version` in `Cargo.toml`. Below 1.0 each version can change
the format of the recordings and the commands.

## 0.2.0

Alpha software. The program uses the core of version 0.2.0. The format of the recordings
and the commands are the same as in 0.1.0. `courier-inspect` reads recordings of 0.1.0.

Changed:

- `courier-record server` continues after a panic in the server. It loads the state of the
  server from its store again. Before, the program ended.

Known limits: the limits of 0.1.0 still apply.

## 0.1.0

First release. Alpha software.

Content:

- `courier-record` writes recordings from the simulator, a test gateway or a test
  server.
- `courier-inspect` shows recordings in the terminal and in a local viewer.
- Sample recordings with the key logs of the simulator

Known limits:

- No test used a radio, a real device or a second computer.
- The programs of the release cannot write a key log. Only a test build can do this.
