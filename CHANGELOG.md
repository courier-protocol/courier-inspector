# Changelog

The version is the value `version` in `Cargo.toml`. Below 1.0 each version can change
the format of the recordings and the commands.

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
