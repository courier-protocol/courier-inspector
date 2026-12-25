# Samples

| Directory | Content |
|-----------|---------|
| `sim/<scenario>/` | One recording per simulated gateway and server, and the key log `keys.txt` |
| `sim-no-keylog/first-contact/` | The same run as `sim/first-contact`, from a build without the feature `keylog` |
| `damaged/` | `sim/first-contact/gw-0` with a cut end, and with a damaged line |
| `hand/` | Written by hand: a small recording, and items in the JSON shape of the decoder |

`scripts/make-samples.sh` writes all directories except `hand`. The same source gives the same
files. `scripts/make-samples.sh --check` compares.

The keys in `keys.txt` come from the simulator, which derives them from a public seed. They
protect nothing. Do not add a recording or a key log of a real device to this directory.
