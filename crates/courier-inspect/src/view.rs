//! Local viewer. Section 7 of the design describes it. Not implemented yet.

use std::io;

/// Serves the decoded recordings on `127.0.0.1` until the program ends.
pub fn serve(_decoded: courier_decode::Decoded, _port: u16) -> io::Result<()> {
    let text = "the viewer is not implemented yet";
    Err(io::Error::new(io::ErrorKind::Unsupported, text))
}
