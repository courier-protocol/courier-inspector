//! Hexadecimal text.

/// Lowercase digits.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 * bytes.len());
    push(&mut out, bytes);
    out
}

pub(crate) fn push(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
}

/// Reads digits of both cases. `None` for an odd length or another character.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| char::from(c).to_digit(16);
    let (pairs, []) = text.as_bytes().as_chunks() else {
        return None;
    };
    pairs
        .iter()
        .map(|[a, b]| Some((digit(*a)? << 4 | digit(*b)?) as u8))
        .collect()
}

/// Reads exactly `N` bytes.
pub fn decode_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    decode(text)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejections() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&all)), Some(all));
        assert_eq!(encode(&[0x0a, 0xf0]), "0af0");
        assert_eq!(decode("0AF0"), Some(vec![0x0a, 0xf0]));
        assert_eq!(decode(""), Some(vec![]));
        for bad in ["0", "0g", "é", "+1", " 1", "0x"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
        assert_eq!(decode_array("0102"), Some([1, 2]));
        assert_eq!(decode_array::<2>("010203"), None);
    }
}
