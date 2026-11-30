//! Hex encoding for local key and signature files. No allocation beyond the output.

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum HexError {
    #[error("hex value is empty or has an odd length")]
    Length,
    #[error("hex value contains a non-hex character")]
    Alphabet,
    #[error("hex value must be {expected} bytes")]
    Width { expected: usize },
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex(text: &str) -> Result<Vec<u8>, HexError> {
    let text = text.trim();
    if text.is_empty() || text.len() % 2 != 0 {
        return Err(HexError::Length);
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_nibble(bytes[index])?;
        let low = hex_nibble(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Ok(out)
}

pub fn decode_hex_array<const N: usize>(text: &str) -> Result<[u8; N], HexError> {
    let bytes = decode_hex(text)?;
    let array: [u8; N] = bytes
        .try_into()
        .map_err(|_| HexError::Width { expected: N })?;
    Ok(array)
}

fn hex_nibble(byte: u8) -> Result<u8, HexError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(HexError::Alphabet),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_odd_lengths() {
        assert_eq!(encode_hex(&[0x0a, 0xff]), "0aff");
        assert_eq!(decode_hex("0AFF").unwrap(), vec![0x0a, 0xff]);
        assert_eq!(decode_hex("abc"), Err(HexError::Length));
        assert_eq!(decode_hex("zz"), Err(HexError::Alphabet));
        assert_eq!(decode_hex_array::<2>("0aff").unwrap(), [0x0a, 0xff]);
    }
}
