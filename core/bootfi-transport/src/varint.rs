//! QUIC variable-length integers, also used by the HTTP Capsule Protocol.
pub(crate) fn take(input: &mut &[u8]) -> Option<u64> {
    let head = *input.first()?;
    let len = 1 << (head >> 6);
    let (encoded, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(
        encoded[1..]
            .iter()
            .fold(u64::from(head & 63), |acc, b| (acc << 8) | u64::from(*b)),
    )
}

pub(crate) fn put(out: &mut Vec<u8>, value: u32) {
    match value {
        0..=63 => out.push(value as u8),
        64..=16383 => out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        16384..=0x3fff_ffff => out.extend_from_slice(&(value | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(u64::from(value) | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

#[test]
fn lengths_and_truncation() {
    for n in [0, 1, 63, 64, 16383, 16384, u32::MAX] {
        let mut wire = Vec::new();
        put(&mut wire, n);
        assert_eq!(take(&mut &wire[..wire.len() - 1]), None);
        assert_eq!(take(&mut wire.as_slice()), Some(u64::from(n)));
    }
}
