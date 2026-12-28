//! The little DER that is needed to read keys and to wrap certificates.

pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

#[derive(Clone, Copy, Debug)]
pub struct Item<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    /// With tag and length
    pub raw: &'a [u8],
}

/// The first item and what follows it
pub fn read(data: &[u8]) -> Option<(Item<'_>, &[u8])> {
    let (&tag, &first) = (data.first()?, data.get(1)?);
    let (length, start) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        (data.get(2..2 + n)?.iter().fold(0usize, |l, b| l << 8 | *b as usize), 2 + n)
    };
    let end = start.checked_add(length)?;
    Some((Item { tag, value: data.get(start..end)?, raw: &data[..end] }, &data[end..]))
}

pub fn items(mut data: &[u8]) -> Option<Vec<Item<'_>>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (item, rest) = read(data)?;
        out.push(item);
        data = rest;
    }
    Some(out)
}

pub fn write(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = vec![tag];
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes: Vec<u8> = length.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    parts.iter().for_each(|p| out.extend_from_slice(p));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_it_writes() {
        for length in [0, 127, 128, 70_000] {
            let raw = write(OCTET_STRING, &[&vec![7; length]]);
            let (item, rest) = read(&raw).unwrap();
            assert!(item.tag == OCTET_STRING && item.value.len() == length && item.raw == raw && rest.is_empty());
        }
        assert!(read(&[0x30, 0x05, 0x00]).is_none(), "longer than the data");
        assert!(read(&[0x30, 0xff, 0xff, 0xff, 0xff, 0xff]).is_none());
    }
}
