use std::error::Error;

const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

pub fn base36_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }

    // Count leading zeros
    let mut zeros = 0;
    for b in data {
        if *b == 0 {
            zeros += 1;
        } else {
            break;
        }
    }

    // Copy data because we'll modify it
    let mut input = data.to_vec();
    let mut encoded = Vec::new();

    while !input.is_empty() && input.iter().any(|&b| b != 0) {
        let mut remainder = 0u32;
        let mut new_input = Vec::with_capacity(input.len());

        for byte in input {
            let acc = (remainder << 8) | byte as u32;
            let div = acc / 36;
            remainder = acc % 36;

            if !new_input.is_empty() || div != 0 {
                new_input.push(div as u8);
            }
        }

        encoded.push(ALPHABET[remainder as usize]);
        input = new_input;
    }

    // Add leading zeros as '0'
    for _ in 0..zeros {
        encoded.push(ALPHABET[0]);
    }

    encoded.reverse();
    String::from_utf8(encoded).unwrap()
}

pub fn base36_decode(s: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if s.is_empty() {
        return Ok(Vec::new());
    }

    let mut zeros = 0;
    for c in s.bytes() {
        if c == b'0' {
            zeros += 1;
        } else {
            break;
        }
    }

    let mut input: Vec<u16> = s
        .bytes()
        .map(|c| {
            match c {
                b'0'..=b'9' => (c - b'0') as u16,
                b'a'..=b'z' => (c - b'a' + 10) as u16,
                b'A'..=b'Z' => (c - b'A' + 10) as u16,
                _ => 9999, // invalid marker
            }
        })
        .collect();

    if input.contains(&9999) {
        return Err("Invalid base36 character".into());
    }

    let mut decoded = Vec::new();

    while input.iter().any(|&x| x != 0) {
        let mut remainder: u32 = 0;
        let mut new_input: Vec<u16> = Vec::with_capacity(input.len());

        for digit in input {
            let acc = remainder * 36 + digit as u32;
            let div = acc / 256;
            remainder = acc % 256;

            if !new_input.is_empty() || div != 0 {
                new_input.push(div as u16);
            }
        }

        decoded.push(remainder as u8);
        input = new_input;
    }

    decoded.extend(std::iter::repeat_n(0, zeros));

    decoded.reverse();
    Ok(decoded)
}
