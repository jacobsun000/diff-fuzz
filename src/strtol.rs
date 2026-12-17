//! The strtol-v1 generator, protocol check and mutator used by fuzz-strtol.
use crate::rng::Rng;
use std::error::Error;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Boundary payloads crossed with every legal base before random generation.
pub const BOUNDARIES: &[&[u8]] = &[
    b"",
    b" ",
    b"+",
    b"-",
    b"0",
    b"0x",
    b"0x2a!",
    b"077",
    b"0b10",
    b" -17tail",
    b"9223372036854775806",
    b"9223372036854775807",
    b"9223372036854775808",
    b"-9223372036854775808",
    b"-9223372036854775809",
    b"999999999999999999999999999999",
    b"\t\n\r\x0b\x0c+42z",
    b"\xff42",
];

pub fn generate(rng: &mut Rng, index: usize, max_len: usize) -> Vec<u8> {
    let boundaries = BOUNDARIES;
    let bases: Vec<usize> = std::iter::once(0).chain(2..=36).collect();
    let (base, mut bytes) = if index < boundaries.len() * bases.len() {
        (
            bases[index / boundaries.len()],
            boundaries[index % boundaries.len()].to_vec(),
        )
    } else {
        let base = bases[rng.pick(bases.len())];
        let length = rng.pick(max_len + 1);
        let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ +-\t\n\r";
        let mode = rng.pick(3);
        let mut bytes = Vec::with_capacity(length);
        for _ in 0..length {
            bytes.push(match mode {
                0 => (rng.pick(255) + 1) as u8,
                1 => b'0' + rng.pick(10) as u8,
                _ => alphabet[rng.pick(alphabet.len())],
            });
        }
        (base, bytes)
    };
    bytes.truncate(max_len);
    let mut input = format!("{base}\n").into_bytes();
    input.extend(bytes);
    input
}
pub fn payload_offset(input: &[u8]) -> Result<usize> {
    let end = input
        .iter()
        .position(|b| *b == b'\n')
        .ok_or("Missing base line")?;
    if !(1..=2).contains(&end)
        || !input[..end].iter().all(u8::is_ascii_digit)
        || input[end + 1..].contains(&0)
    {
        return Err("Invalid input protocol".into());
    }
    let base: u8 = std::str::from_utf8(&input[..end])?.parse()?;
    if base == 1 || base > 36 {
        return Err("Invalid base".into());
    }
    Ok(end + 1)
}
pub fn mutate(rng: &mut Rng, parent: &[u8], max_len: usize) -> Vec<u8> {
    let offset = payload_offset(parent).expect("validated corpus");
    let mut prefix = parent[..offset].to_vec();
    let mut bytes = parent[offset..].to_vec();
    for _ in 0..1 + rng.pick(4) {
        match rng.pick(6) {
            0 => {
                let n = rng.pick(36);
                let base = if n == 0 { 0 } else { n + 1 };
                prefix = format!("{base}\n").into_bytes();
            }
            1 if !bytes.is_empty() => {
                let i = rng.pick(bytes.len());
                bytes.remove(i);
            }
            2 if bytes.len() < max_len => {
                let i = rng.pick(bytes.len() + 1);
                bytes.insert(i, (rng.pick(255) + 1) as u8);
            }
            3 if !bytes.is_empty() => {
                let i = rng.pick(bytes.len());
                bytes[i] = (rng.pick(255) + 1) as u8;
            }
            4 => {
                let tokens: &[&[u8]] = &[
                    b"0x",
                    b"0",
                    b"+",
                    b"-",
                    b" ",
                    b"9223372036854775808",
                    b"18446744073709551616",
                    b"abcdefghijklmnopqrstuvwxyz",
                    b"999999999999999999999999999999",
                ];
                let token = tokens[rng.pick(tokens.len())];
                let i = rng.pick(bytes.len() + 1);
                bytes.splice(i..i, token.iter().copied());
            }
            _ if !bytes.is_empty() && bytes.len() < max_len => {
                let i = rng.pick(bytes.len());
                let byte = bytes[i];
                let n = 1 + rng.pick(32);
                bytes.splice(i..i, std::iter::repeat_n(byte, n));
            }
            _ => {}
        }
        bytes.truncate(max_len);
    }
    prefix.extend(bytes);
    prefix
}
