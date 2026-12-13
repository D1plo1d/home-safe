//! Framing: payload bytes to symbols and back.
//!
//! ```text
//! on air:  lead-in | sync x4 | header | body
//! header:  RS(8,2) over the payload length (u16, little endian)
//! body:    payload || CRC-16, split into blocks of at most 128 bytes,
//!          each block followed by its Reed-Solomon parity
//! ```
//!
//! Two bytes map to one symbol: each sub-band carries one nibble.

use alloc::vec::Vec;

use reed_solomon::{Decoder, Encoder};

use crate::Error;
use crate::profile::{LEAD_IN, SUB_BANDS, SYNC, Symbol};

/// Largest payload a single frame can carry.
pub const MAX_PAYLOAD_LEN: usize = 512;

const HEADER_DATA_LEN: usize = 2;
const HEADER_ECC_LEN: usize = 6;
pub(crate) const HEADER_LEN: usize = HEADER_DATA_LEN + HEADER_ECC_LEN;
const CRC_LEN: usize = 2;
const MAX_BLOCK_DATA_LEN: usize = 128;
const BYTES_PER_SYMBOL: usize = SUB_BANDS / 2;

/// Symbols before the header: lead-in and sync word.
pub(crate) const PREAMBLE_SYMBOLS: usize = 1 + SYNC.len();
/// Symbols carrying the header.
pub(crate) const HEADER_SYMBOLS: usize = HEADER_LEN / BYTES_PER_SYMBOL;

/// Parity bytes for a block of `data_len` bytes: about 25%, at least 8.
/// Corrects up to half that many corrupted bytes.
fn ecc_len(data_len: usize) -> usize {
    (2 * data_len.div_ceil(8)).max(8)
}

/// Sizes of the data blocks for a payload, as evenly as possible.
fn block_sizes(payload_len: usize) -> impl Iterator<Item = usize> {
    let total = payload_len + CRC_LEN;
    let blocks = total.div_ceil(MAX_BLOCK_DATA_LEN);
    let (base, extra) = (total / blocks, total % blocks);
    (0..blocks).map(move |i| base + usize::from(i < extra))
}

/// Number of body bytes on air for a payload of `payload_len` bytes.
pub(crate) fn body_len(payload_len: usize) -> usize {
    block_sizes(payload_len).map(|k| k + ecc_len(k)).sum()
}

/// Number of symbols carrying the body.
pub(crate) fn body_symbols(payload_len: usize) -> usize {
    body_len(payload_len).div_ceil(BYTES_PER_SYMBOL)
}

/// CRC-16/CCITT-FALSE.
fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn check_len(payload_len: usize) -> Result<(), Error> {
    if payload_len == 0 || payload_len > MAX_PAYLOAD_LEN {
        return Err(Error::PayloadLength);
    }
    Ok(())
}

fn bytes_to_symbols(bytes: &[u8], out: &mut Vec<Symbol>) {
    for pair in bytes.chunks(BYTES_PER_SYMBOL) {
        let a = pair[0];
        let b = pair.get(1).copied().unwrap_or(0);
        out.push([a & 0x0f, a >> 4, b & 0x0f, b >> 4]);
    }
}

/// Inverse of [`bytes_to_symbols`] for a single symbol.
pub(crate) fn symbol_to_bytes(symbol: Symbol) -> [u8; BYTES_PER_SYMBOL] {
    [symbol[0] | (symbol[1] << 4), symbol[2] | (symbol[3] << 4)]
}

/// Builds the complete symbol sequence for a payload.
pub(crate) fn encode(payload: &[u8]) -> Result<Vec<Symbol>, Error> {
    check_len(payload.len())?;
    let mut symbols =
        Vec::with_capacity(PREAMBLE_SYMBOLS + HEADER_SYMBOLS + body_symbols(payload.len()));
    symbols.push(LEAD_IN);
    symbols.extend_from_slice(&SYNC);

    let header = Encoder::new(HEADER_ECC_LEN).encode(&(payload.len() as u16).to_le_bytes());
    bytes_to_symbols(&header, &mut symbols);

    let mut data = Vec::with_capacity(payload.len() + CRC_LEN);
    data.extend_from_slice(payload);
    data.extend_from_slice(&crc16(payload).to_le_bytes());

    let mut body = Vec::with_capacity(body_len(payload.len()));
    let mut offset = 0;
    for k in block_sizes(payload.len()) {
        body.extend_from_slice(&Encoder::new(ecc_len(k)).encode(&data[offset..offset + k]));
        offset += k;
    }
    bytes_to_symbols(&body, &mut symbols);
    Ok(symbols)
}

/// Recovers the payload length from received header bytes.
pub(crate) fn decode_header(bytes: &[u8; HEADER_LEN]) -> Result<usize, Error> {
    let fixed = Decoder::new(HEADER_ECC_LEN)
        .correct(bytes, None)
        .map_err(|_| Error::Corrupt)?;
    let d = fixed.data();
    let len = usize::from(u16::from_le_bytes([d[0], d[1]]));
    check_len(len).map_err(|_| Error::Corrupt)?;
    Ok(len)
}

/// Recovers the payload from received body bytes.
pub(crate) fn decode_body(payload_len: usize, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut data = Vec::with_capacity(payload_len + CRC_LEN);
    let mut offset = 0;
    for k in block_sizes(payload_len) {
        let ecc = ecc_len(k);
        let block = bytes.get(offset..offset + k + ecc).ok_or(Error::Corrupt)?;
        let fixed = Decoder::new(ecc)
            .correct(block, None)
            .map_err(|_| Error::Corrupt)?;
        data.extend_from_slice(fixed.data());
        offset += k + ecc;
    }
    let crc = data.split_off(payload_len);
    if crc != crc16(&data).to_le_bytes() {
        return Err(Error::Corrupt);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbols_to_bytes(symbols: &[Symbol]) -> Vec<u8> {
        symbols.iter().flat_map(|&s| symbol_to_bytes(s)).collect()
    }

    fn pseudo_random(len: usize, seed: u32) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 8) as u8
            })
            .collect()
    }

    #[test]
    fn crc16_check_value() {
        assert_eq!(crc16(b"123456789"), 0x29b1);
    }

    #[test]
    fn block_layout() {
        assert_eq!(block_sizes(1).collect::<Vec<_>>(), [3]);
        assert_eq!(block_sizes(126).collect::<Vec<_>>(), [128]);
        assert_eq!(block_sizes(127).collect::<Vec<_>>(), [65, 64]);
        assert_eq!(
            block_sizes(512).collect::<Vec<_>>(),
            [103, 103, 103, 103, 102]
        );
        for len in 1..=MAX_PAYLOAD_LEN {
            assert_eq!(block_sizes(len).sum::<usize>(), len + CRC_LEN);
            // Every codeword must fit GF(256).
            assert!(block_sizes(len).all(|k| k + ecc_len(k) <= 255));
        }
    }

    #[test]
    fn round_trip_every_length() {
        for len in 1..=MAX_PAYLOAD_LEN {
            let payload = pseudo_random(len, len as u32);
            let symbols = encode(&payload).unwrap();
            assert_eq!(
                symbols.len(),
                PREAMBLE_SYMBOLS + HEADER_SYMBOLS + body_symbols(len)
            );
            let bytes = symbols_to_bytes(&symbols[PREAMBLE_SYMBOLS..]);
            let header: [u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
            assert_eq!(decode_header(&header).unwrap(), len);
            assert_eq!(decode_body(len, &bytes[HEADER_LEN..]).unwrap(), payload);
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(encode(&[]).unwrap_err(), Error::PayloadLength);
        assert_eq!(
            encode(&[0; MAX_PAYLOAD_LEN + 1]).unwrap_err(),
            Error::PayloadLength
        );
    }

    #[test]
    fn corrects_errors_up_to_capacity() {
        let payload = pseudo_random(200, 7);
        let symbols = encode(&payload).unwrap();
        let clean = symbols_to_bytes(&symbols[PREAMBLE_SYMBOLS..]);

        // Header: 6 parity bytes correct 3 errors.
        let mut header: [u8; HEADER_LEN] = clean[..HEADER_LEN].try_into().unwrap();
        header[0] ^= 0xff;
        header[3] ^= 0x01;
        header[7] ^= 0x80;
        assert_eq!(decode_header(&header).unwrap(), 200);

        // Body: two blocks of 101 data bytes, 26 parity each: 13 errors per
        // block are correctable.
        let mut body = clean[HEADER_LEN..].to_vec();
        for i in 0..13 {
            body[i * 9] ^= 0x55;
            body[127 + i * 7] ^= 0xaa;
        }
        assert_eq!(decode_body(200, &body).unwrap(), payload);
    }

    /// Beyond the correction capacity the decoder must fail or (rarely)
    /// miscorrect into something the CRC rejects. It must never panic and
    /// never return wrong data.
    #[test]
    fn heavy_corruption_never_yields_wrong_data() {
        let mut wrong = 0;
        for seed in 0..3000u32 {
            let len = 1 + (seed as usize * 7) % 300;
            let payload = pseudo_random(len, seed);
            let symbols = encode(&payload).unwrap();
            let mut body = symbols_to_bytes(&symbols[PREAMBLE_SYMBOLS..])[HEADER_LEN..].to_vec();
            let noise = pseudo_random(body.len(), seed ^ 0xdead_beef);
            let density = 2 + seed % 5;
            for (b, n) in body.iter_mut().zip(&noise) {
                if u32::from(*n) % density == 0 {
                    *b ^= n | 1;
                }
            }
            if let Ok(decoded) = decode_body(len, &body) {
                if decoded != payload {
                    wrong += 1;
                }
            }
            let header: [u8; HEADER_LEN] =
                pseudo_random(HEADER_LEN, seed ^ 0x5eed).try_into().unwrap();
            let _ = decode_header(&header);
        }
        assert_eq!(wrong, 0);
    }
}
