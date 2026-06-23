//! zstd compression for file payloads.
//!
//! Callers compress raw file bytes before handing them to
//! `PendingUpload::new_file`, and decompress whatever `ops::download_media`
//! returns. The server stores the compressed bytes opaquely.

use std::io::Read;

use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use crate::ClientError;

// ruzstd 0.8 only implements `Fastest` and `Uncompressed`; `Default`/`Better`/
// `Best` are listed but unimplemented.
const LEVEL: CompressionLevel = CompressionLevel::Fastest;

pub fn compress(raw: &[u8]) -> Vec<u8> {
    compress_to_vec(raw, LEVEL)
}

pub fn decompress(zstd: &[u8]) -> Result<Vec<u8>, ClientError> {
    let mut decoder = StreamingDecoder::new(zstd)
        .map_err(|e| ClientError::Codec(format!("zstd frame header: {e:?}")))?;
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| ClientError::Codec(format!("zstd decode: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(input: &[u8]) {
        let compressed = compress(input);
        let decoded = decompress(&compressed).expect("decompresses");
        assert_eq!(decoded, input);
    }

    #[test]
    fn roundtrip_small_text() {
        roundtrip(b"hello world from igloo");
    }

    #[test]
    fn roundtrip_repeating_payload() {
        let buf = b"abcdefgh".repeat(2048);
        roundtrip(&buf);
    }

    #[test]
    fn roundtrip_pseudo_random_bytes() {
        // Linear-congruential generator so the bytes don't compress trivially
        // — exercises the path where zstd output is roughly the same size as
        // input.
        let mut state: u32 = 0x9e37_79b9;
        let buf: Vec<u8> = (0..4096)
            .map(|_| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                (state >> 24) as u8
            })
            .collect();
        roundtrip(&buf);
    }

    #[test]
    fn decompress_rejects_garbage() {
        let err = decompress(&[0u8; 16]).expect_err("garbage must not decode");
        assert!(matches!(err, ClientError::Codec(_)));
    }
}
