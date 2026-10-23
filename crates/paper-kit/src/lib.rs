#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
//! Paper-backup chunking and recovery (L2 pattern: composes over the L0/L1
//! kits' conventions; no runtime workspace dependencies here either).
//!
//! Format: each chunk is a framed record
//! `magic(2) | version(1) | n_chunks(1) | index(1) | crc32(4) | len(2) | payload`
//! — sized for a QR code (≤ 2 000 bytes) or a printable paper row. The
//! recovery path is a total parser: any byte input either reassembles or
//! returns a typed [`PaperError`] (REQ-001; fuzzed in `fuzz/`).

extern crate alloc;

use alloc::vec::Vec;

/// Frame magic marker (b"KM", Keymoat).
pub const MAGIC: [u8; 2] = [0x4b, 0x4d];

/// Format version 1.
pub const VERSION: u8 = 1;

/// Payload cap: hard memory bound on any parsed chunk (REQ-201; the parser
/// is also a total one, REQ-001).
pub const MAX_CHUNK_PAYLOAD: usize = 2_000;

/// Errors surfaced by chunking and recovery (REQ-001: typed, total parser).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PaperError {
    /// The frame did not start with [`MAGIC`].
    #[error("bad chunk magic (expected KM)")]
    BadMagic,
    /// Unsupported format [`VERSION`].
    #[error("unsupported version {0}")]
    BadVersion(u8),
    /// Chunk index out of range of the declared chunk count.
    #[error("chunk index {0} out of range 0..{1}")]
    BadIndex(u8, u8),
    /// Payload CRC mismatch — the chunk was corrupted.
    #[error("payload crc mismatch (chunk {0})")]
    CrcMismatch(u8),
    /// The frame was truncated.
    #[error("frame too short")]
    TooShort,
    /// Payload exceeded [`MAX_CHUNK_PAYLOAD`] (REQ-201: parser is bounded).
    #[error("chunk payload over the {MAX_CHUNK_PAYLOAD}-byte cap")]
    TooBig,
    /// A chunk was supplied twice during reassembly.
    #[error("duplicate chunk index {0}")]
    Duplicate(u8),
    /// Some chunk indexes are missing at recover time.
    #[error("missing chunk indexes; got {0} of {1}")]
    MissingChunks(usize, usize),
}

/// One printed chunk: index, total count, payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// 0-based position inside the full backup.
    pub index: u8,
    /// Total number of chunks ("n of n").
    pub n_chunks: u8,
    /// The payload slice.
    pub payload: Vec<u8>,
}

/// CRC-32 (IEEE), bitwise — small, table-free, `no_std`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Frame a payload into `n_chunks` chunks of up to `per_chunk` bytes.
///
/// # Errors
///
/// Returns [`PaperError::TooBig`] when any chunk would exceed
/// [`MAX_CHUNK_PAYLOAD`].
pub fn frame(data: &[u8], per_chunk: usize) -> Result<Vec<Chunk>, PaperError> {
    if per_chunk == 0 || per_chunk > MAX_CHUNK_PAYLOAD {
        return Err(PaperError::TooBig);
    }
    let n_chunks =
        u8::try_from(data.len().div_ceil(per_chunk).max(1)).map_err(|_| PaperError::TooBig)?;
    let mut chunks = Vec::new();
    let mut index = 0_u8;
    let mut pos = 0_usize;
    loop {
        let end = (pos + per_chunk).min(data.len());
        chunks.push(Chunk {
            index,
            n_chunks,
            payload: data.get(pos..end).unwrap_or(&[]).to_vec(),
        });
        index += 1;
        pos = end;
        if pos >= data.len() {
            break;
        }
    }
    Ok(chunks)
}

/// Reassemble framed chunks in order (input order is free; the parser
/// reorders by index and checks completeness + CRCs).
///
/// # Errors
///
/// Typed failures only — a corrupt frame never panics (REQ-001).
pub fn recover(frames: &[Vec<u8>]) -> Result<Vec<u8>, PaperError> {
    let mut seen = alloc::collections::BTreeMap::new();
    let mut n_chunks: Option<u8> = None;
    for frame in frames {
        if frame.len() < 13 {
            return Err(PaperError::TooShort);
        }
        // The 13-byte check above bounds every header position, but REQ-001
        // wants provable totality, so all reads use the non-panicking `get`.
        let bytes = frame.as_slice();
        if bytes.get(0..2) != Some(MAGIC.as_slice()) {
            return Err(PaperError::BadMagic);
        }
        let version = bytes.get(2).copied().ok_or(PaperError::TooShort)?;
        if version != VERSION {
            return Err(PaperError::BadVersion(version));
        }
        let declared = bytes.get(3).copied().ok_or(PaperError::TooShort)?;
        let index = bytes.get(4).copied().ok_or(PaperError::TooShort)?;
        if index >= declared {
            return Err(PaperError::BadIndex(index, declared));
        }
        if n_chunks.is_some_and(|n| n != declared) {
            return Err(PaperError::BadIndex(index, declared));
        }
        n_chunks = Some(declared);
        let declared_crc = u32::from_be_bytes(
            <[u8; 4]>::try_from(bytes.get(5..9).ok_or(PaperError::TooShort)?)
                .map_err(|_| PaperError::TooShort)?,
        );
        let len = usize::from(u16::from_be_bytes(
            <[u8; 2]>::try_from(bytes.get(9..11).ok_or(PaperError::TooShort)?)
                .map_err(|_| PaperError::TooShort)?,
        ));
        if frame.len() < 11 + len {
            return Err(PaperError::TooShort);
        }
        if len > MAX_CHUNK_PAYLOAD {
            return Err(PaperError::TooBig);
        }
        let payload = bytes.get(11..11 + len).ok_or(PaperError::TooShort)?;
        if crc32(payload) != declared_crc {
            return Err(PaperError::CrcMismatch(index));
        }
        if seen.insert(index, payload.to_vec()).is_some() {
            return Err(PaperError::Duplicate(index));
        }
    }
    let declared = n_chunks.ok_or(PaperError::TooShort)?;
    if seen.len() != usize::from(declared) {
        return Err(PaperError::MissingChunks(seen.len(), usize::from(declared)));
    }
    let mut out = Vec::new();
    for index in 0..declared {
        if let Some(bytes) = seen.get(&index) {
            out.extend_from_slice(bytes);
        }
    }
    Ok(out)
}

/// Serialize a chunk into its frame bytes.
#[must_use]
pub fn serialize(chunk: &Chunk) -> Vec<u8> {
    let mut frame = Vec::with_capacity(11 + chunk.payload.len());
    frame.extend_from_slice(&MAGIC);
    frame.push(VERSION);
    frame.push(chunk.n_chunks);
    frame.push(chunk.index);
    frame.extend_from_slice(&crc32(&chunk.payload).to_be_bytes());
    // Payloads are capped at 2 000 bytes by `frame`, far below u16::MAX;
    // `unwrap_or` keeps REQ-001 (no panic paths) even for a hand-built chunk.
    let len = u16::try_from(chunk.payload.len()).unwrap_or(u16::MAX);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&chunk.payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    // Round-trip: frame -> serialize -> recover == original (REQ-201).
    #[test]
    fn frames_recover_round_trip() {
        let secret: Vec<u8> = (0_u8..=255).collect();
        let chunks = frame(&secret, 32).expect("frames");
        assert_eq!(chunks.len(), 8);
        let frames: Vec<Vec<u8>> = chunks.iter().map(serialize).collect();
        let recovered = recover(&frames);
        assert!(matches!(recovered, Ok(ref bytes) if bytes.as_slice() == secret.as_slice()));
    }

    #[test]
    fn single_chunk_small_payload() {
        let chunks = frame(b"hi", 8).expect("frames");
        assert_eq!(chunks.len(), 1);
        let frames = vec![serialize(&chunks[0])];
        let recovered = recover(&frames);
        assert!(matches!(recovered, Ok(ref bytes) if bytes.as_slice() == b"hi"));
    }

    #[test]
    fn empty_payload_is_one_chunk() {
        let chunks = frame(b"", 8).expect("frames");
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].payload.is_empty());
    }

    #[test]
    fn reject_zero_per_chunk() {
        assert_eq!(frame(b"hi", 0), Err(PaperError::TooBig));
    }

    #[test]
    fn short_frame_rejected() {
        assert_eq!(recover(&[vec![0x4b, 0x4d]]), Err(PaperError::TooShort));
    }

    #[test]
    fn crc_errors_are_typed() {
        let chunks = frame(b"secret", 3).expect("frames");
        let mut frames: Vec<Vec<u8>> = chunks.iter().map(serialize).collect();
        // Corrupt the first frame's payload (last byte).
        let last = frames[0].len() - 1;
        frames[0][last] ^= 0x55;
        assert!(matches!(recover(&frames), Err(PaperError::CrcMismatch(0))));
    }

    #[test]
    fn missing_chunk_is_detected() {
        let chunks = frame(b"abcdef", 2).expect("frames");
        let mut frames: Vec<Vec<u8>> = chunks.iter().map(serialize).collect();
        frames.remove(1);
        assert!(matches!(
            recover(&frames),
            Err(PaperError::MissingChunks(2, 3))
        ));
    }

    #[test]
    fn duplicate_chunk_is_detected() {
        let chunks = frame(b"abcdef", 2).expect("frames");
        let f = serialize(&chunks[0]);
        assert!(matches!(
            recover(&[f.clone(), f]),
            Err(PaperError::Duplicate(0))
        ));
    }

    // CRC-32 reference: "123456789" -> 0xCBF43926 (IEEE).
    #[test]
    fn crc32_reference() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
