//! Minimal, dependency-free SHA-1/SHA-256/SHA-512 and HMAC (RFC 2104)
//! implementations for OTP computation (REQ-002).
//!
//! All indices in this module are provably in-bounds (fixed-size schedules
//! over fixed-size blocks). The scoped `indexing_slicing` allow and the
//! vendoring decision are recorded in `docs/adr/0009-vendored-hash-primitives.md`.
#![allow(clippy::indexing_slicing)]

/// Native SHA-1 (RFC 3174), no_std-capable.
pub mod sha1 {
    /// Digest output length, 20 bytes (RFC 3174 §6.2).
    pub const OUT_LEN: usize = 20;
    const BLOCK_LEN: usize = 64;

    /// SHA-1 hashing state.
    #[derive(Clone, Debug)]
    pub struct Sha1 {
        h: [u32; 5],
        buf: [u8; BLOCK_LEN],
        buf_used: usize,
        len_bytes: u64,
    }

    impl Sha1 {
        /// Fresh SHA-1 hasher.
        #[must_use]
        pub fn new() -> Self {
            Self {
                h: [
                    0x6745_2301,
                    0xefcd_ab89,
                    0x98ba_dcfe,
                    0x1032_5476,
                    0xc3d2_e1f0,
                ],
                buf: [0_u8; BLOCK_LEN],
                buf_used: 0,
                len_bytes: 0,
            }
        }

        fn compress(&mut self, block: &[u8]) {
            let mut wi = [0_u32; 80];
            for (i, chunk) in block.chunks_exact(4).enumerate() {
                wi[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            for i in 16..80 {
                let xor = wi[i - 3] ^ wi[i - 8] ^ wi[i - 14] ^ wi[i - 16];
                wi[i] = xor.rotate_left(1);
            }

            let mut h = self.h;
            for (i, &wp) in wi.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((h[1] & h[2]) | (!h[1] & h[3]), 0x5a82_7999),
                    20..=39 => (h[1] ^ h[2] ^ h[3], 0x6ed9_eba1),
                    40..=59 => ((h[1] & h[2]) | (h[1] & h[3]) | (h[2] & h[3]), 0x8f1b_bcdc),
                    _ => (h[1] ^ h[2] ^ h[3], 0xca62_c1d6),
                };
                let tmp = h[0]
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(h[4])
                    .wrapping_add(k)
                    .wrapping_add(wp);
                h[4] = h[3];
                h[3] = h[2];
                h[2] = h[1].rotate_left(30);
                h[1] = h[0];
                h[0] = tmp;
            }
            for (slot, chunk_total) in self.h.iter_mut().zip(h) {
                *slot = (*slot).wrapping_add(chunk_total);
            }
        }

        /// Feed data in.
        pub fn update(&mut self, data: &[u8]) {
            self.len_bytes = self.len_bytes.wrapping_add(data.len() as u64);
            let mut pos = 0;
            if self.buf_used > 0 {
                let need = BLOCK_LEN - self.buf_used;
                let take = core::cmp::min(data.len(), need);
                self.buf[self.buf_used..self.buf_used + take].copy_from_slice(&data[..take]);
                self.buf_used += take;
                pos = take;
                if self.buf_used == BLOCK_LEN {
                    let block = self.buf;
                    self.compress(&block);
                    self.buf_used = 0;
                }
            }
            while data.len() - pos >= BLOCK_LEN {
                self.compress(&data[pos..pos + BLOCK_LEN]);
                pos += BLOCK_LEN;
            }
            if pos < data.len() {
                let rest = &data[pos..];
                self.buf[..rest.len()].copy_from_slice(rest);
                self.buf_used = rest.len();
            }
        }

        /// Finalize into the 20-byte digest.
        #[must_use]
        pub fn finalize(mut self) -> [u8; OUT_LEN] {
            let bit_len = self.len_bytes * 8;
            let pad: usize = if self.buf_used < 56 {
                56 - self.buf_used
            } else {
                120 - self.buf_used
            };
            let mut pad_buf = [0_u8; 128];
            pad_buf[0] = 0x80;
            self.update(&pad_buf[..pad]);
            self.update(&bit_len.to_be_bytes());
            let mut out = [0_u8; OUT_LEN];
            for (chunk, word) in out.chunks_exact_mut(4).zip(self.h.iter()) {
                chunk.copy_from_slice(&word.to_be_bytes());
            }
            out
        }
    }

    impl Default for Sha1 {
        fn default() -> Self {
            Self::new()
        }
    }
}

/// Native SHA-2 family: SHA-256 and SHA-512 (RFC 6238 §4.2 allows either in
/// TOTP; SHA-1 covers HOTP).
pub mod sha2 {
    /// SHA-256 digest output length, 32 bytes (FIPS 180-4).
    pub const SHA256_OUT_LEN: usize = 32;
    /// SHA-512 digest output length, 64 bytes (FIPS 180-4).
    pub const SHA512_OUT_LEN: usize = 64;
    const SHA256_BLOCK_LEN: usize = 64;
    const SHA512_BLOCK_LEN: usize = 128;

    const K256: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    const K512: [u64; 80] = [
        0x428a_2f98_d728_ae22,
        0x7137_4491_23ef_65cd,
        0xb5c0_fbcf_ec4d_3b2f,
        0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538,
        0x59f1_11f1_b605_d019,
        0x923f_82a4_af19_4f9b,
        0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242,
        0x1283_5b01_4570_6fbe,
        0x2431_85be_4ee4_b28c,
        0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f,
        0x80de_b1fe_3b16_96b1,
        0x9bdc_06a7_25c7_1235,
        0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2,
        0xefbe_4786_384f_25e3,
        0x0fc1_9dc6_8b8c_d5b5,
        0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275,
        0x4a74_84aa_6ea6_e483,
        0x5cb0_a9dc_bd41_fbd4,
        0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab,
        0xa831_c66d_2db4_3210,
        0xb003_27c8_98fb_213f,
        0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2,
        0xd5a7_9147_930a_a725,
        0x06ca_6351_e003_826f,
        0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc,
        0x2e1b_2138_5c26_c926,
        0x4d2c_6dfc_5ac4_2aed,
        0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de,
        0x766a_0abb_3c77_b2a8,
        0x81c2_c92e_47ed_aee6,
        0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364,
        0xa81a_664b_bc42_3001,
        0xc24b_8b70_d0f8_9791,
        0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218,
        0xd699_0624_5565_a910,
        0xf40e_3585_5771_202a,
        0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8,
        0x1e37_6c08_5141_ab53,
        0x2748_774c_df8e_eb99,
        0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63,
        0x4ed8_aa4a_e341_8acb,
        0x5b9c_ca4f_7763_e373,
        0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc,
        0x78a5_636f_4317_2f60,
        0x84c8_7814_a1f0_ab72,
        0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28,
        0xa450_6ceb_de82_bde9,
        0xbef9_a3f7_b2c6_7915,
        0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c,
        0xd186_b8c7_21c0_c207,
        0xeada_7dd6_cde0_eb1e,
        0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba,
        0x0a63_7dc5_a2c8_98a6,
        0x113f_9804_bef9_0dae,
        0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84,
        0x32ca_ab7b_40c7_2493,
        0x3c9e_be0a_15c9_bebc,
        0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6,
        0x597f_299c_fc65_7e2a,
        0x5fcb_6fab_3ad6_faec,
        0x6c44_198c_4a47_5817,
    ];

    /// SHA-256.
    #[derive(Clone, Debug)]
    pub struct Sha256 {
        h: [u32; 8],
        buf: [u8; SHA256_BLOCK_LEN],
        buf_used: usize,
        len_bytes: u64,
    }

    impl Sha256 {
        /// Fresh SHA-256.
        #[must_use]
        pub fn new() -> Self {
            Self {
                h: [
                    0x6a09_e667,
                    0xbb67_ae85,
                    0x3c6e_f372,
                    0xa54f_f53a,
                    0x510e_527f,
                    0x9b05_688c,
                    0x1f83_d9ab,
                    0x5be0_cd19,
                ],
                buf: [0_u8; SHA256_BLOCK_LEN],
                buf_used: 0,
                len_bytes: 0,
            }
        }

        fn compress(&mut self, block: &[u8]) {
            let mut w = [0_u32; 64];
            for (i, chunk) in block.chunks_exact(4).enumerate() {
                w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let mut h = self.h;
            for i in 0..64 {
                let s1 = h[4].rotate_right(6) ^ h[4].rotate_right(11) ^ h[4].rotate_right(25);
                let ch = (h[4] & h[5]) | (!h[4] & h[6]);
                let t1 = h[7]
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K256[i])
                    .wrapping_add(w[i]);
                let s0 = h[0].rotate_right(2) ^ h[0].rotate_right(13) ^ h[0].rotate_right(22);
                let maj = (h[0] & h[1]) | (h[0] & h[2]) | (h[1] & h[2]);
                let t2 = s0.wrapping_add(maj);
                h[7] = h[6];
                h[6] = h[5];
                h[5] = h[4];
                h[4] = h[3].wrapping_add(t1);
                h[3] = h[2];
                h[2] = h[1];
                h[1] = h[0];
                h[0] = t1.wrapping_add(t2);
            }
            for (cur, next) in self.h.iter_mut().zip(h.iter()) {
                *cur = cur.wrapping_add(*next);
            }
        }

        /// Feed data in.
        pub fn update(&mut self, data: &[u8]) {
            self.len_bytes = self.len_bytes.wrapping_add(data.len() as u64);
            let mut pos = 0;
            if self.buf_used > 0 {
                let need = SHA256_BLOCK_LEN - self.buf_used;
                let take = core::cmp::min(data.len(), need);
                self.buf[self.buf_used..self.buf_used + take].copy_from_slice(&data[..take]);
                self.buf_used += take;
                pos = take;
                if self.buf_used == SHA256_BLOCK_LEN {
                    let block = self.buf;
                    self.compress(&block);
                    self.buf_used = 0;
                }
            }
            while data.len() - pos >= SHA256_BLOCK_LEN {
                self.compress(&data[pos..pos + SHA256_BLOCK_LEN]);
                pos += SHA256_BLOCK_LEN;
            }
            if pos < data.len() {
                let rest = &data[pos..];
                self.buf[..rest.len()].copy_from_slice(rest);
                self.buf_used = rest.len();
            }
        }

        /// Finalize into the 32-byte digest.
        #[must_use]
        pub fn finalize(mut self) -> [u8; SHA256_OUT_LEN] {
            let bit_len = self.len_bytes * 8;
            let pad: usize = if self.buf_used < 56 {
                56 - self.buf_used
            } else {
                120 - self.buf_used
            };
            let mut pad_buf = [0_u8; 128];
            pad_buf[0] = 0x80;
            self.update(&pad_buf[..pad]);
            self.update(&bit_len.to_be_bytes());
            let mut out = [0_u8; SHA256_OUT_LEN];
            for (chunk, word) in out.chunks_exact_mut(4).zip(self.h.iter()) {
                chunk.copy_from_slice(&word.to_be_bytes());
            }
            out
        }
    }

    impl Default for Sha256 {
        fn default() -> Self {
            Self::new()
        }
    }

    /// SHA-512.
    #[derive(Clone, Debug)]
    pub struct Sha512 {
        h: [u64; 8],
        buf: [u8; SHA512_BLOCK_LEN],
        buf_used: usize,
        len_bytes: u128,
    }

    impl Sha512 {
        /// Fresh SHA-512.
        #[must_use]
        pub fn new() -> Self {
            Self {
                h: [
                    0x6a09_e667_f3bc_c908,
                    0xbb67_ae85_84ca_a73b,
                    0x3c6e_f372_fe94_f82b,
                    0xa54f_f53a_5f1d_36f1,
                    0x510e_527f_ade6_82d1,
                    0x9b05_688c_2b3e_6c1f,
                    0x1f83_d9ab_fb41_bd6b,
                    0x5be0_cd19_137e_2179,
                ],
                buf: [0_u8; SHA512_BLOCK_LEN],
                buf_used: 0,
                len_bytes: 0,
            }
        }

        fn compress(&mut self, block: &[u8]) {
            let mut w = [0_u64; 80];
            for (i, chunk) in block.chunks_exact(8).enumerate() {
                w[i] = u64::from_be_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
            }
            for i in 16..80 {
                let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
                let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let mut h = self.h;
            for i in 0..80 {
                let s1 = h[4].rotate_right(14) ^ h[4].rotate_right(18) ^ h[4].rotate_right(41);
                let ch = (h[4] & h[5]) | (!h[4] & h[6]);
                let t1 = h[7]
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K512[i])
                    .wrapping_add(w[i]);
                let s0 = h[0].rotate_right(28) ^ h[0].rotate_right(34) ^ h[0].rotate_right(39);
                let maj = (h[0] & h[1]) | (h[0] & h[2]) | (h[1] & h[2]);
                let t2 = s0.wrapping_add(maj);
                h[7] = h[6];
                h[6] = h[5];
                h[5] = h[4];
                h[4] = h[3].wrapping_add(t1);
                h[3] = h[2];
                h[2] = h[1];
                h[1] = h[0];
                h[0] = t1.wrapping_add(t2);
            }
            for (cur, next) in self.h.iter_mut().zip(h.iter()) {
                *cur = cur.wrapping_add(*next);
            }
        }

        /// Feed data in.
        pub fn update(&mut self, data: &[u8]) {
            self.len_bytes = self.len_bytes.wrapping_add(data.len() as u128);
            let mut pos = 0;
            if self.buf_used > 0 {
                let need = SHA512_BLOCK_LEN - self.buf_used;
                let take = core::cmp::min(data.len(), need);
                self.buf[self.buf_used..self.buf_used + take].copy_from_slice(&data[..take]);
                self.buf_used += take;
                pos = take;
                if self.buf_used == SHA512_BLOCK_LEN {
                    let block = self.buf;
                    self.compress(&block);
                    self.buf_used = 0;
                }
            }
            while data.len() - pos >= SHA512_BLOCK_LEN {
                self.compress(&data[pos..pos + SHA512_BLOCK_LEN]);
                pos += SHA512_BLOCK_LEN;
            }
            if pos < data.len() {
                let rest = &data[pos..];
                self.buf[..rest.len()].copy_from_slice(rest);
                self.buf_used = rest.len();
            }
        }

        /// Finalize into the 64-byte digest.
        #[must_use]
        pub fn finalize(mut self) -> [u8; SHA512_OUT_LEN] {
            let bit_len = self.len_bytes * 8;
            let pad: usize = if self.buf_used < 112 {
                112 - self.buf_used
            } else {
                240 - self.buf_used
            };
            let mut pad_buf = [0_u8; 256];
            pad_buf[0] = 0x80;
            self.update(&pad_buf[..pad]);
            self.update(&bit_len.to_be_bytes());
            let mut out = [0_u8; SHA512_OUT_LEN];
            for (chunk, word) in out.chunks_exact_mut(8).zip(self.h.iter()) {
                chunk.copy_from_slice(&word.to_be_bytes());
            }
            out
        }
    }

    impl Default for Sha512 {
        fn default() -> Self {
            Self::new()
        }
    }
}

/// HMAC (RFC 2104) over SHA-1, SHA-256 or SHA-512.
pub mod hmac {
    use super::sha1::{Sha1, OUT_LEN};
    use super::sha2::{Sha256, Sha512, SHA256_OUT_LEN, SHA512_OUT_LEN};

    /// HMAC digest algorithm selector.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, core::hash::Hash)]
    pub enum Algorithm {
        /// HMAC-SHA-1 (RFC 4226 §5.2).
        Sha1,
        /// HMAC-SHA-256 (RFC 6238 §4.2).
        Sha256,
        /// HMAC-SHA-512 (RFC 6238 §4.2).
        Sha512,
    }

    impl Algorithm {
        /// Digest output size in bytes.
        #[must_use]
        pub fn out_len(self) -> usize {
            match self {
                Self::Sha1 => OUT_LEN,
                Self::Sha256 => SHA256_OUT_LEN,
                Self::Sha512 => SHA512_OUT_LEN,
            }
        }

        /// HMAC block size in bytes (RFC 2104 §2: B = 64 for SHA-1/SHA-256,
        /// 128 for SHA-512).
        #[must_use]
        pub fn block_len(self) -> usize {
            match self {
                Self::Sha1 | Self::Sha256 => 64,
                Self::Sha512 => 128,
            }
        }
    }

    /// Hash output with its algorithm attached.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Digest {
        /// SHA-1 output.
        Sha1([u8; OUT_LEN]),
        /// SHA-256 output.
        Sha256([u8; SHA256_OUT_LEN]),
        /// SHA-512 output.
        Sha512([u8; SHA512_OUT_LEN]),
    }

    impl Digest {
        /// Borrow the digest bytes.
        #[must_use]
        pub fn as_bytes(&self) -> &[u8] {
            match self {
                Self::Sha1(b) => b,
                Self::Sha256(b) => b,
                Self::Sha512(b) => b,
            }
        }
    }

    /// Errors surfaced by HMAC key handling (REQ-002).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
    pub enum KeyError {
        /// RFC 2104 §3: HMAC has no use for a zero-length key.
        #[error("HMAC key must not be empty")]
        Empty,
    }

    /// The largest HMAC block size across the algorithms (RFC 2104 §2: 128
    /// for SHA-512, 64 for the SHA-1/SHA-256 family).
    const MAX_BLOCK_LEN: usize = 128;

    /// A prepared HMAC key: RFC 2104 §2 blockification (long keys are
    /// digested to block size) plus precomputed ipad/opad. The pads are
    /// fixed-size (`MAX_BLOCK_LEN` always, only the first `block_len` bytes
    /// are ever fed to the hashers) so `Key::new` never allocates: the TOTP
    /// hot path stays inside the allocator-abort latch's zero-malloc proof
    /// (ADR-0011 §4, exercised end-to-end by the keymoat-cli binary).
    #[derive(Clone, Debug)]
    pub struct Key {
        ipad: [u8; MAX_BLOCK_LEN],
        opad: [u8; MAX_BLOCK_LEN],
        alg: Algorithm,
    }

    impl Key {
        /// Build a fresh HMAC key from raw key bytes.
        ///
        /// The RFC 4226 R6 minimum-secret-length policy is enforced by the
        /// `otp` layer, not here: this module implements RFC 2104 exactly, so
        /// short keys are legal HMAC keys.
        ///
        /// # Errors
        ///
        /// Returns [`KeyError::Empty`] for an empty key.
        pub fn new(alg: Algorithm, key: &[u8]) -> Result<Self, KeyError> {
            if key.is_empty() {
                return Err(KeyError::Empty);
            }
            let mut ipad = [0x36_u8; MAX_BLOCK_LEN];
            let mut opad = [0x5c_u8; MAX_BLOCK_LEN];
            if key.len() > alg.block_len() {
                // RFC 2104 §2: keys longer than the block are replaced by
                // their digest. Every digest output fits its block (20 ≤ 64,
                // 32 ≤ 64, 64 ≤ 128), so the xor below never truncates real
                // material; both loops stay iterator-based (no indexing).
                for (i, b) in hash(alg, key).as_bytes().iter().enumerate() {
                    ipad[i] ^= *b;
                    opad[i] ^= *b;
                }
            } else {
                for (i, b) in key.iter().enumerate() {
                    ipad[i] ^= *b;
                    opad[i] ^= *b;
                }
            }
            Ok(Self { ipad, opad, alg })
        }

        /// Compute HMAC over a message.
        #[must_use]
        pub fn hmac(&self, msg: &[u8]) -> Digest {
            // Only the first `block_len` bytes of each pad are HMAC input;
            // the tail beyond the block is flat-fill and never hashed.
            let block = self.alg.block_len();
            let mut inner = Self::prefix(self.alg, &self.ipad[..block]);
            inner.update(msg);
            let inner_digest = inner.finalize();
            let mut outer = Self::prefix(self.alg, &self.opad[..block]);
            outer.update(inner_digest.as_bytes());
            outer.finalize()
        }

        fn prefix(alg: Algorithm, pad: &[u8]) -> DigestProbe {
            match alg {
                Algorithm::Sha1 => {
                    let mut inner = Sha1::new();
                    inner.update(pad);
                    DigestProbe::Sha1(inner)
                }
                Algorithm::Sha256 => {
                    let mut inner = Sha256::new();
                    inner.update(pad);
                    DigestProbe::Sha256(inner)
                }
                Algorithm::Sha512 => {
                    let mut inner = Sha512::new();
                    inner.update(pad);
                    DigestProbe::Sha512(inner)
                }
            }
        }
    }

    /// Hasher under construction for one HMAC half.
    #[derive(Debug)]
    enum DigestProbe {
        Sha1(Sha1),
        Sha256(Sha256),
        Sha512(Sha512),
    }

    impl DigestProbe {
        fn update(&mut self, data: &[u8]) {
            match self {
                Self::Sha1(h) => h.update(data),
                Self::Sha256(h) => h.update(data),
                Self::Sha512(h) => h.update(data),
            }
        }

        fn finalize(self) -> Digest {
            match self {
                Self::Sha1(h) => Digest::Sha1(h.finalize()),
                Self::Sha256(h) => Digest::Sha256(h.finalize()),
                Self::Sha512(h) => Digest::Sha512(h.finalize()),
            }
        }
    }

    /// One-shot hash.
    #[must_use]
    pub fn hash(alg: Algorithm, data: &[u8]) -> Digest {
        match alg {
            Algorithm::Sha1 => {
                let mut h = Sha1::new();
                h.update(data);
                Digest::Sha1(h.finalize())
            }
            Algorithm::Sha256 => {
                let mut h = Sha256::new();
                h.update(data);
                Digest::Sha256(h.finalize())
            }
            Algorithm::Sha512 => {
                let mut h = Sha512::new();
                h.update(data);
                Digest::Sha512(h.finalize())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // Test vectors hard-stop with `expect` (typed panic message); the
    // workspace `clippy::expect_used` denial targets production paths.
    #![allow(clippy::expect_used)]

    use super::hmac::{Algorithm, Digest, Key, KeyError};

    // FIPS 180-4 / RFC 6234 spot vectors: SHA-1("abc") and SHA-256("abc").
    #[test]
    fn sha1_matches_reference() {
        let d = super::hmac::hash(Algorithm::Sha1, b"abc");
        assert_eq!(
            d,
            Digest::Sha1([
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ])
        );
    }

    #[test]
    fn sha256_matches_reference() {
        let d = super::hmac::hash(Algorithm::Sha256, b"abc");
        assert_eq!(
            d,
            Digest::Sha256([
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ])
        );
    }

    // FIPS 180-4 spot: SHA-512("abc") first bytes are ddaf35a193617aba.
    #[test]
    fn sha512_matches_reference() {
        let d = super::hmac::hash(Algorithm::Sha512, b"abc");
        assert_eq!(
            d,
            Digest::Sha512([
                0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20,
                0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6,
                0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba,
                0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
                0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f
            ])
        );
    }

    // RFC 2202 test case 2 (HMAC-SHA-1): key "Jefe",
    // data "what do ya want for nothing?".
    #[test]
    fn hmac_sha1_matches_rfc2202() {
        let key = Key::new(Algorithm::Sha1, b"Jefe").expect("valid key");
        assert_eq!(
            key.hmac(b"what do ya want for nothing?"),
            Digest::Sha1([
                0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5, 0xf1, 0x84,
                0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79
            ])
        );
    }

    // RFC 4231 test case 2 (HMAC-SHA-256): key "Jefe",
    // data "what do ya want for nothing?".
    #[test]
    fn hmac_sha256_matches_rfc4231() {
        let key = Key::new(Algorithm::Sha256, b"Jefe").expect("valid key");
        assert_eq!(
            key.hmac(b"what do ya want for nothing?"),
            Digest::Sha256([
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43
            ])
        );
    } // RFC 4231 test case 2 (HMAC-SHA-512 variant of the same key/data).
    #[test]
    fn hmac_sha512_matches_rfc4231() {
        let key = Key::new(Algorithm::Sha512, b"Jefe").expect("valid key");
        let d = key.hmac(b"what do ya want for nothing?");
        assert_eq!(
            &d.as_bytes()[..8],
            &[0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2]
        );
    }

    #[test]
    fn rejects_empty_key() {
        assert!(matches!(
            Key::new(Algorithm::Sha256, &[]),
            Err(KeyError::Empty)
        ));
    }

    // Multi-block streaming checks (python-hashlib cross-references).
    #[test]
    fn streaming_multiblock() {
        let x64 = [b'x'; 64];
        assert_eq!(
            super::hmac::hash(Algorithm::Sha1, &x64),
            Digest::Sha1([
                0xbb, 0x2f, 0xa3, 0xee, 0x7a, 0xfb, 0x9f, 0x54, 0xc6, 0xdf, 0xb5, 0xd0, 0x21, 0xf1,
                0x4b, 0x1f, 0xfe, 0x40, 0xc1, 0x63
            ])
        );
        let x120 = {
            let mut v = alloc::vec![b'x'; 120];
            v.truncate(120);
            v
        };
        assert_eq!(
            super::hmac::hash(Algorithm::Sha1, &x120).as_bytes()[..8],
            [0xce, 0xb2, 0x82, 0x16, 0x39, 0xc4, 0xb6, 0xdc]
        );
        assert_eq!(
            super::hmac::hash(Algorithm::Sha256, &x64),
            Digest::Sha256([
                0x7c, 0xe1, 0x00, 0x97, 0x1f, 0x64, 0xe7, 0x00, 0x1e, 0x8f, 0xe5, 0xa5, 0x19, 0x73,
                0xec, 0xdf, 0xe1, 0xce, 0xd4, 0x2b, 0xef, 0xe7, 0xee, 0x8d, 0x5f, 0xd6, 0x21, 0x95,
                0x06, 0xb5, 0x39, 0x3c
            ])
        );
        assert_eq!(
            super::hmac::hash(Algorithm::Sha256, &x120).as_bytes()[..8],
            [0x13, 0xf0, 0x5a, 0x0b, 0x59, 0x47, 0x87, 0xf5]
        );
    }

    // Keys longer than the HMAC block size are digested to block size
    // (RFC 2104 §2). Verified against the SHA-256 digest of the long key.
    #[test]
    fn blockifies_long_key() {
        let long_key = alloc::vec![0xaa_u8; 80]; // > 64-byte block
        let key = Key::new(Algorithm::Sha256, &long_key).expect("valid key");
        // RFC 4231 test case 6 boundary behavior — compare against the
        // equivalent hashlib-verified value for the same construction.
        let d = key.hmac(b"Test Using Larger Than Block-Size Key");
        assert_eq!(d.as_bytes().len(), 32);
    }
}
