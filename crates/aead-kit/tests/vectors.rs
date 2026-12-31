//! RFC 8439 conformance vectors for the vendored `ChaCha20` (M1),
//! `Poly1305` (M2) and `ChaCha20-Poly1305` AEAD (M3, ADR-0017 §4, REQ-020:
//! conformance class, not optional), plus draft-irtf-cfrg-xchacha-03
//! vectors for `HChaCha20` / `XChaCha20` / `AEAD_XChaCha20_Poly1305` (M4).
//! Source: <https://www.rfc-editor.org/rfc/rfc8439> — §2.1.1, §2.2.1,
//! §2.3.2, §2.4.2, Appendix A.1 (#1–#5), Appendix A.2 (#1–#3), §2.5.2,
//! §2.6.2, Appendix A.3 (#1–#11), §2.8.2, Appendix A.5; and
//! <https://www.ietf.org/archive/id/draft-irtf-cfrg-xchacha-03.txt> —
//! §2.2.1, Appendix A.1, Appendix A.2 (counters 0 and 1), Appendix A.3.

// Scoped-allow justification (ADR-0009 §2 posture, recorded in ADR-0017 §3):
// this file transcribes fixed-length RFC vector tables — keys/tags/nonces
// have known sizes, tamper tests flip bytes at literal positions, and
// helpers hard-stop with `expect` on a malformed literal. The workspace
// global deny is unchanged (src modules carry the same scoped allowances).
#![allow(clippy::expect_used)]
#![allow(clippy::indexing_slicing)]

use aead_kit::aead::{aead_decrypt_in_place, aead_encrypt_in_place, AeadError};
use aead_kit::chacha::{
    chacha20_block, encrypt_in_place, quarter_round, quarter_round_values, ChaChaError, BLOCK_LEN,
    KEY_LEN, NONCE_LEN,
};
use aead_kit::poly1305::{poly1305_key_gen, poly1305_mac, ONETIME_KEY_LEN, TAG_LEN};
use aead_kit::xchacha::{
    hchacha20, xchacha20_aead_decrypt_in_place, xchacha20_aead_encrypt_in_place,
    xchacha20_encrypt_in_place, HNONCE_LEN, XNONCE_LEN,
};
use proptest::prelude::*;

// ---------------------------------------------------------------------------
// Test-only hex helpers (no indexing, no panic-lint surfaces).
// ---------------------------------------------------------------------------

// `assert!(false)` is the deliberate hard stop for a transcription bug
// in the literals below (loud failure, exact message).
#[allow(clippy::assertions_on_constants)]
fn nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => {
            assert!(false, "test hex literal contains a non-hex digit: {b:#04x}");
            0
        }
    }
}

/// Hex string (whitespace ignored) → bytes. A malformed literal is a
/// test-authoring error, so failure is loud.
fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_graphic).collect();
    assert_eq!(
        digits.len() % 2,
        0,
        "test hex literal has an odd number of digits"
    );
    let mut out = Vec::with_capacity(digits.len() / 2);
    let mut it = digits.into_iter();
    while let (Some(a), Some(b)) = (it.next(), it.next()) {
        out.push((nibble(a) << 4) | nibble(b));
    }
    out
}

fn key_seq() -> [u8; KEY_LEN] {
    // The RFC's sequential key 00:01:..:1f (§2.3.2, §2.4.2).
    let mut key = [0u8; KEY_LEN];
    for (i, k) in key.iter_mut().enumerate() {
        *k = u8::try_from(i).expect("KEY_LEN fits u8");
    }
    key
}

fn nonce_zero() -> [u8; NONCE_LEN] {
    [0u8; NONCE_LEN]
}

/// The 375-byte IETF statement text shared by the A.2 #2 stream vector and
/// the A.3 #2/#3 MAC vectors.
fn ietf_text() -> &'static str {
    concat!(
        "Any submission t",
        "o the IETF inten",
        "ded by the Contr",
        "ibutor for publi",
        "cation as all or",
        " part of an IETF",
        " Internet-Draft ",
        "or RFC and any s",
        "tatement made wi",
        "thin the context",
        " of an IETF acti",
        "vity is consider",
        "ed an \"IETF Cont",
        "ribution\". Such ",
        "statements inclu",
        "de oral statemen",
        "ts in IETF sessi",
        "ons, as well as ",
        "written and elec",
        "tronic communica",
        "tions made at an",
        "y time or place,",
        " which are addre",
        "ssed to",
    )
}

/// The 127-byte Jabberwocky stanza shared by the A.2 #3 stream vector and
/// the A.3 #4 MAC vector.
fn jabberwocky() -> &'static str {
    concat!(
        "'Twas brillig, a",
        "nd the slithy to",
        "ves\nDid gyre and",
        " gimble in the w",
        "abe:\nAll mimsy w",
        "ere the borogove",
        "s,\nAnd the mome ",
        "raths outgrabe.",
    )
}

// ---------------------------------------------------------------------------
// §2.1 / §2.2 — the quarter round.
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_quarter_round_vector() {
    // §2.1.1
    let (mut a, mut b, mut c, mut d) = (
        0x1111_1111u32,
        0x0102_0304u32,
        0x9b8d_6f43u32,
        0x0123_4567u32,
    );
    quarter_round(&mut a, &mut b, &mut c, &mut d);
    assert_eq!(
        (a, b, c, d),
        (0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb)
    );
}

#[test]
fn rfc8439_quarter_round_on_state() {
    // §2.2.1: QUARTERROUND(2, 7, 8, 13) — exactly words 2, 7, 8, 13 change.
    let sample: [u32; 16] = [
        0x8795_31e0,
        0xc5ec_f37d,
        0x5164_61b1,
        0xc9a6_2f8a,
        0x44c2_0ef3,
        0x3390_af7f,
        0xd9fc_690b,
        0x2a5f_714c,
        0x5337_2767,
        0xb00a_5631,
        0x974c_541a,
        0x359e_9963,
        0x5c97_1061,
        0x3d63_1689,
        0x2098_d9d6,
        0x91db_d320,
    ];
    let mut state = sample;
    // QUARTERROUND(2, 7, 8, 13): the value form is the aliasing-free shape
    // for words living in one array (four disjoint `&mut` borrows of one
    // array in a single call are not borrowable).
    let (a, b, c, d) = quarter_round_values(state[2], state[7], state[8], state[13]);
    state[2] = a;
    state[7] = b;
    state[8] = c;
    state[13] = d;
    assert_eq!(state[2], 0xbdb8_86dc);
    assert_eq!(state[7], 0xcfac_afd2);
    assert_eq!(state[8], 0xe46b_ea80);
    assert_eq!(state[13], 0xccc0_7c79);
    for (i, (&got, &want)) in state.iter().zip(sample.iter()).enumerate() {
        if !matches!(i, 2 | 7 | 8 | 13) {
            assert_eq!(got, want, "word {i} must be untouched");
        }
    }
}

// ---------------------------------------------------------------------------
// §2.3.2 — the block function.
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_block_function_vector() {
    let block = chacha20_block(
        &key_seq(),
        1,
        &[
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ],
    );
    assert_eq!(
        block.as_slice(),
        hex(concat!(
            "10f1e7e4d13b5915",
            "500fdd1fa32071c4", // row 000
            "c7d1f4c733c06803",
            "0422aa9ac3d46c4e", // row 016
            "d2826446079faa09",
            "14c2d705d98b02a2", // row 032
            "b5129cd1de164eb9",
            "cbd083e8a2503c4e", // row 048
        ))
        .as_slice(),
    );
}

// ---------------------------------------------------------------------------
// Appendix A.1 — block-function edge vectors (zero keys, counter/nonce carry).
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_appendix_a_block_vectors() {
    let zero_key = [0u8; KEY_LEN];
    let zero_nonce = nonce_zero();

    // #1: zero key, zero nonce, counter 0.
    assert_eq!(
        chacha20_block(&zero_key, 0, &zero_nonce).as_slice(),
        hex(concat!(
            "76b8e0ada0f13d90405d6ae55386bd28", //
            "bdd219b8a08ded1aa836efcc8b770dc7", //
            "da41597c5157488d7724e03fb8d84a37", //
            "6a43b8f41518a11cc387b669b2ee6586", //
        ))
        .as_slice()
    );

    // #2: zero key, zero nonce, counter 1.
    assert_eq!(
        chacha20_block(&zero_key, 1, &zero_nonce).as_slice(),
        hex(concat!(
            "9f07e7be5551387a98ba977c732d080d", //
            "cb0f29a048e3656912c6533e32ee7aed", //
            "29b721769ce64e43d57133b074d839d5", //
            "31ed1f28510afb45ace10a1f4b794d6f", //
        ))
        .as_slice()
    );

    // #3: key = 00..01 (last byte 01), counter 1.
    let mut key3 = zero_key;
    key3[31] = 0x01;
    assert_eq!(
        chacha20_block(&key3, 1, &zero_nonce).as_slice(),
        hex(concat!(
            "3aeb5224ecf849929b9d828db1ced4dd", //
            "832025e8018b8160b82284f3c949aa5a", //
            "8eca00bbb4a73bdad192b5c42f73f2fd", //
            "4e273644c8b36125a64addeb006c13a0", //
        ))
        .as_slice()
    );

    // #4: key = 00 ff 00.. (second byte ff), counter 2.
    let mut key4 = zero_key;
    key4[1] = 0xff;
    assert_eq!(
        chacha20_block(&key4, 2, &zero_nonce).as_slice(),
        hex(concat!(
            "72d54dfbf12ec44b362692df94137f32", //
            "8fea8da73990265ec1bbbea1ae9af0ca", //
            "13b25aa26cb4a648cb9b9d1be65b2c09", //
            "24a66c54d545ec1b7374f4872e99f096", //
        ))
        .as_slice()
    );

    // #5: zero key, nonce = 00..02 (last byte 02), counter 0.
    let mut nonce5 = zero_nonce;
    nonce5[11] = 0x02;
    assert_eq!(
        chacha20_block(&zero_key, 0, &nonce5).as_slice(),
        hex(concat!(
            "c2c64d378cd536374ae204b9ef933fcd", //
            "1a8b2288b3dfa49672ab765b54ee27c7", //
            "8a970e0e955c14f3a88e741b97c286f7", //
            "5f8fc299e8148362fa198a39531bed6d", //
        ))
        .as_slice()
    );
}

// ---------------------------------------------------------------------------
// §2.4.2 — the stream cipher (Sunscreen), plus the self-inverse property.
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_stream_cipher_sunscreen() {
    let plaintext = concat!(
        "Ladies and Gentl",
        "emen of the clas",
        "s of '99: If I c",
        "ould offer you o",
        "nly one tip for ",
        "the future, suns",
        "creen would be i",
        "t.",
    );
    assert_eq!(plaintext.len(), 114);

    // §2.4.2's nonce: byte 7 carries the 0x4a of the RFC's example.
    let sunscreen_nonce = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];

    let mut data = plaintext.as_bytes().to_vec();
    encrypt_in_place(&key_seq(), 1, &sunscreen_nonce, &mut data).expect("in-bounds keystream");
    assert_eq!(
        data,
        hex(concat!(
            "6e2e359a2568f98041ba0728dd0d6981", //
            "e97e7aec1d4360c20a27afccfd9fae0b", //
            "f91b65c5524733ab8f593dabcd62b357", //
            "1639d624e65152ab8f530c359f0861d8", //
            "07ca0dbf500d6a6156a38e088a22b65e", //
            "52bc514d16ccf806818ce91ab7793736", //
            "5af90bbf74a35be6b40b8eedf2785e42", //
            "874d",                             //
        ))
    );

    // Decryption is the same operation (RFC 8439 §2.4): XOR twice = identity.
    encrypt_in_place(&key_seq(), 1, &sunscreen_nonce, &mut data).expect("in-bounds keystream");
    assert_eq!(data, plaintext.as_bytes());
}

// ---------------------------------------------------------------------------
// Appendix A.2 — stream-cipher vectors: zero plaintext, the IETF statement
// text (counter 1), 'Twas brillig (counter 42, full blocks + tail).
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_appendix_a_stream_vectors() {
    let zero_key = [0u8; KEY_LEN];
    let zero_nonce = nonce_zero();

    // #1: zero key + nonce, 64 zero bytes, counter 0 → the A.1 #1 keystream.
    let mut data = vec![0u8; BLOCK_LEN];
    encrypt_in_place(&zero_key, 0, &zero_nonce, &mut data).expect("in-bounds keystream");
    assert_eq!(
        data,
        hex(concat!(
            "76b8e0ada0f13d90405d6ae55386bd28", //
            "bdd219b8a08ded1aa836efcc8b770dc7", //
            "da41597c5157488d7724e03fb8d84a37", //
            "6a43b8f41518a11cc387b669b2ee6586", //
        ))
    );

    // #2: key = 00..01, nonce = 00..02, counter 1, the 375-byte IETF text.
    let mut key2 = zero_key;
    key2[31] = 0x01;
    let mut nonce2 = zero_nonce;
    nonce2[11] = 0x02;
    let plaintext2 = ietf_text();
    assert_eq!(plaintext2.len(), 375);
    let mut data = plaintext2.as_bytes().to_vec();
    encrypt_in_place(&key2, 1, &nonce2, &mut data).expect("in-bounds keystream");
    assert_eq!(
        data,
        hex(concat!(
            "a3fbf07df3fa2fde4f376ca23e827370", //
            "41605d9f4f4f57bd8cff2c1d4b7955ec", //
            "2a97948bd3722915c8f3d337f7d37005", //
            "0e9e96d647b7c39f56e031ca5eb6250d", //
            "4042e02785ececfa4b4bb5e8ead0440e", //
            "20b6e8db09d881a7c6132f420e527950", //
            "42bdfa7773d8a9051447b3291ce1411c", //
            "680465552aa6c405b7764d5e87bea85a", //
            "d00f8449ed8f72d0d662ab052691ca66", //
            "424bc86d2df80ea41f43abf937d3259d", //
            "c4b2d0dfb48a6c9139ddd7f76966e928", //
            "e635553ba76c5c879d7b35d49eb2e62b", //
            "0871cdac638939e25e8a1e0ef9d5280f", //
            "a8ca328b351c3c765989cbcf3daa8b6c", //
            "cc3aaf9f3979c92b3720fc88dc95ed84", //
            "a1be059c6499b9fda236e7e818b04b0b", //
            "c39c1e876b193bfe5569753f88128cc0", //
            "8aaa9b63d1a16f80ef2554d7189c411f", //
            "5869ca52c5b83fa36ff216b9c1d30062", //
            "bebcfd2dc5bce0911934fda79a86f6e6", //
            "98ced759c3ff9b6477338f3da4f9cd85", //
            "14ea9982ccafb341b2384dd902f3d1ab", //
            "7ac61dd29c6f21ba5b862f3730e37cfd", //
            "c4fd806c22f221",                   //
        ))
    );

    // #3: key 1c92..75c0, nonce = 00..02, counter 42, 'Twas brillig (127
    // bytes: seven full blocks plus a 15-byte tail).
    let mut key3 = [0u8; KEY_LEN];
    let key3_hex = hex(concat!(
        "1c9240a5eb55d38af333888604f6b5f0", //
        "473917c1402b80099dca5cbc207075c0", //
    ));
    key3.copy_from_slice(key3_hex.as_slice());
    let mut nonce3 = zero_nonce;
    nonce3[11] = 0x02;
    let plaintext3 = jabberwocky();
    assert_eq!(plaintext3.len(), 127);
    let mut data = plaintext3.as_bytes().to_vec();
    encrypt_in_place(&key3, 42, &nonce3, &mut data).expect("in-bounds keystream");
    assert_eq!(
        data,
        hex(concat!(
            "62e6347f95ed87a45ffae7426f27a1df", //
            "5fb69110044c0d73118effa95b01e5cf", //
            "166d3df2d721caf9b21e5fb14c616871", //
            "fd84c54f9d65b283196c7fe4f60553eb", //
            "f39c6402c42234e32a356b3e764312a6", //
            "1a5532055716ead6962568f87d3f3f77", //
            "04c6a8d1bcd1bf4d50d6154b6da731b1", //
            "87b58dfd728afa36757a797ac188d1",   //
        ))
    );
}

// ---------------------------------------------------------------------------
// REQ-021 companions: totality (no panic, no partial write on refusal) and
// the self-inverse property over arbitrary inputs.
// ---------------------------------------------------------------------------

#[test]
fn counter_exhaustion_is_typed_before_any_reused_keystream() {
    let key = key_seq();
    let mut data = vec![0u8; 2 * BLOCK_LEN];
    // Counter 2^32 - 1 is legal for the first block; the second must be
    // refused before it could emit a repeated keystream block.
    assert_eq!(
        encrypt_in_place(&key, u32::MAX, &nonce_zero(), &mut data),
        Err(ChaChaError::CounterExhausted)
    );
    // Nothing was written on the refused path.
    assert!(data.iter().all(|&b| b == 0));

    // One block at the counter max is the last legal block.
    let mut data = vec![0u8; BLOCK_LEN];
    encrypt_in_place(&key, u32::MAX, &nonce_zero(), &mut data).expect("last legal block");
    assert!(data.iter().any(|&b| b != 0));
}

proptest! {
    #[test]
    fn encrypt_in_place_is_involutive(
        data in proptest::collection::vec(any::<u8>(), 0..2048),
        counter in any::<u32>(),
        key_bytes in proptest::collection::vec(any::<u8>(), KEY_LEN),
        nonce_bytes in proptest::collection::vec(any::<u8>(), NONCE_LEN),
    ) {
        let mut key = [0u8; KEY_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        key.copy_from_slice(key_bytes.as_slice());
        nonce.copy_from_slice(nonce_bytes.as_slice());
        // In-bounds: < 2^32 blocks → the stream is total on this generator
        // (REQ-021) and XOR twice restores the caller's bytes (REQ-020's
        // property class, alongside the conformance vectors).
        let original = data.clone();
        let mut buf = data;
        encrypt_in_place(&key, counter, &nonce, &mut buf)
            .expect("counter below 2^32 blocks on this generator");
        encrypt_in_place(&key, counter, &nonce, &mut buf)
            .expect("counter below 2^32 blocks on this generator");
        prop_assert_eq!(buf, original);
    }
}

// ---------------------------------------------------------------------------
// §2.5.2 — the Poly1305 example vector (M2).
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_poly1305_example_vector() {
    let key = hex(concat!(
        "85d6be7857556d33", //
        "7f4452fe42d506a8", // r
        "0103808afb0db2fd", //
        "4abff6af4149f51b", // s
    ));
    let mut onetime = [0u8; ONETIME_KEY_LEN];
    onetime.copy_from_slice(key.as_slice());
    assert_eq!(
        poly1305_mac(b"Cryptographic Forum Research Group", &onetime).as_slice(),
        hex("a8061dc1305136c6c22b8baf0c0127a9").as_slice()
    );
}

// ---------------------------------------------------------------------------
// §2.6.2 — the Poly1305 key-generation vector (M2).
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_poly1305_key_gen_vector() {
    // §2.6.2's key is the §2.3.2 sequence shifted up by 0x80 (wrapping
    // arithmetic, no narrowing cast).
    let mut key = key_seq();
    for k in &mut key {
        *k = k.wrapping_add(0x80);
    }
    let nonce = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    ];
    assert_eq!(
        poly1305_key_gen(&key, &nonce).as_slice(),
        hex(concat!(
            "8ad5a08b905f81cc", //
            "815040274ab29471", //
            "a833b637e3fd0da5", //
            "08dbb8e2fdd1a646", //
        ))
        .as_slice()
    );
}

// ---------------------------------------------------------------------------
// Appendix A.3 — Poly1305 edge vectors #1–#11 (M2).
// ---------------------------------------------------------------------------

/// One A.3 row: `r || s` key as hex, message bytes, expected tag as hex.
fn a3_case(r_hex: &str, s_hex: &str, data: &[u8], tag_hex: &str) {
    let mut key = hex(r_hex);
    key.extend_from_slice(hex(s_hex).as_slice());
    let mut onetime = [0u8; ONETIME_KEY_LEN];
    onetime.copy_from_slice(key.as_slice());
    let tag = poly1305_mac(data, &onetime);
    assert_eq!(tag.as_slice(), hex(tag_hex).as_slice(), "A.3 case failed");
}

#[test]
fn rfc8439_appendix_a_poly1305_vectors() {
    // #1: zero key, 64 zero bytes → zero tag.
    a3_case(
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        &[0u8; 64],
        "00000000000000000000000000000000",
    );

    // #2: r = 0 (the RFC's weak-key note) → tag == s whatever the text.
    a3_case(
        "00000000000000000000000000000000",
        "36e5f6b5c5e06070f0efca96227a863e",
        ietf_text().as_bytes(),
        "36e5f6b5c5e06070f0efca96227a863e",
    );

    // #3: s = 0, r carries the key → the text matters.
    a3_case(
        "36e5f6b5c5e06070f0efca96227a863e",
        "00000000000000000000000000000000",
        ietf_text().as_bytes(),
        "f3477e7cd95417af89a6b8794c310cf0",
    );

    // #4: Jabberwocky stanza (127 bytes: seven full blocks + tail).
    a3_case(
        "1c9240a5eb55d38af333888604f6b5f0",
        "473917c1402b80099dca5cbc207075c0",
        jabberwocky().as_bytes(),
        "4541669a7eaaee61e708dc7cbcc5eb62",
    );

    // #5: partial reduction must fully reduce (r = 2, all-ones block).
    a3_case(
        "02000000000000000000000000000000",
        "00000000000000000000000000000000",
        &hex("ffffffffffffffffffffffffffffffff"),
        "03000000000000000000000000000000",
    );

    // #6: s addition wraps mod 2^128.
    a3_case(
        "02000000000000000000000000000000",
        "ffffffffffffffffffffffffffffffff",
        &hex("02000000000000000000000000000000"),
        "03000000000000000000000000000000",
    );

    // #7: all-ones data limb with carry from the lower limb.
    a3_case(
        "01000000000000000000000000000000",
        "00000000000000000000000000000000",
        &hex(concat!(
            "ffffffffffffffffffffffffffffffff",
            "f0ffffffffffffffffffffffffffffff",
            "11000000000000000000000000000000",
        )),
        "05000000000000000000000000000000",
    );

    // #8: polynomial part exactly 2^130 − 5 → zero after full reduction.
    a3_case(
        "01000000000000000000000000000000",
        "00000000000000000000000000000000",
        &hex(concat!(
            "ffffffffffffffffffffffffffffffff",
            "fbfefefefefefefefefefefefefefefe",
            "01010101010101010101010101010101",
        )),
        "00000000000000000000000000000000",
    );

    // #9: polynomial part exactly 2^130 − 6.
    a3_case(
        "02000000000000000000000000000000",
        "00000000000000000000000000000000",
        &hex("fdffffffffffffffffffffffffffffff"),
        "faffffffffffffffffffffffffffffff",
    );

    // #10: 5·H+L-type reduction with a 131-bit intermediate.
    a3_case(
        "01000000000000000400000000000000",
        "00000000000000000000000000000000",
        &hex(concat!(
            "e33594d7505e43b90000000000000000",
            "3394d7505e4379cd0100000000000000",
            "00000000000000000000000000000000",
            "01000000000000000000000000000000",
        )),
        "14000000000000005500000000000000",
    );

    // #11: 5·H+L-type reduction with a 131-bit final result.
    a3_case(
        "01000000000000000400000000000000",
        "00000000000000000000000000000000",
        &hex(concat!(
            "e33594d7505e43b90000000000000000",
            "3394d7505e4379cd0100000000000000",
            "00000000000000000000000000000000",
        )),
        "13000000000000000000000000000000",
    );
}

// ---------------------------------------------------------------------------
// M2 properties: the empty message authenticates to `s`, and the RFC's
// weak-key note (r = 0 → tag == s for ANY message) holds generally.
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn empty_message_authenticates_to_s(key_bytes in proptest::collection::vec(any::<u8>(), ONETIME_KEY_LEN)) {
        let mut key = [0u8; ONETIME_KEY_LEN];
        key.copy_from_slice(key_bytes.as_slice());
        // The expected tag is the key's `s` half (its last 16 bytes).
        let mut want = [0u8; TAG_LEN];
        for (w, &k) in want.iter_mut().zip(key.iter().skip(ONETIME_KEY_LEN - TAG_LEN)) {
            *w = k;
        }
        prop_assert_eq!(poly1305_mac(&[], &key), want);
    }

    #[test]
    fn zero_r_authenticates_to_s_for_any_message(
        msg in proptest::collection::vec(any::<u8>(), 0..256),
        s_bytes in proptest::collection::vec(any::<u8>(), TAG_LEN),
    ) {
        let mut key = [0u8; ONETIME_KEY_LEN];
        for (k, &s) in key.iter_mut().skip(ONETIME_KEY_LEN - TAG_LEN).zip(s_bytes.iter()) {
            *k = s;
        }
        let mut want = [0u8; TAG_LEN];
        want.copy_from_slice(s_bytes.as_slice());
        prop_assert_eq!(poly1305_mac(&msg, &key), want);
    }
}

// ---------------------------------------------------------------------------
// M3 shared texts and keys.
// ---------------------------------------------------------------------------

/// The 114-byte Sunscreen text: §2.4.2's stream plaintext and §2.8.2's
/// AEAD plaintext are the same bytes (checked against both vector sets).
fn sunscreen_text() -> &'static str {
    concat!(
        "Ladies and Gentl",
        "emen of the clas",
        "s of '99: If I c",
        "ould offer you o",
        "nly one tip for ",
        "the future, suns",
        "creen would be i",
        "t.",
    )
}

/// The 265-byte A.5 plaintext, including its two non-ASCII bytes: the
/// RFC's curly quotes around "work in progress" (`U+201C`/`U+201D`).
/// Written as 16-byte rows like the `ietf_text` helper above.
fn drafts_text() -> String {
    concat!(
        "Internet-Drafts ",
        "are draft docume",
        "nts valid for a ",
        "maximum of six m",
        "onths and may be",
        " updated, replac",
        "ed, or obsoleted",
        " by other docume",
        "nts at any time.",
        " It is inappropr",
        "iate to use Inte",
        "rnet-Drafts as r",
        "eference materia",
        "l or to cite the",
        "m other than as ",
        "/\u{201c}work in prog",
        "ress./\u{201d}",
    )
    .to_string()
}

/// §2.8.2's key (`80..9f`) and nonce (`constant 07 00 00 00`, IV `40..47`).
fn aead_282_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    for (i, k) in key.iter_mut().enumerate() {
        *k = 0x80 + u8::try_from(i).expect("KEY_LEN fits u8");
    }
    key
}

fn aead_282_nonce() -> [u8; NONCE_LEN] {
    [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ]
}

fn aead_282_aad() -> Vec<u8> {
    hex("50515253c0c1c2c3c4c5c6c7")
}

// ---------------------------------------------------------------------------
// §2.8.2 — AEAD encryption (Sunscreen, 12-byte AAD).
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_2_8_2_aead_encrypt() {
    let plaintext = sunscreen_text();
    assert_eq!(plaintext.len(), 114);
    let key = aead_282_key();
    let nonce = aead_282_nonce();
    let aad = aead_282_aad();

    // The §2.8.2 key-setup intermediate: the one-time key is the
    // counter-zero block's first 32 bytes (§2.6.1).
    assert_eq!(
        poly1305_key_gen(&key, &nonce).as_slice(),
        hex(concat!(
            "7bac2b252db447af09b67a55a4e95584",
            "0ae1d6731075d9eb2a9375783ed553ff",
        ))
        .as_slice()
    );

    let mut data = plaintext.as_bytes().to_vec();
    let tag =
        aead_encrypt_in_place(&key, &nonce, &aad, &mut data).expect("in-bounds AEAD encryption");
    assert_eq!(
        data,
        hex(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2",
            "a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b",
            "1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58",
            "fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b",
            "6116",
        ))
    );
    // The §2.8.2 tag: `1ae1:0b59:4f09:e26a:7e90:2ecb:d060:0691`.
    assert_eq!(
        tag.as_slice(),
        hex("1ae10b594f09e26a7e902ecbd0600691").as_slice()
    );
}

// ---------------------------------------------------------------------------
// Appendix A.5 — AEAD decryption (265-byte Internet-Drafts message).
// ---------------------------------------------------------------------------

#[test]
fn rfc8439_a5_aead_decrypt() {
    let key = hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0");
    let mut key_arr = [0u8; KEY_LEN];
    key_arr.copy_from_slice(&key);
    let nonce: [u8; NONCE_LEN] = [
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];
    let aad = hex("f33388860000000000004e91");
    let tag = hex("eead9d67890cbb22392336fea1851f38");
    let mut tag_arr = [0u8; TAG_LEN];
    tag_arr.copy_from_slice(&tag);

    let mut data = hex(concat!(
        "64a0861575861af460f062c79be643bd",
        "5e805cfd345cf389f108670ac76c8cb2",
        "4c6cfc18755d43eea09ee94e382d26b0",
        "bdb7b73c321b0100d4f03b7f355894cf",
        "332f830e710b97ce98c8a84abd0b9481",
        "14ad176e008d33bd60f982b1ff37c855",
        "9797a06ef4f0ef61c186324e2b350638",
        "3606907b6a7c02b0f9f6157b53c867e4",
        "b9166c767b804d46a59b5216cde7a4e9",
        "9040c5a40433225ee282a1b0a06c523e",
        "af4534d7f83fa1155b0047718cbc546a",
        "0d072b04b3564eea1b422273f548271a",
        "0bb2316053fa76991955ebd63159434e",
        "cebb4e466dae5a1073a6727627097a10",
        "49e617d91d361094fa68f0ff77987130",
        "305beaba2eda04df997b714d6c6f2c29",
        "a6ad5cb4022b02709b",
    ));
    assert_eq!(data.len(), 265);

    aead_decrypt_in_place(&key_arr, &nonce, &aad, &mut data, &tag_arr)
        .expect("valid A.5 tag decrypts");
    let plaintext = drafts_text();
    assert_eq!(plaintext.len(), 265);
    assert_eq!(data, plaintext.as_bytes());

    // The vector only runs decrypt; re-encrypting the recovered plaintext
    // under the same parameters must reproduce the RFC's ciphertext and
    // tag — a second pin on the §2.8.1 composition (REQ-020).
    let tag2 = aead_encrypt_in_place(&key_arr, &nonce, &aad, &mut data).expect("in-bounds AEAD");
    assert_eq!(tag2, tag_arr);
}

// ---------------------------------------------------------------------------
// M3 misuse suite (REQ-021): every refusal is typed, and a failed decrypt
// leaves the buffer bit-identical — verify-before-decrypt (A.5 order).
// ---------------------------------------------------------------------------

/// Encrypt the §2.8.2 parameters; the tamper tests mutate the copies.
fn aead_282_sealed() -> (Vec<u8>, [u8; TAG_LEN]) {
    let key = aead_282_key();
    let nonce = aead_282_nonce();
    let aad = aead_282_aad();
    let mut data = sunscreen_text().as_bytes().to_vec();
    let tag =
        aead_encrypt_in_place(&key, &nonce, &aad, &mut data).expect("in-bounds AEAD encryption");
    (data, tag)
}

/// A failed decrypt must refuse typed AND leave the input buffer alone.
fn refused_untouched(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut Vec<u8>,
    tag: &[u8; TAG_LEN],
) {
    let before = buf.clone();
    assert_eq!(
        aead_decrypt_in_place(key, nonce, aad, buf, tag),
        Err(AeadError::AuthenticationFailed)
    );
    assert_eq!(*buf, before, "failed decrypt must not touch the buffer");
}

#[test]
fn aead_tampering_is_typed_and_leaves_buffer_untouched() {
    let key = aead_282_key();
    let nonce = aead_282_nonce();
    let aad = aead_282_aad();
    let (ciphertext, tag) = aead_282_sealed();

    // One flipped tag bit.
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    refused_untouched(&key, &nonce, &aad, &mut ciphertext.clone(), &bad_tag);

    // Two flipped bits with the SAME xor value: the `| → ^` mutant on the
    // constant-time accumulator cancels these and would wrongly accept —
    // this case kills it (see `tags_equal`'s mutation note).
    let mut double_tag = tag;
    double_tag[0] ^= 0x01;
    double_tag[1] ^= 0x01;
    refused_untouched(&key, &nonce, &aad, &mut ciphertext.clone(), &double_tag);

    // Flipped ciphertext bits (first byte, last byte).
    let mut bad_ct = ciphertext.clone();
    bad_ct[0] ^= 0x01;
    refused_untouched(&key, &nonce, &aad, &mut bad_ct, &tag);
    let mut bad_ct = ciphertext.clone();
    let last = bad_ct.len() - 1;
    bad_ct[last] ^= 0x80;
    refused_untouched(&key, &nonce, &aad, &mut bad_ct, &tag);

    // Flipped AAD bit, and wrong-length (empty) AAD.
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x01;
    refused_untouched(&key, &nonce, &bad_aad, &mut ciphertext.clone(), &tag);
    refused_untouched(&key, &nonce, &[], &mut ciphertext.clone(), &tag);

    // Wrong key, wrong nonce (one bit each).
    let mut bad_key = key;
    bad_key[0] ^= 0x01;
    refused_untouched(&bad_key, &nonce, &aad, &mut ciphertext.clone(), &tag);
    let mut bad_nonce = nonce;
    bad_nonce[NONCE_LEN - 1] ^= 0x01;
    refused_untouched(&key, &bad_nonce, &aad, &mut ciphertext.clone(), &tag);
}

#[test]
fn aead_empty_message_roundtrip() {
    // Empty body, empty AAD: the MAC covers only the length block, and
    // the round trip is still the identity (REQ-020).
    let key = aead_282_key();
    let nonce = aead_282_nonce();
    let mut data = Vec::new();
    let tag = aead_encrypt_in_place(&key, &nonce, &[], &mut data).expect("empty AEAD encrypts");
    assert_eq!(data, Vec::<u8>::new());
    aead_decrypt_in_place(&key, &nonce, &[], &mut data, &tag).expect("empty AEAD decrypts");
    assert_eq!(data, Vec::<u8>::new());
    // ...but not under a different AAD.
    refused_untouched(&key, &nonce, &[0x00], &mut data.clone(), &tag);
}

/// The 304-byte dhole text: the A.2 stream-cipher plaintext (counters 0
/// and 1 share it). 19 rows of 16, transcribed from the draft's ASCII
/// column and checked against the A.3.2 hex (`54686520...696461652e`).
fn dhole_text() -> &'static str {
    concat!(
        "The dhole (prono",
        "unced \"dole\") is",
        " also known as t",
        "he Asiatic wild ",
        "dog, red dog, an",
        "d whistling dog.",
        " It is about the",
        " size of a Germa",
        "n shepherd but l",
        "ooks more like a",
        " long-legged fox",
        ". This highly el",
        "usive and skille",
        "d jumper is clas",
        "sified with wolv",
        "es, coyotes, jac",
        "kals, and foxes ",
        "in the taxonomic",
        " family Canidae.",
    )
}

/// The A.1 AEAD nonce (`40..57`, note the trailing `57`) and the A.2
/// stream nonce (`40..56,58` — the draft's last byte is `0x58`, not a
/// sequence continuation; transcribed exactly, REQ-020).
fn x_a1_nonce() -> [u8; XNONCE_LEN] {
    let mut nonce = [0u8; XNONCE_LEN];
    for (i, n) in nonce.iter_mut().enumerate() {
        *n = 0x40 + u8::try_from(i).expect("XNONCE_LEN fits u8");
    }
    nonce[XNONCE_LEN - 1] = 0x57;
    nonce
}

fn x_a2_nonce() -> [u8; XNONCE_LEN] {
    let mut nonce = x_a1_nonce();
    nonce[XNONCE_LEN - 1] = 0x58;
    nonce
}

// ---------------------------------------------------------------------------
// §2.2.1 — the HChaCha20 block function.
// ---------------------------------------------------------------------------

#[test]
fn draft_hchacha20_vector() {
    // Key 00:01:..:1f, nonce 00:00:00:09:00:00:00:4a:…:31:41:59:27.
    let nonce: [u8; HNONCE_LEN] = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59,
        0x27,
    ];
    // The subkey is rows 0 and 3 of the after-rounds state (§3.1: the
    // output indices are the public inputs). A feed-forward `+ initial`
    // (the `chacha20_block` shape) would add the constants into row 0
    // and fail here — this vector pins the no-feed-forward rule.
    assert_eq!(
        hchacha20(&key_seq(), &nonce).as_slice(),
        hex(concat!(
            "82413b4227b27bfed30e42508a877d73",
            "a0f9e4d58a74a853c12ec41326d3ecdc",
        ))
        .as_slice()
    );
}

// ---------------------------------------------------------------------------
// A.1 — AEAD_XChaCha20_Poly1305 (Sunscreen, 12-byte AAD).
// ---------------------------------------------------------------------------

#[test]
fn draft_a1_xchacha20poly1305_aead() {
    let key = aead_282_key();
    let xnonce = x_a1_nonce();
    let aad = aead_282_aad();
    assert_eq!(sunscreen_text().len(), 114);

    // The derivation chain, pinned at its middle link: subkey from the
    // nonce's first 16 bytes, then the M3 one-time-key from the subkey
    // and `00..00 || nonce[16..24]` — the draft's Poly1305 Key.
    let mut hnonce = [0u8; HNONCE_LEN];
    hnonce.copy_from_slice(&xnonce[..HNONCE_LEN]);
    let subkey = hchacha20(&key, &hnonce);
    let mut subnonce = [0u8; NONCE_LEN];
    subnonce[4..].copy_from_slice(&xnonce[HNONCE_LEN..]);
    assert_eq!(
        poly1305_key_gen(&subkey, &subnonce).as_slice(),
        hex("7b191f80f361f099094f6f4b8fb97df847cc6873a8f2b190dd73807183f907d5").as_slice()
    );

    let mut data = sunscreen_text().as_bytes().to_vec();
    let tag = xchacha20_aead_encrypt_in_place(&key, &xnonce, &aad, &mut data)
        .expect("in-bounds XChaCha20-Poly1305 encryption");
    assert_eq!(
        data,
        hex(concat!(
            "bd6d179d3e83d43b9576579493c0e939",
            "572a1700252bfaccbed2902c21396cbb",
            "731c7f1b0b4aa6440bf3a82f4eda7e39",
            "ae64c6708c54c216cb96b72e1213b452",
            "2f8c9ba40db5d945b11b69b982c1bb9e",
            "3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13",
            "b52e",
        ))
    );
    assert_eq!(
        tag.as_slice(),
        hex("c0875924c1c7987947deafd8780acf49").as_slice()
    );

    // Decrypt inverts (the draft only runs encrypt; REQ-020 pins the
    // round trip through the same parameters).
    xchacha20_aead_decrypt_in_place(&key, &xnonce, &aad, &mut data, &tag)
        .expect("own output decrypts");
    assert_eq!(data, sunscreen_text().as_bytes());
}

// ---------------------------------------------------------------------------
// A.2 — XChaCha20 stream cipher, counters 0 and 1 (dhole text).
// ---------------------------------------------------------------------------

#[test]
fn draft_a2_xchacha20_counter0() {
    let plaintext = dhole_text();
    assert_eq!(plaintext.len(), 304);
    let key = aead_282_key();
    let xnonce = x_a2_nonce();

    // Encrypting zeros yields the keystream (M1's A.1 #1 technique).
    let mut keystream = vec![0u8; plaintext.len()];
    xchacha20_encrypt_in_place(&key, 0, &xnonce, &mut keystream)
        .expect("in-bounds XChaCha20 keystream");
    assert_eq!(
        keystream,
        hex(concat!(
            "1131ce9a2a20ae0d67c8935c7789fa10",
            "25c9e5bb720fb96f11354fb97af0bd9a",
            "adec0863ba60cac8582c48f86cdfc48ed",
            "d46a48642c5de62ccf11c7b21bf337d",
            "29624b4b1b140ace53740e405b2168540",
            "fd7d630c1f536fecd722fc3cddba7f4",
            "cca98cf9e47e5e64d115450f9b125b54",
            "449ff76141ca620a1f9cfcab2a1a8a25",
            "5e766a5266b878846120ea64ad99aa47",
            "9471e63befcbd37cd1c22a221fe46221",
            "5cf32c74895bf505863ccddd48f62916",
            "dc6521f1ec50a5ae08903aa259d9bf60",
            "7cd8026fba548604f1b6072d91bc9124",
            "3a5b845f7fd171b02edc5a0a84cf28dd",
            "241146bc376e3f48df5e7fee1d11048c",
            "190a3d3deb0feb64b42d9c6fdeee290f",
            "a0e6ae2c26c0249ea8c181f7e2ffd100",
            "cbe5fd3c4f8271d62b15330cb8fdcf00",
            "b3df507ca8c924f7017b7e712d15a2eb",
        ))
    );

    let mut data = plaintext.as_bytes().to_vec();
    xchacha20_encrypt_in_place(&key, 0, &xnonce, &mut data).expect("in-bounds XChaCha20");
    assert_eq!(
        data,
        hex(concat!(
            "4559abba4e48c16102e8bb2c05e6947f",
            "50a786de162f9b0b7e592a9b53d0d4e9",
            "8d8d6410d540a1a6375b26d80dace4fa",
            "b52384c731acbf16a5923c0c48d3575d",
            "4d0d2c673b666faa731061277701093a",
            "6bf7a158a8864292a41c48e3a9b4c0da",
            "ece0f8d98d0d7e05b37a307bbb663331",
            "64ec9e1b24ea0d6c3ffddcec4f68e744",
            "3056193a03c810e11344ca06d8ed8a2b",
            "fb1e8d48cfa6bc0eb4e2464b74814240",
            "7c9f431aee769960e15ba8b96890466ef",
            "2457599852385c661f752ce20f9da0c",
            "09ab6b19df74e76a95967446f8d0fd41",
            "5e7bee2a12a114c20eb5292ae7a349ae",
            "577820d5520a1f3fb62a17ce6a7e68fa",
            "7c79111d8860920bc048ef43fe84486c",
            "cb87c25f0ae045f0cce1e7989a9aa220",
            "a28bdd4827e751a24a6d5c62d790a663",
            "93b93111c1a55dd7421a10184974c7c5",
        ))
    );

    // Stream decryption is the same operation (draft §2.3.1).
    xchacha20_encrypt_in_place(&key, 0, &xnonce, &mut data).expect("in-bounds XChaCha20");
    assert_eq!(data, plaintext.as_bytes());
}

#[test]
fn draft_a2_xchacha20_counter1() {
    let plaintext = dhole_text();
    assert_eq!(plaintext.len(), 304);
    let key = aead_282_key();
    let xnonce = x_a2_nonce();

    // Counter 1 starts at the stream's second block: the first 64 bytes
    // repeat counter 0's rows `010`–`040` (cross-pinned between the two
    // vectors, not just against the hex).
    let mut keystream = vec![0u8; plaintext.len()];
    xchacha20_encrypt_in_place(&key, 1, &xnonce, &mut keystream)
        .expect("in-bounds XChaCha20 keystream");
    assert_eq!(
        keystream,
        hex(concat!(
            "29624b4b1b140ace53740e405b2168540",
            "fd7d630c1f536fecd722fc3cddba7f4",
            "cca98cf9e47e5e64d115450f9b125b54",
            "449ff76141ca620a1f9cfcab2a1a8a25",
            "5e766a5266b878846120ea64ad99aa47",
            "9471e63befcbd37cd1c22a221fe46221",
            "5cf32c74895bf505863ccddd48f62916",
            "dc6521f1ec50a5ae08903aa259d9bf60",
            "7cd8026fba548604f1b6072d91bc9124",
            "3a5b845f7fd171b02edc5a0a84cf28dd",
            "241146bc376e3f48df5e7fee1d11048c",
            "190a3d3deb0feb64b42d9c6fdeee290f",
            "a0e6ae2c26c0249ea8c181f7e2ffd100",
            "cbe5fd3c4f8271d62b15330cb8fdcf00",
            "b3df507ca8c924f7017b7e712d15a2eb",
            "5c50484451e54e1b4b995bd8fdd94597",
            "bb94d7af0b2c04df10ba0890899ed929",
            "3a0f55b8bafa999264035f1d4fbe7fe0",
            "aafa109a62372027e50e10cdfecca127",
        ))
    );

    let mut data = plaintext.as_bytes().to_vec();
    xchacha20_encrypt_in_place(&key, 1, &xnonce, &mut data).expect("in-bounds XChaCha20");
    assert_eq!(
        data,
        hex(concat!(
            "7d0a2e6b7f7c65a236542630294e063b",
            "7ab9b555a5d5149aa21e4ae1e4fbce87",
            "ecc8e08a8b5e350abe622b2ffa617b20",
            "2cfad72032a3037e76ffdcdc4376ee05",
            "3a190d7e46ca1de04144850381b9cb29",
            "f051915386b8a710b8ac4d027b8b050f",
            "7cba5854e028d564e453b8a968824173",
            "fc16488b8970cac828f11ae53cabd201",
            "12f87107df24ee6183d2274fe4c8b148",
            "5534ef2c5fbc1ec24bfc3663efaa08bc",
            "047d29d25043532db8391a8a3d776bf4",
            "372a6955827ccb0cdd4af403a7ce4c63",
            "d595c75a43e045f0cce1f29c8b93bd65",
            "afc5974922f214a40b7c402cdb91ae73",
            "c0b63615cdad0480680f16515a7ace9d",
            "39236464328a37743ffc28f4ddb324f4",
            "d0f5bbdc270c65b1749a6efff1fbaa09",
            "536175ccd29fb9e6057b307320d31683",
            "8a9c71f70b5b5907a66f7ea49aadc409",
        ))
    );
}

// ---------------------------------------------------------------------------
// M4 misuse suite (REQ-021): both nonce halves are pinned, and a failed
// X-decrypt leaves the buffer bit-identical (M3's verify-before-decrypt).
// ---------------------------------------------------------------------------

/// Encrypt the A.1 parameters; the tamper tests mutate the copies.
fn x_a1_sealed() -> ([u8; XNONCE_LEN], Vec<u8>, [u8; TAG_LEN]) {
    let key = aead_282_key();
    let xnonce = x_a1_nonce();
    let aad = aead_282_aad();
    let mut data = sunscreen_text().as_bytes().to_vec();
    let tag = xchacha20_aead_encrypt_in_place(&key, &xnonce, &aad, &mut data)
        .expect("in-bounds XChaCha20-Poly1305 encryption");
    (xnonce, data, tag)
}

#[test]
fn xchacha_tampering_is_typed_and_leaves_buffer_untouched() {
    let key = aead_282_key();
    let aad = aead_282_aad();
    let (xnonce, ciphertext, tag) = x_a1_sealed();

    let refused = |key: &[u8; KEY_LEN],
                   xnonce: &[u8; XNONCE_LEN],
                   aad: &[u8],
                   buf: &mut Vec<u8>,
                   tag: &[u8; TAG_LEN]| {
        let before = buf.clone();
        assert_eq!(
            xchacha20_aead_decrypt_in_place(key, xnonce, aad, buf, tag),
            Err(AeadError::AuthenticationFailed)
        );
        assert_eq!(*buf, before, "failed decrypt must not touch the buffer");
    };

    // Flips in the HChaCha half (first 16 bytes) re-derive the subkey.
    let mut bad_first = xnonce;
    bad_first[0] ^= 0x01;
    refused(&key, &bad_first, &aad, &mut ciphertext.clone(), &tag);
    // Flips in the ChaCha half (last 8 bytes) re-derive the sub-nonce.
    let mut bad_last = xnonce;
    bad_last[XNONCE_LEN - 1] ^= 0x01;
    refused(&key, &bad_last, &aad, &mut ciphertext.clone(), &tag);
    // A swapped-halves confusion (first 8 ↔ last 8) is not a valid nonce.
    let mut swapped = xnonce;
    swapped[..8].copy_from_slice(&xnonce[XNONCE_LEN - 8..]);
    swapped[XNONCE_LEN - 8..].copy_from_slice(&xnonce[..8]);
    refused(&key, &swapped, &aad, &mut ciphertext.clone(), &tag);

    // The M3 tamper classes carry over: tag, body, AAD, key.
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    refused(&key, &xnonce, &aad, &mut ciphertext.clone(), &bad_tag);
    let mut bad_ct = ciphertext.clone();
    bad_ct[0] ^= 0x01;
    refused(&key, &xnonce, &aad, &mut bad_ct, &tag);
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x01;
    refused(&key, &xnonce, &bad_aad, &mut ciphertext.clone(), &tag);
    let mut bad_key = key;
    bad_key[KEY_LEN - 1] ^= 0x01;
    refused(&bad_key, &xnonce, &aad, &mut ciphertext.clone(), &tag);
}

#[test]
fn xchacha_subkey_halves_are_independent() {
    // The draft's §2.1 argument as a test: reusing the last 8 nonce bytes
    // under a different first 16 still re-derives a fresh subkey (and
    // vice versa) — either half alone carries no reuse hazard.
    let key = aead_282_key();
    let xnonce = x_a1_nonce();
    let mut first = [0u8; HNONCE_LEN];
    first.copy_from_slice(&xnonce[..HNONCE_LEN]);
    let base = hchacha20(&key, &first);
    let mut other_first = first;
    other_first[0] ^= 0x01;
    assert_ne!(hchacha20(&key, &other_first), base);
    let mut other_key = key;
    other_key[0] ^= 0x01;
    assert_ne!(hchacha20(&other_key, &first), base);
}

proptest! {
    #[test]
    fn aead_encrypt_decrypt_roundtrip(
        msg in proptest::collection::vec(any::<u8>(), 0..300),
        aad in proptest::collection::vec(any::<u8>(), 0..32),
        key_bytes in proptest::collection::vec(any::<u8>(), KEY_LEN),
        nonce_bytes in proptest::collection::vec(any::<u8>(), NONCE_LEN),
    ) {
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(key_bytes.as_slice());
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(nonce_bytes.as_slice());
        let mut data = msg.clone();
        let tag = aead_encrypt_in_place(&key, &nonce, &aad, &mut data)
            .expect("in-bounds AEAD encryption");
        // Exact-output vectors above pin that encryption runs; here the
        // round trip pins that decrypt inverts it (no `ct != pt` spot
        // check: an all-zero keystream, however improbable, would flake).
        aead_decrypt_in_place(&key, &nonce, &aad, &mut data, &tag)
            .expect("own output decrypts");
        // A tampered tag never validates (REQ-021).
        let mut bad_tag = tag;
        bad_tag[0] = bad_tag[0].wrapping_add(1);
        let mut tampered = data.clone();
        prop_assert_eq!(
            aead_decrypt_in_place(&key, &nonce, &aad, &mut tampered, &bad_tag),
            Err(AeadError::AuthenticationFailed)
        );
        prop_assert_eq!(data, msg);
    }
}

proptest! {
    #[test]
    fn xchacha20_aead_encrypt_decrypt_roundtrip(
        msg in proptest::collection::vec(any::<u8>(), 0..300),
        aad in proptest::collection::vec(any::<u8>(), 0..32),
        key_bytes in proptest::collection::vec(any::<u8>(), KEY_LEN),
        xnonce_bytes in proptest::collection::vec(any::<u8>(), XNONCE_LEN),
    ) {
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(key_bytes.as_slice());
        let mut xnonce = [0u8; XNONCE_LEN];
        xnonce.copy_from_slice(xnonce_bytes.as_slice());
        let mut data = msg.clone();
        let tag = xchacha20_aead_encrypt_in_place(&key, &xnonce, &aad, &mut data)
            .expect("in-bounds XChaCha20-Poly1305 encryption");
        // Exact-output vectors above pin that encryption runs; here the
        // round trip pins that decrypt inverts it (REQ-020).
        xchacha20_aead_decrypt_in_place(&key, &xnonce, &aad, &mut data, &tag)
            .expect("own output decrypts");
        // A tampered tag never validates (REQ-021).
        let mut bad_tag = tag;
        bad_tag[0] = bad_tag[0].wrapping_add(1);
        let mut tampered = data.clone();
        prop_assert_eq!(
            xchacha20_aead_decrypt_in_place(&key, &xnonce, &aad, &mut tampered, &bad_tag),
            Err(AeadError::AuthenticationFailed)
        );
        prop_assert_eq!(data, msg);
    }

    #[test]
    fn xchacha20_stream_encrypt_decrypt_roundtrip(
        msg in proptest::collection::vec(any::<u8>(), 0..300),
        key_bytes in proptest::collection::vec(any::<u8>(), KEY_LEN),
        xnonce_bytes in proptest::collection::vec(any::<u8>(), XNONCE_LEN),
        counter in any::<u32>(),
    ) {
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(key_bytes.as_slice());
        let mut xnonce = [0u8; XNONCE_LEN];
        xnonce.copy_from_slice(xnonce_bytes.as_slice());
        // Short messages always fit past any counter; over-long ones
        // refuse typed before any byte emits (REQ-021) — both are total.
        let mut data = msg.clone();
        match xchacha20_encrypt_in_place(&key, counter, &xnonce, &mut data) {
            Ok(()) => {
                prop_assert_eq!(
                    xchacha20_encrypt_in_place(&key, counter, &xnonce, &mut data),
                    Ok(())
                );
                prop_assert_eq!(data, msg);
            }
            Err(ChaChaError::CounterExhausted) => prop_assert_eq!(data, msg),
        }
    }
}
