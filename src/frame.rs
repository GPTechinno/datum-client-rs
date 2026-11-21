//! Frames: a 4-byte header, then the command's bytes.
//!
//! The header is a little-endian word: the command length in bits 21:0, then flags (bit 24
//! signed, bit 25 sealed to a public key, bit 26 encrypted on the session channel) and the
//! protocol command in bits 31:27. On the wire each header is XORed with a key that changes
//! after every header, in each direction ([`HeaderKeys`]).

use crate::crypto::{NONCE_LEN, Nonce};

/// Longest command (2^22 - 1 bytes).
pub const MAX_COMMAND_LEN: usize = (1 << 22) - 1;
pub const HEADER_LEN: usize = 4;

/// Protocol commands.
pub const CMD_HANDSHAKE: u8 = 1;
pub const CMD_HANDSHAKE_RESPONSE: u8 = 2;
pub const CMD_MINING: u8 = 5;
pub const CMD_INFO: u8 = 7;

/// Key the first header the client sends is XORed with.
const FIRST_SEND_KEY: u32 = 0xDC87_1829;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Header {
    pub len: u32,
    pub signed: bool,
    /// Sealed to the recipient's public key.
    pub sealed: bool,
    /// Encrypted with the session's shared key.
    pub encrypted: bool,
    pub command: u8,
}

impl Header {
    pub fn to_word(self) -> u32 {
        (self.len & MAX_COMMAND_LEN as u32)
            | u32::from(self.signed) << 24
            | u32::from(self.sealed) << 25
            | u32::from(self.encrypted) << 26
            | u32::from(self.command & 0x1f) << 27
    }

    pub fn from_word(w: u32) -> Self {
        Header {
            len: w & MAX_COMMAND_LEN as u32,
            signed: w >> 24 & 1 != 0,
            sealed: w >> 25 & 1 != 0,
            encrypted: w >> 26 & 1 != 0,
            command: (w >> 27) as u8,
        }
    }
}

/// The key schedule of the headers: a MurmurHash3-style mix of the previous key.
pub fn feedback(i: u32) -> u32 {
    let mut k = i.wrapping_mul(0xcc9e_2d51);
    k = k.rotate_left(15);
    k = k.wrapping_mul(0x1b87_3593);
    let mut h = 0xb10c_feedu32 ^ k;
    h = h.rotate_left(13);
    h = h.wrapping_mul(5).wrapping_add(0xe654_6b64);
    h ^= 4;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// The keys the headers are XORed with, in each direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderKeys {
    send: u32,
    receive: u32,
}

impl Default for HeaderKeys {
    fn default() -> Self {
        HeaderKeys {
            send: FIRST_SEND_KEY,
            receive: 0,
        }
    }
}

impl HeaderKeys {
    /// The keys after the handshake message carried `seed`.
    pub fn after_handshake(seed: u32) -> Self {
        HeaderKeys {
            send: feedback(seed),
            receive: feedback(!seed),
        }
    }

    /// The pool's keys before the handshake: it reads the client's first header.
    pub fn pool_start() -> Self {
        HeaderKeys {
            send: 0,
            receive: FIRST_SEND_KEY,
        }
    }

    /// The pool's keys after a handshake that carried `seed`.
    pub fn pool_after_handshake(seed: u32) -> Self {
        HeaderKeys {
            send: feedback(!seed),
            receive: feedback(seed),
        }
    }

    /// The bytes of `header` as sent, and the next send key.
    pub fn encode(&mut self, header: Header) -> [u8; HEADER_LEN] {
        let word = header.to_word() ^ self.send;
        self.send = feedback(self.send);
        word.to_le_bytes()
    }

    /// The header received as `bytes`, and the next receive key.
    pub fn decode(&mut self, bytes: [u8; HEADER_LEN]) -> Header {
        let header = Header::from_word(u32::from_le_bytes(bytes) ^ self.receive);
        self.receive = feedback(self.receive);
        header
    }
}

/// The nonces of the session's shared-key boxes, one per direction, each incremented after use
/// as a little-endian counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nonces {
    pub send: Nonce,
    pub receive: Nonce,
}

impl Nonces {
    /// The nonces of a session whose handshake carried `seed`, with the client's session signing
    /// key `session_signing`.
    pub fn derive(seed: u32, session_signing: &[u8; 32]) -> Self {
        let mut receive = [0u8; NONCE_LEN];
        let mut send = [0u8; NONCE_LEN];
        let mut nk =
            seed.wrapping_sub(42) ^ u32::from_le_bytes(session_signing[7..11].try_into().unwrap());
        for j in (0..NONCE_LEN).step_by(4) {
            let r = feedback(nk.wrapping_sub(42));
            receive[j..j + 4].copy_from_slice(&r.to_le_bytes());
            send[j..j + 4].copy_from_slice(&(r ^ 0x5757_5757).to_le_bytes());
            nk = !r;
        }
        Nonces { send, receive }
    }
}

/// Increments a nonce as a little-endian counter.
pub fn increment(nonce: &mut Nonce) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_word_layout() {
        // bit positions as GCC lays out the packed bitfield
        let bits = |h: Header| h.to_word();
        assert_eq!(
            bits(Header {
                len: 0x3f_ffff,
                ..Default::default()
            }),
            0x003f_ffff
        );
        assert_eq!(
            bits(Header {
                signed: true,
                ..Default::default()
            }),
            0x0100_0000
        );
        assert_eq!(
            bits(Header {
                sealed: true,
                ..Default::default()
            }),
            0x0200_0000
        );
        assert_eq!(
            bits(Header {
                encrypted: true,
                ..Default::default()
            }),
            0x0400_0000
        );
        assert_eq!(
            bits(Header {
                command: 31,
                ..Default::default()
            }),
            0xf800_0000
        );
        let h = Header {
            len: 1234,
            signed: true,
            sealed: false,
            encrypted: true,
            command: 5,
        };
        assert_eq!(Header::from_word(h.to_word()), h);
    }

    #[test]
    fn header_keys_change_after_each_header() {
        let mut client = HeaderKeys::default();
        let h = Header {
            len: 100,
            signed: true,
            sealed: true,
            encrypted: false,
            command: 1,
        };
        let first = client.encode(h);
        assert_eq!(u32::from_le_bytes(first), h.to_word() ^ 0xDC87_1829);
        // after the handshake: what one side sends, the other decodes
        let seed = 0x1234_5678;
        let mut client = HeaderKeys::after_handshake(seed);
        let mut server = HeaderKeys {
            send: feedback(!seed),
            receive: feedback(seed),
        };
        for len in [1, 2, 3] {
            let h = Header {
                len,
                encrypted: true,
                command: 5,
                ..Default::default()
            };
            assert_eq!(server.decode(client.encode(h)), h);
            assert_eq!(client.decode(server.encode(h)), h);
        }
    }

    #[test]
    fn the_schedule_matches_the_gateway() {
        // known values of the schedule
        assert_eq!(feedback(0), 0x74a5_5cf6);
        assert_eq!(feedback(1), 0xab98_b5de);
        assert_eq!(feedback(0xDC87_1829), 0x88e1_697d);
        let keys = HeaderKeys::after_handshake(0x1234_5678);
        assert_eq!((keys.send, keys.receive), (0x2bbb_e280, 0xfaf3_3526));
        let key: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
        let n = Nonces::derive(0x1234_5678, &key);
        assert_eq!(
            n.receive,
            hex_literal::hex!("6c52c48817ea860b3ea94c09cc122a9e82baace73373f161")
        );
        assert_eq!(
            n.send,
            hex_literal::hex!("3b0593df40bdd15c69fe1b5e9b457dc9d5edfbb06424a636")
        );
    }

    #[test]
    fn nonces_increment_as_a_little_endian_counter() {
        let mut n = [0u8; NONCE_LEN];
        n[0] = 0xff;
        n[1] = 0xff;
        increment(&mut n);
        assert_eq!(&n[..3], &[0, 0, 1]);
        let n = Nonces::derive(7, &[3; 32]);
        for j in (0..NONCE_LEN).step_by(4) {
            let r = u32::from_le_bytes(n.receive[j..j + 4].try_into().unwrap());
            let s = u32::from_le_bytes(n.send[j..j + 4].try_into().unwrap());
            assert_eq!(r ^ s, 0x5757_5757);
        }
    }
}
