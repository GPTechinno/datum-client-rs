//! The cryptography of the DATUM protocol, compatible with libsodium's:
//!
//! - signatures: Ed25519 (`crypto_sign_detached`);
//! - `crypto_box` with a precomputed key (`crypto_box_beforenm`, then `crypto_box_easy_afternm`):
//!   XSalsa20-Poly1305, the 16-byte MAC before the ciphertext;
//! - sealed boxes (`crypto_box_seal`): an ephemeral X25519 public key, then a box from it to the
//!   recipient whose nonce is BLAKE2b-192 of both public keys.
//!
//! [`BoxStream`] encrypts a box whose plaintext is too large to hold, in two passes over it: the
//! MAC, which comes first, then the ciphertext.

use blake2::{
    Blake2bVar,
    digest::{Update, VariableOutput},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use poly1305::{
    Poly1305,
    universal_hash::{KeyInit, UniversalHash},
};
use rand_core::{CryptoRng, RngCore};
use salsa20::{
    XSalsa20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek, generic_array::GenericArray},
    hsalsa,
};
use x25519_dalek::{PublicKey, StaticSecret};

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
pub const NONCE_LEN: usize = 24;
pub const MAC_LEN: usize = 16;
/// What a sealed box adds to its plaintext: the ephemeral public key and the MAC.
pub const SEAL_LEN: usize = PUBLIC_KEY_LEN + MAC_LEN;

pub type Nonce = [u8; NONCE_LEN];

/// A signing key pair and an encryption key pair, as a DATUM party holds them.
#[derive(Clone)]
pub struct Keys {
    signing: SigningKey,
    secret: StaticSecret,
    public: PublicKey,
}

impl Keys {
    /// New random keys.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let signing = SigningKey::from_bytes(&seed);
        let secret = StaticSecret::random_from_rng(rng);
        Self::from_parts(signing, secret)
    }

    /// Keys from an Ed25519 seed and an X25519 secret.
    pub fn from_secrets(ed25519_seed: [u8; 32], x25519_secret: [u8; 32]) -> Self {
        Self::from_parts(
            SigningKey::from_bytes(&ed25519_seed),
            StaticSecret::from(x25519_secret),
        )
    }

    fn from_parts(signing: SigningKey, secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret);
        Keys {
            signing,
            secret,
            public,
        }
    }

    /// The Ed25519 public key.
    pub fn signing_public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The X25519 public key.
    pub fn box_public(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    /// The detached signature of `message`.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.signing.sign(message).to_bytes()
    }

    /// The key shared with the holder of `public` (`crypto_box_beforenm`).
    pub fn shared_key(&self, public: &[u8; 32]) -> SharedKey {
        shared_key(&self.secret, &PublicKey::from(*public))
    }

    /// Opens a box sealed to these keys (`crypto_box_seal_open`): the plaintext, written over the
    /// start of `sealed`, and its length.
    pub fn open_sealed(&self, sealed: &mut [u8]) -> Option<usize> {
        if sealed.len() < SEAL_LEN {
            return None;
        }
        let ephemeral: [u8; 32] = sealed[..PUBLIC_KEY_LEN].try_into().ok()?;
        let nonce = seal_nonce(&ephemeral, &self.box_public());
        let key = self.shared_key(&ephemeral);
        let len = key.open(&nonce, &mut sealed[PUBLIC_KEY_LEN..])?;
        sealed.copy_within(PUBLIC_KEY_LEN + MAC_LEN..PUBLIC_KEY_LEN + MAC_LEN + len, 0);
        Some(len)
    }
}

/// The public keys of a party: Ed25519 to verify its signatures, X25519 to encrypt to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PublicKeys {
    pub signing: [u8; 32],
    pub encryption: [u8; 32],
}

impl PublicKeys {
    /// From the 128 hexadecimal digits a pool publishes: the Ed25519 key, then the X25519 key.
    pub fn from_hex(hex: &str) -> Option<Self> {
        let hex = hex.trim().as_bytes();
        if hex.len() != 128 {
            return None;
        }
        let mut bytes = [0u8; 64];
        for (i, b) in bytes.iter_mut().enumerate() {
            let digit = |c: u8| (c as char).to_digit(16);
            *b = (digit(hex[2 * i])? << 4 | digit(hex[2 * i + 1])?) as u8;
        }
        Some(PublicKeys {
            signing: bytes[..32].try_into().ok()?,
            encryption: bytes[32..].try_into().ok()?,
        })
    }

    /// Checks the detached `signature` of `message` by these keys.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let (Ok(key), Ok(signature)) = (
            VerifyingKey::from_bytes(&self.signing),
            Signature::from_slice(signature),
        ) else {
            return false;
        };
        key.verify_strict(message, &signature).is_ok()
    }
}

fn shared_key(secret: &StaticSecret, public: &PublicKey) -> SharedKey {
    let shared = secret.diffie_hellman(public);
    let key = hsalsa::<salsa20::cipher::consts::U10>(
        GenericArray::from_slice(shared.as_bytes()),
        &GenericArray::default(),
    );
    SharedKey(key.into())
}

/// The nonce of a sealed box: BLAKE2b-192 of the ephemeral and recipient public keys.
fn seal_nonce(ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Nonce {
    let mut hasher = Blake2bVar::new(NONCE_LEN).expect("24 bytes is a BLAKE2b length");
    hasher.update(ephemeral);
    hasher.update(recipient);
    let mut nonce = [0u8; NONCE_LEN];
    hasher
        .finalize_variable(&mut nonce)
        .expect("the buffer has the requested length");
    nonce
}

/// Seals `buf[..len]` to `recipient` (`crypto_box_seal`), in place: `buf` must hold
/// `len + SEAL_LEN` bytes. Returns the sealed length.
pub fn seal<R: RngCore + CryptoRng>(
    recipient: &[u8; 32],
    buf: &mut [u8],
    len: usize,
    rng: &mut R,
) -> Option<usize> {
    if buf.len() < len + SEAL_LEN {
        return None;
    }
    let ephemeral_secret = StaticSecret::random_from_rng(rng);
    let ephemeral = PublicKey::from(&ephemeral_secret).to_bytes();
    let nonce = seal_nonce(&ephemeral, recipient);
    let key = shared_key(&ephemeral_secret, &PublicKey::from(*recipient));
    buf.copy_within(..len, SEAL_LEN);
    let mac = key.seal_in_place(&nonce, &mut buf[SEAL_LEN..SEAL_LEN + len]);
    buf[..PUBLIC_KEY_LEN].copy_from_slice(&ephemeral);
    buf[PUBLIC_KEY_LEN..SEAL_LEN].copy_from_slice(&mac);
    Some(len + SEAL_LEN)
}

/// A key shared by two parties (`crypto_box_beforenm`): HSalsa20 of their X25519 shared secret.
#[derive(Clone)]
pub struct SharedKey([u8; 32]);

impl SharedKey {
    fn cipher(&self, nonce: &Nonce) -> (XSalsa20, Poly1305) {
        let mut cipher = XSalsa20::new(
            GenericArray::from_slice(&self.0),
            GenericArray::from_slice(nonce),
        );
        let mut mac_key = [0u8; 32];
        cipher.apply_keystream(&mut mac_key);
        (cipher, Poly1305::new(GenericArray::from_slice(&mac_key)))
    }

    /// Encrypts `data` in place and returns its MAC (`crypto_box_easy_afternm` writes the MAC
    /// first, then the ciphertext).
    pub fn seal_in_place(&self, nonce: &Nonce, data: &mut [u8]) -> [u8; MAC_LEN] {
        let (mut cipher, mac) = self.cipher(nonce);
        cipher.apply_keystream(data);
        mac.compute_unpadded(data).into()
    }

    /// Opens a box (`crypto_box_open_easy_afternm`): `boxed` is the MAC then the ciphertext. The
    /// plaintext replaces the ciphertext; returns its length, or `None` if the MAC is wrong.
    pub fn open(&self, nonce: &Nonce, boxed: &mut [u8]) -> Option<usize> {
        if boxed.len() < MAC_LEN {
            return None;
        }
        let (mac, data) = boxed.split_at_mut(MAC_LEN);
        let (mut cipher, poly) = self.cipher(nonce);
        let expected: [u8; MAC_LEN] = poly.compute_unpadded(data).into();
        if !constant_time_eq(&expected, mac) {
            return None;
        }
        cipher.apply_keystream(data);
        Some(data.len())
    }

    /// Starts a box over a plaintext given in pieces.
    pub fn stream(&self, nonce: &Nonce) -> BoxStream {
        let (cipher, mac) = self.cipher(nonce);
        BoxStream {
            cipher,
            mac,
            pending: [0; 16],
            pending_len: 0,
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A box encrypted piece by piece: feed the whole plaintext once to [`BoxStream::absorb`] for the
/// MAC, then [`BoxStream::finish_mac`], then feed it again to [`BoxStream::encrypt`] for the
/// ciphertext, in pieces of any size.
pub struct BoxStream {
    cipher: XSalsa20,
    mac: Poly1305,
    pending: [u8; 16],
    pending_len: usize,
}

impl BoxStream {
    /// MAC pass: encrypts `piece` (in a scratch copy, in chunks) and takes it into the MAC.
    pub fn absorb(&mut self, mut piece: &[u8]) {
        let mut chunk = [0u8; 64];
        while !piece.is_empty() {
            let n = piece.len().min(chunk.len());
            let data = &mut chunk[..n];
            data.copy_from_slice(&piece[..n]);
            self.cipher.apply_keystream(data);
            piece = &piece[n..];
            let mut data = &data[..];
            if self.pending_len > 0 {
                let take = (16 - self.pending_len).min(data.len());
                self.pending[self.pending_len..self.pending_len + take]
                    .copy_from_slice(&data[..take]);
                self.pending_len += take;
                data = &data[take..];
                if self.pending_len == 16 {
                    self.mac.update(&[*GenericArray::from_slice(&self.pending)]);
                    self.pending_len = 0;
                }
            }
            let full = data.len() / 16 * 16;
            for block in data[..full].chunks_exact(16) {
                self.mac.update(&[*GenericArray::from_slice(block)]);
            }
            let rest = &data[full..];
            self.pending[..rest.len()].copy_from_slice(rest);
            self.pending_len += rest.len();
        }
    }

    /// Ends the MAC pass: the MAC, and the keystream rewound for the ciphertext pass.
    pub fn finish_mac(&mut self) -> [u8; MAC_LEN] {
        let mac = self
            .mac
            .clone()
            .compute_unpadded(&self.pending[..self.pending_len]);
        self.cipher.seek(32u32);
        mac.into()
    }

    /// Ciphertext pass: encrypts `piece` in place.
    pub fn encrypt(&mut self, piece: &mut [u8]) {
        self.cipher.apply_keystream(piece);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    // From libsodium (PyNaCl 1.6.2).
    const ED25519_SEED: [u8; 32] =
        hex!("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    const ED25519_PK: [u8; 32] =
        hex!("79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664");
    const ED25519_SIG: [u8; 64] = hex!(
        "28c28dced232f3f1517959aa54e566b06c645902d34f7306b1a06d87924537de"
        "899a00135dab0e471c656b4dda76a4d3e747974d727acaebdc6f5e585416b905"
    );
    const CLIENT_SK: [u8; 32] =
        hex!("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
    const CLIENT_PK: [u8; 32] =
        hex!("79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a");
    const SERVER_SK: [u8; 32] =
        hex!("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    const SERVER_PK: [u8; 32] =
        hex!("493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d");
    const BEFORENM: [u8; 32] =
        hex!("a3a9504c8fbf12e46a99c443a663d03103b81a2856ae1c0f499e8938378df552");
    const NONCE: Nonce = hex!("c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7");
    const BOXED: [u8; 38] =
        hex!("dc04620634766fd223ac6a90c00ae662a27300fd81795ba49dc42a66f5afe1cf11990708c10c");
    const SEALED: [u8; 73] = hex!(
        "920d67e37cd11f11963e4a314a0156abfb1b25d51d2ae833473f890999750949"
        "a81ac438c0f9401667dd04b8af5831a5765f2809444a6f5c52a66289b2ed57d3"
        "cb70726404e9311c44"
    );

    fn client() -> Keys {
        Keys::from_secrets(ED25519_SEED, CLIENT_SK)
    }

    fn server() -> Keys {
        Keys::from_secrets([9; 32], SERVER_SK)
    }

    #[test]
    fn ed25519_matches_libsodium() {
        let keys = client();
        assert_eq!(keys.signing_public(), ED25519_PK);
        assert_eq!(keys.sign(b"datum handshake test"), ED25519_SIG);
        let public = PublicKeys {
            signing: ED25519_PK,
            encryption: CLIENT_PK,
        };
        assert!(public.verify(b"datum handshake test", &ED25519_SIG));
        assert!(!public.verify(b"datum handshake tesT", &ED25519_SIG));
    }

    #[test]
    fn box_matches_libsodium() {
        assert_eq!(client().box_public(), CLIENT_PK);
        assert_eq!(server().box_public(), SERVER_PK);
        let key = client().shared_key(&SERVER_PK);
        assert_eq!(key.0, BEFORENM);
        let mut data = *b"mining command payload";
        let mac = key.seal_in_place(&NONCE, &mut data);
        assert_eq!(mac, BOXED[..16]);
        assert_eq!(data, BOXED[16..]);
        // the other side opens it with its own shared key
        let mut boxed = BOXED;
        let n = server()
            .shared_key(&CLIENT_PK)
            .open(&NONCE, &mut boxed)
            .unwrap();
        assert_eq!(&boxed[16..16 + n], b"mining command payload");
        let mut bad = BOXED;
        bad[20] ^= 1;
        assert_eq!(key.open(&NONCE, &mut bad), None);
    }

    #[test]
    fn a_libsodium_sealed_box_opens() {
        let mut sealed = SEALED;
        let n = server().open_sealed(&mut sealed).unwrap();
        assert_eq!(&sealed[..n], b"sealed to the session key");
        assert_eq!(client().open_sealed(&mut SEALED.clone()), None);
    }

    #[test]
    fn sealed_boxes_round_trip() {
        let mut buf = [0u8; 64];
        buf[..5].copy_from_slice(b"hello");
        let n = seal(&SERVER_PK, &mut buf, 5, &mut rand::thread_rng()).unwrap();
        assert_eq!(n, 5 + SEAL_LEN);
        let m = server().open_sealed(&mut buf[..n]).unwrap();
        assert_eq!(&buf[..m], b"hello");
    }

    #[test]
    fn a_streamed_box_is_the_same_box() {
        let key = client().shared_key(&SERVER_PK);
        let plain: [u8; 200] = core::array::from_fn(|i| i as u8);
        let mut whole = plain;
        let mac = key.seal_in_place(&NONCE, &mut whole);
        // pieces of awkward sizes
        let cuts = [0, 1, 17, 18, 64, 90, 133, 200];
        let mut stream = key.stream(&NONCE);
        for w in cuts.windows(2) {
            stream.absorb(&plain[w[0]..w[1]]);
        }
        assert_eq!(stream.finish_mac(), mac);
        let mut streamed = plain;
        for w in cuts.windows(2) {
            stream.encrypt(&mut streamed[w[0]..w[1]]);
        }
        assert_eq!(streamed, whole);
    }

    #[test]
    fn pool_keys_from_hex() {
        let keys = PublicKeys::from_hex(
            "f21f2f0ef0aa1970468f22bad9bb7f4535146f8e4a8f646bebc93da3d89b1406\
             f40d032f09a417d94dc068055df654937922d2c89522e3e8f6f0e649de473003",
        )
        .unwrap();
        assert_eq!(keys.signing[0], 0xf2);
        assert_eq!(keys.encryption[31], 0x03);
        assert_eq!(PublicKeys::from_hex("f21f"), None);
    }
}
