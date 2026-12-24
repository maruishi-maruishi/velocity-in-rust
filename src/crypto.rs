//! AES-128-CFB8 stream cipher and the two login key exchanges.

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Digest;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

/// One direction of an encrypted connection.
pub struct Cfb8 {
    imp: Imp,
    iv: [u8; 16],
}

enum Imp {
    #[cfg(target_arch = "x86_64")]
    Ni([std::arch::x86_64::__m128i; 11]),
    Generic(Box<aes::Aes128>),
}

impl Cfb8 {
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("aes") && is_x86_feature_detected!("ssse3") {
            // SAFETY: the required CPU features were just checked.
            return Cfb8 { imp: Imp::Ni(unsafe { ni::expand(key) }), iv: *iv };
        }
        Self::generic(key, iv)
    }

    fn generic(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Cfb8 { imp: Imp::Generic(Box::new(aes::Aes128::new(key.into()))), iv: *iv }
    }

    pub fn encrypt(&mut self, buf: &mut [u8]) {
        match &self.imp {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: `Ni` is only built when the CPU features exist.
            Imp::Ni(k) => unsafe { ni::encrypt(k, &mut self.iv, buf) },
            Imp::Generic(k) => {
                for b in buf {
                    *b ^= keystream(k, &self.iv);
                    shift(&mut self.iv, *b);
                }
            }
        }
    }

    pub fn decrypt(&mut self, buf: &mut [u8]) {
        match &self.imp {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as above.
            Imp::Ni(k) => unsafe { ni::decrypt(k, &mut self.iv, buf) },
            Imp::Generic(k) => {
                for b in buf {
                    let c = *b;
                    *b ^= keystream(k, &self.iv);
                    shift(&mut self.iv, c);
                }
            }
        }
    }
}

fn keystream(k: &aes::Aes128, iv: &[u8; 16]) -> u8 {
    let mut b = GenericArray::from(*iv);
    k.encrypt_block(&mut b);
    b[0]
}

fn shift(iv: &mut [u8; 16], c: u8) {
    iv.copy_within(1.., 0);
    iv[15] = c;
}

#[cfg(target_arch = "x86_64")]
mod ni {
    use std::arch::x86_64::*;

    #[target_feature(enable = "aes,ssse3")]
    pub unsafe fn expand(key: &[u8; 16]) -> [__m128i; 11] {
        let mut k = [_mm_loadu_si128(key.as_ptr().cast()); 11];
        macro_rules! round {
            ($($i:literal $rcon:literal),*) => {$(
                let mut t = k[$i - 1];
                let g = _mm_shuffle_epi32::<0xff>(_mm_aeskeygenassist_si128::<$rcon>(t));
                for _ in 0..3 {
                    t = _mm_xor_si128(t, _mm_slli_si128::<4>(k[$i - 1]));
                    k[$i - 1] = _mm_slli_si128::<4>(k[$i - 1]);
                }
                k[$i] = _mm_xor_si128(t, g);
            )*};
        }
        // The macro uses the previous slot as scratch space, so restore it afterwards.
        let mut out = k;
        macro_rules! step {
            ($($i:literal $rcon:literal),*) => {$( round!($i $rcon); out[$i] = k[$i]; )*};
        }
        step!(1 0x01, 2 0x02, 3 0x04, 4 0x08, 5 0x10, 6 0x20, 7 0x40, 8 0x80, 9 0x1b, 10 0x36);
        out
    }

    /// Each byte depends on the previous one, so this is purely latency bound.
    /// The feedback byte stays in vector registers to avoid a round trip.
    #[target_feature(enable = "aes,ssse3")]
    pub unsafe fn encrypt(k: &[__m128i; 11], iv: &mut [u8; 16], buf: &mut [u8]) {
        let mut v = _mm_loadu_si128(iv.as_ptr().cast());
        for b in buf {
            let mut s = _mm_xor_si128(v, k[0]);
            for r in &k[1..10] {
                s = _mm_aesenc_si128(s, *r);
            }
            s = _mm_aesenclast_si128(s, k[10]);
            let c = _mm_xor_si128(s, _mm_cvtsi32_si128(*b as i32));
            *b = _mm_cvtsi128_si32(c) as u8;
            v = _mm_alignr_epi8::<1>(c, v);
        }
        _mm_storeu_si128(iv.as_mut_ptr().cast(), v);
    }

    /// Decryption only needs ciphertext, so eight bytes run in parallel.
    #[target_feature(enable = "aes,ssse3")]
    pub unsafe fn decrypt(k: &[__m128i; 11], iv: &mut [u8; 16], buf: &mut [u8]) {
        let mut w = [0u8; 24];
        w[..16].copy_from_slice(iv);
        for part in buf.chunks_mut(8) {
            w[16..16 + part.len()].copy_from_slice(part);
            let mut s = [_mm_setzero_si128(); 8];
            for (i, s) in s.iter_mut().enumerate() {
                *s = _mm_xor_si128(_mm_loadu_si128(w.as_ptr().add(i).cast()), k[0]);
            }
            for r in &k[1..10] {
                for s in &mut s {
                    *s = _mm_aesenc_si128(*s, *r);
                }
            }
            for (b, s) in part.iter_mut().zip(s) {
                *b ^= _mm_cvtsi128_si32(_mm_aesenclast_si128(s, k[10])) as u8;
            }
            w.copy_within(part.len()..part.len() + 16, 0);
        }
        iv.copy_from_slice(&w[..16]);
    }
}

/// Server hash used by the classic (RSA) login: SHA-1 as a signed hex number.
pub fn session_hash(secret: &[u8], public_key: &[u8]) -> String {
    let d = sha1::Sha1::new().chain_update(secret).chain_update(public_key).finalize();
    signed_hex(d.into())
}

fn signed_hex(mut d: [u8; 20]) -> String {
    let neg = d[0] & 0x80 != 0;
    if neg {
        let mut carry = true;
        for b in d.iter_mut().rev() {
            let (x, c) = (!*b).overflowing_add(carry as u8);
            (*b, carry) = (x, c);
        }
    }
    let s: String = d.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}{}", if neg { "-" } else { "" }, s.trim_start_matches('0'))
}

/// DER header of an X25519 public key.
pub const X25519_DER: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00];
pub const SERVER_NAME: &str = "server";

/// Everything the 26.4.1+ login derives from the key agreement.
pub struct SessionKeys {
    pub c2s: Cfb8,
    pub s2c: Cfb8,
    /// Must match the signature the client sends.
    pub integrity: [u8; 32],
    /// The `serverId` for the session server.
    pub auth_id: String,
}

pub fn session_keys(
    private: &x25519_dalek::StaticSecret,
    client_public: [u8; 32],
    client_name: &str,
    protocol: i32,
    salt: u64,
) -> Option<SessionKeys> {
    const FIXED_SALT: [u64; 3] = [3195254534265565831, 8302438179253405948, 6794457759077931664];
    let shared = private.diffie_hellman(&client_public.into());
    if !shared.was_contributory() {
        return None;
    }
    let der = |k: &[u8; 32]| [&X25519_DER[..], k].concat();
    let (server_pub, client_pub) = (der(x25519_dalek::PublicKey::from(private).as_bytes()), der(&client_public));

    let mut hkdf_salt = salt.to_be_bytes().to_vec();
    FIXED_SALT.iter().for_each(|s| hkdf_salt.extend_from_slice(&s.to_be_bytes()));
    let hk = hkdf::Hkdf::<Sha256>::new(Some(&hkdf_salt), shared.as_bytes());
    let peers = format!("a={SERVER_NAME};b={client_name}");
    let conn = format!("{peers};protocol={protocol}");
    fn derive<const N: usize>(hk: &hkdf::Hkdf<Sha256>, info: String) -> [u8; N] {
        let mut k = [0; N];
        hk.expand(info.as_bytes(), &mut k).unwrap();
        k
    }
    let a_to_b: [u8; 16] = derive(&hk, format!("a_to_b;{conn}"));
    let b_to_a: [u8; 16] = derive(&hk, format!("b_to_a;{conn}"));
    let auth: [u8; 32] = derive(&hk, format!("authenticate;{peers}"));
    let verify: [u8; 32] = derive(&hk, format!("verify;{peers}"));

    let integrity = hmac_sha256(
        &verify,
        &[
            &protocol.to_be_bytes(), b"+", &salt.to_be_bytes(), b"+", &[1], b"+",
            SERVER_NAME.as_bytes(), b"+", &server_pub, b"+",
            client_name.as_bytes(), b"+", &client_pub,
        ],
    );
    let auth_id = base32hex(&hmac_sha256(&auth, &[&server_pub, b"+", &client_pub])[..25]);
    let mut rng = JavaRandom::new(integrity.iter().fold(1i32, |h, b| {
        h.wrapping_mul(31).wrapping_add(*b as i8 as i32)
    }) as i64);
    let (iv_s2c, iv_c2s) = (rng.bytes16(), rng.bytes16());
    Some(SessionKeys {
        s2c: Cfb8::new(&a_to_b, &iv_s2c),
        c2s: Cfb8::new(&b_to_a, &iv_c2s),
        integrity,
        auth_id,
    })
}

fn base32hex(b: &[u8]) -> String {
    b.chunks(5)
        .flat_map(|c| {
            let v = c.iter().fold(0u64, |v, b| v << 8 | *b as u64);
            (0..8).rev().map(move |i| b"0123456789ABCDEFGHIJKLMNOPQRSTUV"[(v >> (5 * i) & 31) as usize] as char)
        })
        .collect()
}

/// The protocol derives IVs with `java.util.Random`'s documented generator.
struct JavaRandom(u64);

impl JavaRandom {
    const MASK: u64 = (1 << 48) - 1;
    fn new(seed: i64) -> Self {
        JavaRandom((seed as u64 ^ 0x5DEECE66D) & Self::MASK)
    }
    fn bytes16(&mut self) -> [u8; 16] {
        let mut out = [0; 16];
        for c in out.chunks_mut(4) {
            self.0 = self.0.wrapping_mul(0x5DEECE66D).wrapping_add(11) & Self::MASK;
            c.copy_from_slice(&((self.0 >> 16) as u32).to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn cfb8_matches_generic_for_any_chunking() {
        let (key, iv) = ([7u8; 16], [9u8; 16]);
        let plain: Vec<u8> = (0..5000u32).map(|i| (i * 31 >> 3) as u8).collect();
        let mut want = plain.clone();
        Cfb8::generic(&key, &iv).encrypt(&mut want);
        for step in [1, 3, 8, 13, 16, 100, 5000] {
            let (mut e, mut d) = (Cfb8::new(&key, &iv), Cfb8::new(&key, &iv));
            let mut b = plain.clone();
            b.chunks_mut(step).for_each(|c| e.encrypt(c));
            assert_eq!(b, want);
            b.chunks_mut(step + 1).for_each(|c| d.decrypt(c));
            assert_eq!(b, plain);
        }
    }

    #[test]
    fn cfb8_nist_vector() {
        // NIST SP 800-38A, F.3.7 (CFB8-AES128.Encrypt)
        let key = 0x2b7e151628aed2a6abf7158809cf4f3cu128.to_be_bytes();
        let iv = 0x000102030405060708090a0b0c0d0e0fu128.to_be_bytes();
        let mut b = 0x6bc1bee22e409f96e93d7e117393172au128.to_be_bytes();
        Cfb8::new(&key, &iv).encrypt(&mut b);
        assert_eq!(hex(&b), "3b79424c9c0dd436bace9e0ed4586a4f");
    }

    #[test]
    fn signed_hash() {
        let h = |s: &str| session_hash(s.as_bytes(), b"");
        assert_eq!(h("Notch"), "4ed1f46bbe04bc756bcb17c0c7ce3e4632f06a48");
        assert_eq!(h("jeb_"), "-7c9d5b0044c130109a5d7b5fb5c317c02b4e28c1");
        assert_eq!(h("simon"), "88e16a1019277b15d58faf0541e11910eb756f6");
    }

    /// Reference values computed with the official 26.4.1 classes.
    #[test]
    fn x25519_reference() {
        let server = x25519_dalek::StaticSecret::from([0x11; 32]);
        let client = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([0x22; 32]));
        let k = session_keys(&server, client.to_bytes(), "Tester", 779, 0x0123456789abcdef).unwrap();
        assert_eq!(hex(&k.integrity), "0998e6cf8343568faf078b7d03447f0800b3611a2311032c67aab6790b20462d");
        assert_eq!(k.auth_id, "241U08PTHN46H40KU8VO9TQA2BUR3122R530K4QQ");
        assert_eq!(hex(&k.s2c.iv), "1b4b3cc4f452fecf45f7388b8e88c5fa");
        assert_eq!(hex(&k.c2s.iv), "e72c0f0178a397a15eb2eb92448514ab");
        for (cipher, key) in [(k.c2s, "7cbd4f70b2cc0b596623b65c1bd93420"), (k.s2c, "a00b179e4d31af4499207a3195b8d3ca")] {
            let raw = u128::from_str_radix(key, 16).unwrap().to_be_bytes();
            let mut want = Cfb8::generic(&raw, &cipher.iv);
            let (mut a, mut b) = ([5u8; 64], [5u8; 64]);
            let mut cipher = cipher;
            cipher.encrypt(&mut a);
            want.encrypt(&mut b);
            assert_eq!(a, b);
        }
        assert!(session_keys(&server, [0; 32], "Tester", 779, 1).is_none());
    }
}
