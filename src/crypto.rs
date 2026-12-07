//! Real cryptographic primitives for the SigmaOS-age component.
//!
//! X25519 ephemeral-static ECDH + HKDF-SHA256 + ChaCha20-Poly1305.
//! Keys are bech32-encoded (BIP-173) so they are compact, copy-safe
//! strings. This is the SigmaOS-native format — not wire-compatible
//! with any external age implementation.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key as CKey, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

/// Bech32 charset (BIP-173).
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const GENERATORS: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

fn polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GENERATORS.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|b| b & 31));
    v
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut vals = hrp_expand(hrp);
    vals.extend_from_slice(data);
    vals.extend_from_slice(&[0; 6]);
    let mod_ = polymod(&vals) ^ 1;
    let mut out = [0u8; 6];
    for (i, o) in out.iter_mut().enumerate() {
        *o = ((mod_ >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

/// Convert 8-bit bytes to 5-bit groups (pad bits zeroed).
fn convertbits_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::new();
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

/// Convert 5-bit groups back to 8-bit bytes.
fn convertbits_5_to_8(data: &[u8], pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::new();
    for &v in data {
        if v >= 32 {
            return None;
        }
        acc = (acc << 5) | v as u32;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if pad {
        if bits > 4 || ((acc << (8 - bits)) & 0xff) != 0 {
            return None;
        }
    } else if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return None;
    }
    Some(out)
}

/// bech32-encode `data` under `hrp`. Returns `hrp1<data><checksum>`.
pub fn bech32_encode(hrp: &str, data: &[u8]) -> String {
    let u5 = convertbits_8_to_5(data);
    let mut combined = u5;
    let chk = create_checksum(hrp, &combined);
    combined.extend_from_slice(&chk);
    let mut s = String::with_capacity(hrp.len() + 1 + combined.len());
    s.push_str(hrp);
    s.push('1');
    for v in combined {
        s.push(CHARSET[v as usize] as char);
    }
    s
}

/// bech32-decode a string produced by [`bech32_encode`].
pub fn bech32_decode(s: &str) -> Option<(String, Vec<u8>)> {
    if s.len() < 8 || s.len() > 90 {
        return None;
    }
    if s.chars().any(|c| c.is_ascii_uppercase()) && s.chars().any(|c| c.is_ascii_lowercase()) {
        return None; // mixed case not allowed
    }
    let lower = s.to_lowercase();
    let pos = lower.rfind('1')?;
    if pos < 1 || pos + 7 > lower.len() {
        return None;
    }
    let hrp = &lower[..pos];
    let data_part = &lower[pos + 1..];
    let mut data = Vec::with_capacity(data_part.len());
    for c in data_part.bytes() {
        let idx = CHARSET.iter().position(|&x| x == c)?;
        data.push(idx as u8);
    }
    if data.len() < 6 {
        return None;
    }
    let payload = &data[..data.len() - 6];
    let mut full = hrp_expand(hrp);
    full.extend_from_slice(&data);
    if polymod(&full) != 1 {
        return None;
    }
    let bytes = convertbits_5_to_8(payload, true)?;
    Some((hrp.to_string(), bytes))
}

/// An X25519 keypair.
pub struct KeyPair {
    /// 32-byte private scalar.
    pub secret: StaticSecret,
    /// 32-byte public key.
    pub public: PublicKey,
}

/// Generate a random X25519 keypair.
pub fn generate_keypair() -> KeyPair {
    let mut rng = rand::thread_rng();
    let mut bytes = [0u8; 32];
    rng.fill_bytes(&mut bytes);
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    KeyPair { secret, public }
}

/// Encode a secret scalar as an `AGE-SECRET-KEY-1...` string.
pub fn encode_secret(secret: &StaticSecret) -> String {
    let bytes: [u8; 32] = (*secret).to_bytes();
    format!(
        "AGE-SECRET-KEY-1{}",
        bech32_encode("age-secret-key-", &bytes)
    )
}

/// Encode a public key as an `age1...` string.
pub fn encode_public(public: &PublicKey) -> String {
    bech32_encode("age", public.as_bytes())
}

/// Decode an `AGE-SECRET-KEY-1...` string back to a keypair.
pub fn decode_secret(s: &str) -> Option<KeyPair> {
    let rest = s.strip_prefix("AGE-SECRET-KEY-1")?;
    let (_hrp, bytes) = bech32_decode(rest)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    let secret = StaticSecret::from(arr);
    let public = PublicKey::from(&secret);
    Some(KeyPair { secret, public })
}

/// Decode an `age1...` public key string.
pub fn decode_public(s: &str) -> Option<PublicKey> {
    let (hrp, bytes) = bech32_decode(s)?;
    if hrp != "age" || bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(PublicKey::from(arr))
}

/// HKDF-SHA256 extract+expand with a fixed 32-byte output.
fn hkdf_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).expect("32-byte OKM always fits");
    okm
}

fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(CKey::from_slice(key));
    c.encrypt(Nonce::from_slice(nonce), Payload { msg: pt, aad })
        .expect("encryption is infallible")
}

fn aead_decrypt(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let c = ChaCha20Poly1305::new(CKey::from_slice(key));
    c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .ok()
}

/// One recipient stanza: wraps the file key for one X25519 recipient.
#[derive(Debug, Clone)]
pub struct Stanza {
    /// Bech32 public key of the recipient.
    pub recipient: String,
    /// Ephemeral public key used for this file (32 bytes).
    pub ephemeral: Vec<u8>,
    /// Wrap nonce (12 bytes).
    pub nonce: Vec<u8>,
    /// Wrapped file key (file key + 16-byte tag).
    pub wrapped: Vec<u8>,
}

/// Sealed payload produced by [`seal`].
#[derive(Debug, Clone)]
pub struct Sealed {
    /// `MAGIC || ephemeral_pub || nonce || ciphertext`
    pub blob: Vec<u8>,
    /// Per-recipient wrap stanzas.
    pub stanzas: Vec<Stanza>,
}

const MAGIC: &[u8; 8] = b"SIGMAAGE";

/// Encrypt `plaintext` for a list of bech32 `age1...` recipients.
pub fn seal(recipients: &[String], plaintext: &[u8]) -> Result<Sealed, String> {
    if recipients.is_empty() {
        return Err("no recipients".into());
    }
    let mut recip_pubs = Vec::with_capacity(recipients.len());
    for r in recipients {
        recip_pubs.push(decode_public(r).ok_or_else(|| format!("bad recipient key: {r}"))?);
    }

    // File key + ephemeral keypair.
    let mut file_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut file_key);
    let eph = generate_keypair();
    let eph_pub_bytes = eph.public.as_bytes().to_vec();

    // Header AAD binds blob to recipients.
    let mut aad = Vec::with_capacity(8 + 32 + recip_pubs.len() * 32);
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&eph_pub_bytes);
    for p in &recip_pubs {
        aad.extend_from_slice(p.as_bytes());
    }

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ct = aead_encrypt(&file_key, &nonce_bytes, &aad, plaintext);

    let mut blob = Vec::with_capacity(8 + 32 + 12 + ct.len());
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&eph_pub_bytes);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);

    // Wrap file key per recipient.
    let mut stanzas = Vec::with_capacity(recip_pubs.len());
    for (r, pub_) in recipients.iter().zip(recip_pubs.iter()) {
        let shared = eph.secret.diffie_hellman(pub_);
        let salt: Vec<u8> = eph_pub_bytes
            .iter()
            .chain(pub_.as_bytes().iter())
            .copied()
            .collect();
        let wrap_key = hkdf_32(shared.as_bytes(), &salt, b"sigmaos-age-wrap");
        let mut wn = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut wn);
        let wrapped = aead_encrypt(&wrap_key, &wn, r.as_bytes(), &file_key);
        stanzas.push(Stanza {
            recipient: r.clone(),
            ephemeral: eph_pub_bytes.clone(),
            nonce: wn.to_vec(),
            wrapped,
        });
    }

    Ok(Sealed { blob, stanzas })
}

/// Decrypt a [`Sealed`] payload using an `AGE-SECRET-KEY-1...` identity.
pub fn open(secret_str: &str, sealed: &Sealed) -> Result<Vec<u8>, String> {
    let kp = decode_secret(secret_str).ok_or("bad secret key")?;
    let recip_pub = encode_public(&kp.public);

    let stanza = sealed
        .stanzas
        .iter()
        .find(|s| s.recipient == recip_pub)
        .ok_or("identity is not a recipient of this file")?;
    if stanza.ephemeral.len() != 32 || stanza.nonce.len() != 12 {
        return Err("malformed stanza".into());
    }
    let eph_bytes: [u8; 32] = stanza.ephemeral[..32].try_into().unwrap();
    let eph_pub = PublicKey::from(eph_bytes);
    let shared = kp.secret.diffie_hellman(&eph_pub);
    // Salt must match seal(): ephemeral_pub || recipient_pub.
    let salt: Vec<u8> = stanza
        .ephemeral
        .iter()
        .chain(kp.public.as_bytes().iter())
        .copied()
        .collect();
    let wrap_key = hkdf_32(shared.as_bytes(), &salt, b"sigmaos-age-wrap");

    let mut wn = [0u8; 12];
    wn.copy_from_slice(&stanza.nonce);
    let file_key_vec = aead_decrypt(&wrap_key, &wn, stanza.recipient.as_bytes(), &stanza.wrapped)
        .ok_or("key unwrap failed")?;
    if file_key_vec.len() != 32 {
        return Err("bad file key".into());
    }
    let mut file_key = [0u8; 32];
    file_key.copy_from_slice(&file_key_vec);

    // Rebuild AAD from blob header.
    if sealed.blob.len() < 8 + 32 + 12 + 16 {
        return Err("blob too short".into());
    }
    if &sealed.blob[..8] != MAGIC {
        return Err("bad magic".into());
    }
    let mut aad = Vec::with_capacity(sealed.blob.len());
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&sealed.blob[8..40]); // ephemeral pub
    for s in &sealed.stanzas {
        if let Some(p) = decode_public(&s.recipient) {
            aad.extend_from_slice(p.as_bytes());
        }
    }

    let mut bn = [0u8; 12];
    bn.copy_from_slice(&sealed.blob[40..52]);
    let ct = &sealed.blob[52..];
    aead_decrypt(&file_key, &bn, &aad, ct).ok_or("payload decrypt failed".into())
}

/// SHA-256 hex digest.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- Wire format ----
//
// Sealed payloads serialize as:
//   "SIGAGE01" (8B magic)
//   u32be stanza_count
//   per stanza:
//     u16be recipient_len, recipient bech32 bytes
//     u32be ephemeral_len, ephemeral bytes (32)
//     u32be nonce_len, nonce bytes (12)
//     u32be wrapped_len, wrapped bytes
//   blob bytes (MAGIC || eph || nonce || ct)

const WIRE_MAGIC: &[u8; 8] = b"SIGAGE01";

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn get_u16(b: &[u8], off: &mut usize) -> Option<u16> {
    let v = u16::from_be_bytes(b.get(*off..*off + 2)?.try_into().ok()?);
    *off += 2;
    Some(v)
}
fn get_u32(b: &[u8], off: &mut usize) -> Option<u32> {
    let v = u32::from_be_bytes(b.get(*off..*off + 4)?.try_into().ok()?);
    *off += 4;
    Some(v)
}
fn get_bytes<'a>(b: &'a [u8], off: &mut usize, len: usize) -> Option<&'a [u8]> {
    let v = b.get(*off..*off + len)?;
    *off += len;
    Some(v)
}

/// Serialize a `Sealed` to its wire bytes.
pub fn encode_sealed(sealed: &Sealed) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(WIRE_MAGIC);
    put_u32(&mut out, sealed.stanzas.len() as u32);
    for s in &sealed.stanzas {
        let rb = s.recipient.as_bytes();
        put_u16(&mut out, rb.len() as u16);
        out.extend_from_slice(rb);
        put_u32(&mut out, s.ephemeral.len() as u32);
        out.extend_from_slice(&s.ephemeral);
        put_u32(&mut out, s.nonce.len() as u32);
        out.extend_from_slice(&s.nonce);
        put_u32(&mut out, s.wrapped.len() as u32);
        out.extend_from_slice(&s.wrapped);
    }
    out.extend_from_slice(&sealed.blob);
    out
}

/// Parse wire bytes back into a `Sealed`.
pub fn decode_sealed(data: &[u8]) -> Result<Sealed, String> {
    if data.len() < 12 || &data[..8] != WIRE_MAGIC {
        return Err("not a SIGAGE01 file".into());
    }
    let mut off = 8usize;
    let count = get_u32(data, &mut off).ok_or("truncated header")? as usize;
    let mut stanzas = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let rlen = get_u16(data, &mut off).ok_or("truncated stanza")? as usize;
        let recipient = String::from_utf8(
            get_bytes(data, &mut off, rlen)
                .ok_or("truncated recipient")?
                .to_vec(),
        )
        .map_err(|_| "bad recipient utf8")?;
        let elen = get_u32(data, &mut off).ok_or("truncated stanza")? as usize;
        let ephemeral = get_bytes(data, &mut off, elen)
            .ok_or("truncated ephemeral")?
            .to_vec();
        let nlen = get_u32(data, &mut off).ok_or("truncated stanza")? as usize;
        let nonce = get_bytes(data, &mut off, nlen)
            .ok_or("truncated nonce")?
            .to_vec();
        let wlen = get_u32(data, &mut off).ok_or("truncated stanza")? as usize;
        let wrapped = get_bytes(data, &mut off, wlen)
            .ok_or("truncated wrapped")?
            .to_vec();
        stanzas.push(Stanza {
            recipient,
            ephemeral,
            nonce,
            wrapped,
        });
    }
    let blob = data[off..].to_vec();
    if blob.len() < 8 + 32 + 12 + 16 {
        return Err("truncated blob".into());
    }
    if &blob[..8] != MAGIC {
        return Err("bad blob magic".into());
    }
    Ok(Sealed { blob, stanzas })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bech32_roundtrip_aaa() {
        // Arrange
        let data = [0xabu8; 32];
        // Act
        let enc = bech32_encode("age", &data);
        // Assert
        assert!(enc.starts_with("age1"));
        let (hrp, dec) = bech32_decode(&enc).unwrap();
        assert_eq!(hrp, "age");
        assert_eq!(dec, data);
        assert!(bech32_decode("age1!!!").is_none());
        assert!(bech32_decode(
            "xx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        )
        .is_none());
    }

    #[test]
    fn test_keypair_encode_decode_aaa() {
        // Arrange
        let kp = generate_keypair();
        // Act
        let sec = encode_secret(&kp.secret);
        let pub_ = encode_public(&kp.public);
        // Assert
        assert!(sec.starts_with("AGE-SECRET-KEY-1"));
        assert!(pub_.starts_with("age1"));
        let back = decode_secret(&sec).unwrap();
        assert_eq!(encode_public(&back.public), pub_);
    }

    #[test]
    fn test_seal_open_roundtrip_aaa() {
        // Arrange
        let alice = generate_keypair();
        let bob = generate_keypair();
        let alice_pub = encode_public(&alice.public);
        let bob_pub = encode_public(&bob.public);
        let secret = encode_secret(&alice.secret);
        let pt = b"secret message for alice and bob";
        // Act
        let sealed = seal(&[alice_pub.clone(), bob_pub], pt).unwrap();
        // Assert: alice opens
        assert_eq!(open(&secret, &sealed).unwrap(), pt);
        // bob opens too
        let bob_secret = encode_secret(&bob.secret);
        assert_eq!(open(&bob_secret, &sealed).unwrap(), pt);
        // outsider fails
        let carol = generate_keypair();
        let carol_secret = encode_secret(&carol.secret);
        assert!(open(&carol_secret, &sealed).is_err());
        // tampered blob fails
        let mut bad = sealed.clone();
        let n = bad.blob.len();
        bad.blob[n - 1] ^= 1;
        assert!(open(&secret, &bad).is_err());
    }

    #[test]
    fn test_seal_rejects_bad_recipient_aaa() {
        // Arrange & Act & Assert
        assert!(seal(&["not-a-key".into()], b"x").is_err());
        assert!(seal(&[], b"x").is_err());
    }

    #[test]
    fn test_wire_roundtrip() {
        // Arrange
        let alice = generate_keypair();
        let bob = generate_keypair();
        let alice_pub = encode_public(&alice.public);
        let bob_pub = encode_public(&bob.public);
        let sealed = seal(&[alice_pub.clone(), bob_pub], b"wire test").unwrap();

        // Act
        let wire = encode_sealed(&sealed);
        let back = decode_sealed(&wire).unwrap();

        // Assert
        assert_eq!(back.stanzas.len(), 2);
        assert_eq!(back.blob, sealed.blob);
        let alice_secret = encode_secret(&alice.secret);
        assert_eq!(open(&alice_secret, &back).unwrap(), b"wire test");
    }

    #[test]
    fn test_decode_rejects_garbage() {
        assert!(decode_sealed(b"hello").is_err());
        assert!(decode_sealed(&[0u8; 64]).is_err());
    }
}
