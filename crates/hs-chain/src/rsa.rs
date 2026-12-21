//! RSA signature verification: PKCS#1 v1.5 (certificates) and PSS (TLS 1.3
//! handshakes), for moduli of 2048 to 4096 bits. Verification only uses the
//! public key, so nothing here needs to be constant-time.
//!
//! The arithmetic is Montgomery multiplication on 32-bit limbs, written out
//! rather than taken from a big-number crate: a verify is one modular
//! exponentiation by a small exponent, and this keeps it to a few
//! kilobytes of code.

use sha2::digest::Digest;

use crate::Error;

/// The most limbs a modulus has (4096 bits).
const LIMBS: usize = 128;

/// The hash a signature uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RsaHash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaHash {
    fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn digest(self, parts: &[&[u8]], out: &mut [u8; 64]) -> usize {
        fn run<D: Digest>(parts: &[&[u8]], out: &mut [u8; 64]) -> usize {
            let mut d = D::new();
            for p in parts {
                d.update(p);
            }
            let r = d.finalize();
            out[..r.len()].copy_from_slice(&r);
            r.len()
        }
        match self {
            Self::Sha256 => run::<sha2::Sha256>(parts, out),
            Self::Sha384 => run::<sha2::Sha384>(parts, out),
            Self::Sha512 => run::<sha2::Sha512>(parts, out),
        }
    }

    /// The DER DigestInfo prefix PKCS#1 v1.5 puts before the digest.
    fn digest_info(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

/// A public key: the modulus, big-endian without leading zeros, and the
/// exponent.
#[derive(Clone, Copy)]
pub(crate) struct RsaKey<'a> {
    pub n: &'a [u8],
    pub e: u32,
}

impl<'a> RsaKey<'a> {
    pub(crate) fn new(n: &'a [u8], e: &[u8]) -> Result<Self, Error> {
        let n = strip(n);
        let e = strip(e);
        if !(256..=512).contains(&n.len()) || n.last().is_none_or(|b| b & 1 == 0) {
            return Err(Error::Unsupported);
        }
        if e.is_empty() || e.len() > 4 {
            return Err(Error::Unsupported);
        }
        let e = e.iter().fold(0u32, |a, &b| a << 8 | u32::from(b));
        if e < 3 || e & 1 == 0 {
            return Err(Error::Unsupported);
        }
        Ok(Self { n, e })
    }

    /// `signature ^ e mod n`, big-endian, the modulus's length, into `out`.
    fn open(&self, signature: &[u8], out: &mut [u8; 4 * LIMBS]) -> Result<usize, Error> {
        let len = self.n.len();
        if signature.len() != len {
            return Err(Error::BadSignature);
        }
        let limbs = len.div_ceil(4);
        let mut n = [0u32; LIMBS];
        let mut s = [0u32; LIMBS];
        load(self.n, &mut n[..limbs]);
        load(signature, &mut s[..limbs]);
        if !less(&s[..limbs], &n[..limbs]) {
            return Err(Error::BadSignature);
        }
        let n = &n[..limbs];
        let n0 = inverse(n[0]).wrapping_neg();
        // R^2 mod n, by doubling 1 up 2 * 32 * limbs times.
        let mut r2 = [0u32; LIMBS];
        r2[0] = 1;
        for _ in 0..64 * limbs {
            double_mod(&mut r2[..limbs], n);
        }
        let mut base = [0u32; LIMBS];
        mont_mul(&s[..limbs], &r2[..limbs], n, n0, &mut base[..limbs]);
        // Square-and-multiply over the exponent's bits.
        let mut acc = base;
        let top = 31 - self.e.leading_zeros();
        let mut t = [0u32; LIMBS];
        for bit in (0..top).rev() {
            mont_mul(&acc[..limbs], &acc[..limbs], n, n0, &mut t[..limbs]);
            acc = t;
            if self.e >> bit & 1 == 1 {
                mont_mul(&acc[..limbs], &base[..limbs], n, n0, &mut t[..limbs]);
                acc = t;
            }
        }
        // Out of Montgomery form.
        let mut one = [0u32; LIMBS];
        one[0] = 1;
        mont_mul(&acc[..limbs], &one[..limbs], n, n0, &mut t[..limbs]);
        store(&t[..limbs], &mut out[..len]);
        Ok(len)
    }

    /// PKCS#1 v1.5 (RSASSA-PKCS1-v1_5).
    pub(crate) fn verify_pkcs1(
        &self,
        hash: RsaHash,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let mut em = [0u8; 4 * LIMBS];
        let len = self.open(signature, &mut em)?;
        let em = &em[..len];
        let mut digest = [0u8; 64];
        let dlen = hash.digest(&[message], &mut digest);
        let info = hash.digest_info();
        let tail = info.len() + dlen;
        let pad = len.checked_sub(3 + tail).ok_or(Error::BadSignature)?;
        let good = em[0] == 0
            && em[1] == 1
            && em[2..2 + pad].iter().all(|&b| b == 0xff)
            && pad >= 8
            && em[2 + pad] == 0
            && &em[3 + pad..3 + pad + info.len()] == info
            && em[len - dlen..] == digest[..dlen];
        if good {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// PSS with MGF1 of the same hash and a salt as long as the hash
    /// (what TLS 1.3's rsa_pss_rsae schemes require).
    pub(crate) fn verify_pss(
        &self,
        hash: RsaHash,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let mut em_full = [0u8; 4 * LIMBS];
        let len = self.open(signature, &mut em_full)?;
        let mod_bits = 8 * len - self.n[0].leading_zeros() as usize;
        let em_bits = mod_bits - 1;
        let em_len = em_bits.div_ceil(8);
        // When emBits is a multiple of 8 the leading byte of the opened
        // value must be zero and is dropped.
        let em = &em_full[len - em_len..len];
        if em_len < len && em_full[0] != 0 {
            return Err(Error::BadSignature);
        }
        let h_len = hash.len();
        let s_len = h_len;
        if em_len < h_len + s_len + 2 || em[em_len - 1] != 0xbc {
            return Err(Error::BadSignature);
        }
        let db_len = em_len - h_len - 1;
        let (masked_db, rest) = em.split_at(db_len);
        let h = &rest[..h_len];
        let unused = 8 * em_len - em_bits;
        if unused > 0 && masked_db[0] >> (8 - unused) != 0 {
            return Err(Error::BadSignature);
        }
        let mut db = [0u8; 4 * LIMBS];
        let db = &mut db[..db_len];
        db.copy_from_slice(masked_db);
        // MGF1.
        let mut counter = 0u32;
        let mut at = 0;
        while at < db_len {
            let mut block = [0u8; 64];
            hash.digest(&[h, &counter.to_be_bytes()], &mut block);
            for (d, m) in db[at..].iter_mut().zip(&block[..h_len]) {
                *d ^= m;
            }
            at += h_len;
            counter += 1;
        }
        if unused > 0 {
            db[0] &= 0xff >> unused;
        }
        let ps = db_len - s_len - 1;
        if db[..ps].iter().any(|&b| b != 0) || db[ps] != 1 {
            return Err(Error::BadSignature);
        }
        let salt = &db[ps + 1..];
        let mut m_hash = [0u8; 64];
        hash.digest(&[message], &mut m_hash);
        let mut expected = [0u8; 64];
        hash.digest(&[&[0u8; 8], &m_hash[..h_len], salt], &mut expected);
        if expected[..h_len] == *h {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

fn strip(b: &[u8]) -> &[u8] {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[first..]
}

/// Big-endian bytes into little-endian limbs.
fn load(bytes: &[u8], limbs: &mut [u32]) {
    limbs.fill(0);
    for (i, &b) in bytes.iter().rev().enumerate() {
        limbs[i / 4] |= u32::from(b) << (8 * (i % 4));
    }
}

fn store(limbs: &[u32], bytes: &mut [u8]) {
    let len = bytes.len();
    for (i, b) in bytes.iter_mut().rev().enumerate() {
        *b = (limbs[i / 4] >> (8 * (i % 4))) as u8;
    }
    let _ = len;
}

fn less(a: &[u32], b: &[u32]) -> bool {
    for i in (0..a.len()).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn sub_in_place(a: &mut [u32], b: &[u32]) -> u32 {
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let d = u64::from(a[i])
            .wrapping_sub(u64::from(b[i]))
            .wrapping_sub(borrow);
        a[i] = d as u32;
        borrow = (d >> 63) & 1;
    }
    borrow as u32
}

/// a = 2a mod n, for a < n.
fn double_mod(a: &mut [u32], n: &[u32]) {
    let mut carry = 0u32;
    for x in a.iter_mut() {
        let next = *x >> 31;
        *x = *x << 1 | carry;
        carry = next;
    }
    if carry == 1 || !less(a, n) {
        sub_in_place(a, n);
    }
}

/// The inverse of an odd number modulo 2^32.
fn inverse(x: u32) -> u32 {
    let mut y = x;
    for _ in 0..5 {
        y = y.wrapping_mul(2u32.wrapping_sub(x.wrapping_mul(y)));
    }
    y
}

/// out = a * b / R mod n (coarsely integrated operand scanning).
#[allow(clippy::needless_range_loop)]
fn mont_mul(a: &[u32], b: &[u32], n: &[u32], n0: u32, out: &mut [u32]) {
    let k = n.len();
    let mut t = [0u32; LIMBS + 2];
    for i in 0..k {
        let mut carry = 0u64;
        for j in 0..k {
            let s = u64::from(t[j]) + u64::from(a[j]) * u64::from(b[i]) + carry;
            t[j] = s as u32;
            carry = s >> 32;
        }
        let s = u64::from(t[k]) + carry;
        t[k] = s as u32;
        t[k + 1] = (s >> 32) as u32;
        let m = t[0].wrapping_mul(n0);
        let mut carry = (u64::from(t[0]) + u64::from(m) * u64::from(n[0])) >> 32;
        for j in 1..k {
            let s = u64::from(t[j]) + u64::from(m) * u64::from(n[j]) + carry;
            t[j - 1] = s as u32;
            carry = s >> 32;
        }
        let s = u64::from(t[k]) + carry;
        t[k - 1] = s as u32;
        t[k] = t[k + 1] + (s >> 32) as u32;
    }
    out.copy_from_slice(&t[..k]);
    if t[k] != 0 || !less(out, n) {
        sub_in_place(out, n);
    }
}
