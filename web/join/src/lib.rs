//! How a person lets a new browser in from one they already use, with a QR code
//! between the two (`docs/protocols/join.md`).
//!
//! The new browser asks with a key made for this once; the other answers with
//! the vault's key, sealed so that only the new browser can open it. What they say
//! passes through a server that must not be trusted with it. So each part also
//! depends on a secret that is in the QR code and nowhere else, which the server
//! does not have, and whoever only saw the code cannot open the answer without
//! the new browser's key.
//!
//! A module of its own, because most people need it a few times in their life and
//! the app has to open fast. It is called as `web/bootstrap`'s module is, and
//! imports nothing. `code` below is what a QR code carries, 81 bytes:
//! kind\[1\] ‖ id\[16\] ‖ secret\[32\] ‖ bind\[32\].
//!
//! | Operation | Input | Output |
//! |---|---|---|
//! | 1 | seed\[64\] ‖ phone\[16\] | what binds a code of kind 1 to the new browser's keys\[32\] |
//! | 2 | nonce\[32\] | what binds a code of kind 2 to the nonce\[32\] |
//! | 3 | code ‖ seed\[64\] ‖ phone\[16\] ‖ name | request; `phone` is what the vault is to know the new browser by |
//! | 4 | code ‖ request | phone\[16\] ‖ the new browser's name; refused if the request does not go with the code |
//! | 5 | code ‖ random\[32\] ‖ vault key\[32\] ‖ request | answer |
//! | 6 | code ‖ seed\[64\] ‖ phone\[16\] ‖ name length\[1\] ‖ name ‖ answer | vault key\[32\] |
//! | 7 | code ‖ nonce\[32\] ‖ request | four digits, as text; refused if the nonce does not go with the code |
//! | 8 | text | the QR code: side\[1\] ‖ a byte for each module, row by row, 1 for dark |

#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

use alloc::vec::Vec;

use hs_crypto::aead::{TAG_LEN, open, seal};
use hs_crypto::ct_eq;
use hs_crypto::identity::{CIPHERTEXT_LEN, IdentityPublic, IdentitySecret, PUBLIC_LEN, SEED_LEN};
use hs_crypto::kdf::{Prk, SymmetricKey, hmac_sha256, sha256};
use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};

const CODE_LEN: usize = 81;
const MAC_LEN: usize = 32;
const VAULT_KEY_LEN: usize = 32;
/// The longest name a browser may give itself, in bytes.
const MAX_NAME: usize = 60;
/// What the vault knows a browser by: a hash of its keys (`docs/protocols/vault.md`).
const PHONE_LEN: usize = 16;
const VERSION: u8 = 2;
/// The new browser shows the code; it is bound to the new browser's key.
const SHOWN_BY_THE_NEW: u8 = 1;
/// A browser that has the vault shows it; it is bound to a nonce, which that
/// browser says once it has heard a request, so that the digits both then show
/// could not have been worked towards.
const SHOWN_BY_THE_OTHER: u8 = 2;

/// What a QR code carries.
struct Code<'a> {
    whole: &'a [u8; CODE_LEN],
    kind: u8,
    secret: &'a [u8],
    bind: &'a [u8],
}

impl<'a> Code<'a> {
    fn split(input: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (whole, rest) = input.split_first_chunk::<CODE_LEN>()?;
        let kind = whole[0];
        let code = Self {
            whole,
            kind,
            secret: &whole[17..49],
            bind: &whole[49..],
        };
        matches!(kind, SHOWN_BY_THE_NEW | SHOWN_BY_THE_OTHER).then_some((code, rest))
    }

    /// Keys depend on all of the code, so nothing said under one means anything
    /// under another.
    fn keys(&self, shared: &[u8]) -> Prk {
        Prk::extract(self.whole, &[b"home-secure join", self.secret, shared])
    }

    fn mac(&self, said: &[u8]) -> [u8; MAC_LEN] {
        hmac_sha256(self.keys(&[]).key(b"request").expose(), &[said])
    }

    /// The public key, and the phone and the name, in a request that goes with this code.
    fn read<'r>(&self, request: &'r [u8]) -> Option<(IdentityPublic, &'r [u8])> {
        let (said, mac) = request.split_last_chunk::<MAC_LEN>()?;
        if !ct_eq(&self.mac(said), mac) {
            return None;
        }
        let (version, rest) = said.split_first()?;
        let (public, about) = rest.split_first_chunk::<PUBLIC_LEN>()?;
        let (phone, name) = about.split_first_chunk::<PHONE_LEN>()?;
        if *version != VERSION || name.len() > MAX_NAME || core::str::from_utf8(name).is_err() {
            return None;
        }
        if self.kind == SHOWN_BY_THE_NEW && !ct_eq(&bind_key(public, phone), self.bind) {
            return None;
        }
        Some((IdentityPublic::from_bytes(public).ok()?, about))
    }

    fn request(
        &self,
        secret: &IdentitySecret,
        phone: &[u8; PHONE_LEN],
        name: &[u8],
    ) -> Option<Vec<u8>> {
        if name.len() > MAX_NAME {
            return None;
        }
        let mut request = [&[VERSION][..], &secret.public().to_bytes(), phone, name].concat();
        let mac = self.mac(&request);
        request.extend_from_slice(&mac);
        Some(request)
    }
}

fn bind_key(public: &[u8; PUBLIC_LEN], phone: &[u8; PHONE_LEN]) -> [u8; 32] {
    sha256(&[b"home-secure join key", public, phone])
}

fn bind_nonce(nonce: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"home-secure join nonce", nonce])
}

/// The key an answer is sealed with. Used once: the KEM's secret is new each time.
fn answer_key(code: &Code<'_>, shared: &SymmetricKey) -> SymmetricKey {
    code.keys(shared.expose()).key(b"answer")
}

/// Carries out one operation. `None`: the input makes no sense, or what was said
/// does not go with the code.
pub fn call(op: u32, input: &[u8]) -> Option<Vec<u8>> {
    match op {
        1 => {
            let (seed, phone) = input.split_first_chunk::<SEED_LEN>()?;
            let public = IdentitySecret::from_seed(*seed).public().to_bytes();
            return Some(bind_key(&public, phone.try_into().ok()?).to_vec());
        }
        2 => return Some(bind_nonce(input.try_into().ok()?).to_vec()),
        8 => return qr(input),
        _ => {}
    }
    let (code, rest) = Code::split(input)?;
    match op {
        3 => {
            let (seed, rest) = rest.split_first_chunk::<SEED_LEN>()?;
            let (phone, name) = rest.split_first_chunk::<PHONE_LEN>()?;
            core::str::from_utf8(name).ok()?;
            code.request(&IdentitySecret::from_seed(*seed), phone, name)
        }
        4 => Some(code.read(rest)?.1.to_vec()),
        5 => {
            let (random, rest) = rest.split_first_chunk::<32>()?;
            let (vault_key, request) = rest.split_first_chunk::<VAULT_KEY_LEN>()?;
            let (public, _) = code.read(request)?;
            // Filled from the random bytes given, which are exactly what it takes.
            let mut entropy = |dest: &mut [u8]| dest.copy_from_slice(&random[..dest.len()]);
            let (ciphertext, shared) = public.encapsulate(&mut entropy);
            let mut sealed = *vault_key;
            let tag = seal(
                &answer_key(&code, &shared),
                0,
                &sha256(&[request]),
                &mut sealed,
            );
            Some([&ciphertext[..], &sealed, &tag].concat())
        }
        6 => {
            let (seed, rest) = rest.split_first_chunk::<SEED_LEN>()?;
            let (phone, rest) = rest.split_first_chunk::<PHONE_LEN>()?;
            let (len, rest) = rest.split_first()?;
            let (name, answer) = rest.split_at_checked(usize::from(*len))?;
            let (ciphertext, rest) = answer.split_first_chunk::<CIPHERTEXT_LEN>()?;
            let (vault_key, tag) = rest.split_first_chunk::<VAULT_KEY_LEN>()?;
            let tag: &[u8; TAG_LEN] = tag.try_into().ok()?;
            let secret = IdentitySecret::from_seed(*seed);
            // The answer is to what this browser asked, not to what somebody may
            // have made of it on the way.
            let request = code.request(&secret, phone, name)?;
            let mut opened = *vault_key;
            let key = answer_key(&code, &secret.decapsulate(ciphertext));
            open(&key, 0, &sha256(&[&request]), &mut opened, tag).ok()?;
            Some(opened.to_vec())
        }
        7 => {
            let (nonce, request) = rest.split_first_chunk::<32>()?;
            if code.kind != SHOWN_BY_THE_OTHER || !ct_eq(&bind_nonce(nonce), code.bind) {
                return None;
            }
            code.read(request)?;
            let hash = sha256(&[b"home-secure join digits", nonce, request]);
            let (first, _) = hash.split_first_chunk::<8>()?;
            let digits = u64::from_be_bytes(*first) % 10_000;
            Some(alloc::format!("{digits:04}").into_bytes())
        }
        _ => None,
    }
}

/// Draws a QR code. The caller puts the white border around it.
fn qr(text: &[u8]) -> Option<Vec<u8>> {
    // Room for what the links here need, several times over.
    const LARGEST: Version = Version::new(20);
    let text = core::str::from_utf8(text).ok()?;
    let mut scratch = [0u8; LARGEST.buffer_len()];
    let mut out = [0u8; LARGEST.buffer_len()];
    let code = QrCode::encode_text(
        text,
        &mut scratch,
        &mut out,
        QrCodeEcc::Low,
        Version::MIN,
        LARGEST,
        None,
        true,
    )
    .ok()?;
    let side = code.size();
    let mut drawn = alloc::vec![side as u8];
    for y in 0..side {
        drawn.extend((0..side).map(|x| u8::from(code.get_module(x, y))));
    }
    Some(drawn)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use alloc::vec::Vec;
    use core::cell::RefCell;

    #[global_allocator]
    static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        core::arch::wasm32::unreachable()
    }

    struct SingleThreaded(RefCell<(Vec<u8>, Vec<u8>)>);

    // SAFETY: wasm32-unknown-unknown has no threads; nothing else can reach
    // the cell while a call is using it.
    #[allow(unsafe_code)]
    unsafe impl Sync for SingleThreaded {}

    static GLOBAL: SingleThreaded = SingleThreaded(RefCell::new((Vec::new(), Vec::new())));

    /// Makes room for `len` bytes of input and returns where to write them.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_input(len: u32) -> *mut u8 {
        let input = &mut GLOBAL.0.borrow_mut().0;
        input.clear();
        input.resize(len as usize, 0);
        input.as_mut_ptr()
    }

    /// Carries out an operation on the input. Returns the length of the output,
    /// or -1 if the operation was refused.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_call(op: u32) -> i32 {
        let (input, output) = &mut *GLOBAL.0.borrow_mut();
        let result = super::call(op, input);
        // There are secrets in it; do not leave them lying in memory.
        input.iter_mut().for_each(|b| *b = 0);
        let ok = result.is_some();
        *output = result.unwrap_or_default();
        if ok { output.len() as i32 } else { -1 }
    }

    /// Where the output of the last operation is.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    pub extern "C" fn hs_output() -> *const u8 {
        GLOBAL.0.borrow().1.as_ptr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; SEED_LEN] = [5; SEED_LEN];
    const VAULT_KEY: [u8; 32] = [9; 32];
    const PHONE: [u8; PHONE_LEN] = [8; PHONE_LEN];
    const NAME: &[u8] = b"Chrome on Linux";

    fn code(kind: u8, bind: &[u8]) -> Vec<u8> {
        [&[kind][..], &[1; 16], &[2; 32], bind].concat()
    }
    fn by_the_new() -> Vec<u8> {
        code(1, &call(1, &[&SEED[..], &PHONE].concat()).unwrap())
    }
    fn by_the_other() -> Vec<u8> {
        code(2, &call(2, &[7; 32]).unwrap())
    }
    fn request(code: &[u8]) -> Vec<u8> {
        call(3, &[code, &SEED, &PHONE, NAME].concat()).unwrap()
    }
    fn answer(code: &[u8], request: &[u8]) -> Option<Vec<u8>> {
        call(5, &[code, &[3; 32], &VAULT_KEY, request].concat())
    }
    fn open(code: &[u8], seed: &[u8], answer: &[u8]) -> Option<Vec<u8>> {
        call(
            6,
            &[code, seed, &PHONE, &[NAME.len() as u8], NAME, answer].concat(),
        )
    }

    #[test]
    fn a_new_browser_gets_the_key() {
        for code in [by_the_new(), by_the_other()] {
            let request = request(&code);
            assert_eq!(
                call(4, &[&code[..], &request].concat()).unwrap(),
                [&PHONE[..], NAME].concat()
            );
            let answer = answer(&code, &request).unwrap();
            assert_eq!(open(&code, &SEED, &answer).unwrap(), VAULT_KEY);
            // Whoever saw the code and the answer but is not the one who asked.
            assert!(open(&code, &[6; SEED_LEN], &answer).is_none());
        }
    }

    #[test]
    fn nothing_changed_on_the_way_is_taken() {
        for code in [by_the_new(), by_the_other()] {
            let request = request(&code);
            let whole = answer(&code, &request).unwrap();
            for at in [0, 1, 700, request.len() - 40, request.len() - 1] {
                let mut other = request.clone();
                other[at] ^= 1;
                assert!(call(4, &[&code[..], &other].concat()).is_none());
                assert!(answer(&code, &other).is_none());
            }
            for at in [0, 1087, 1088, whole.len() - 1] {
                let mut other = whole.clone();
                other[at] ^= 1;
                assert!(open(&code, &SEED, &other).is_none());
            }
            // Any part of the code being another.
            for at in [0, 1, 17, 49] {
                let mut other = code.clone();
                other[at] ^= 1;
                assert!(call(4, &[&other[..], &request].concat()).is_none());
                assert!(open(&other, &SEED, &whole).is_none());
            }
        }
    }

    #[test]
    fn a_seen_code_does_not_let_another_key_in() {
        // Somebody who photographed the new browser's code can make a request
        // that has the right secret, but not one with a key of their own.
        let code = by_the_new();
        let theirs = call(3, &[&code[..], &[6; SEED_LEN], &PHONE, NAME].concat()).unwrap();
        assert!(call(4, &[&code[..], &theirs].concat()).is_none());
        // Nor put another phone's keys in the place of the new one's.
        let theirs = call(3, &[&code[..], &SEED, &[9; PHONE_LEN], NAME].concat()).unwrap();
        assert!(call(4, &[&code[..], &theirs].concat()).is_none());
        // One who photographed the other's gets as far as being shown, with
        // other digits than the new browser's.
        let code = by_the_other();
        let theirs = call(3, &[&code[..], &[6; SEED_LEN], &PHONE, NAME].concat()).unwrap();
        assert!(call(4, &[&code[..], &theirs].concat()).is_some());
        let digits = |request: &[u8]| call(7, &[&code[..], &[7; 32], request].concat()).unwrap();
        assert_eq!(digits(&request(&code)).len(), 4);
        assert_ne!(digits(&request(&code)), digits(&theirs));
        // And only the nonce that the code was made with gives digits at all.
        assert!(call(7, &[&code[..], &[8; 32], &request(&code)].concat()).is_none());
    }

    #[test]
    fn nonsense_is_refused() {
        for op in 0..10 {
            for len in [0, 1, 80, 81, 82, 200, 1400] {
                let _ = call(op, &alloc::vec![1; len]);
            }
        }
        let long = [&by_the_new()[..], &SEED, &PHONE, &[b'x'; 61]].concat();
        assert!(call(3, &long).is_none());
    }

    #[test]
    fn a_link_fits_a_code() {
        let link = alloc::format!(
            "https://d1plo1d.github.io/home-safe/#join.{}",
            "A".repeat(108)
        );
        let drawn = call(8, link.as_bytes()).unwrap();
        let side = usize::from(drawn[0]);
        assert_eq!(drawn.len(), 1 + side * side);
        assert!(side <= 57, "small enough to scan from a screen: {side}");
        // With the device where they meet, and three places to look for it.
        let link = alloc::format!(
            "https://d1plo1d.github.io/home-safe/#join.{}",
            "A".repeat(320)
        );
        assert!(call(8, link.as_bytes()).unwrap()[0] <= 69);
        // The corner's square.
        assert_eq!(drawn[1..8], [1; 7]);
    }
}
