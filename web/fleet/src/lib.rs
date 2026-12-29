//! What an owner's browser signs with their fleet key: membership cards, cells'
//! rosters, and that a device goes on without the rest of its cell (`crates/hs-card`, `docs/protocols/cluster.md`).
//! And with their vault's key, what their browsers leave with devices for each other.
//!
//! A module of its own, because most people never need it and the app has to
//! open fast. The page (`web/bootstrap/www/groups.js`) fetches it when somebody
//! makes a group. It is called as `web/bootstrap`'s module is, and imports
//! nothing.
//!
//! | Operation | Input | Output |
//! |---|---|---|
//! | 1 | seed\[32\] | fleet public key\[1312\] ‖ fleet id\[8\] |
//! | 2 | seed\[32\] ‖ signer\[32\] ‖ cell\[2\] ‖ issued\[8\] ‖ pairing code | card |
//! | 3 | seed\[32\] ‖ cell\[2\] ‖ serial\[8\] ‖ (length\[2\] ‖ pairing code) × n | roster; the length's highest bit: this one only helps |
//! | 5 | seed\[32\] ‖ cell\[2\] ‖ count\[4\] ‖ after\[32\] ‖ pairing code | statement |
//! | 6 | seed\[32\] of a vault's log | its name\[32\] |
//! | 7 | seed\[32\] ‖ body | an entry of that log (`docs/protocols/vault.md`) |
//! | 8 | seed\[32\] ‖ kind\[1\] ‖ body | that paper, signed (`docs/protocols/access.md`) |
//! | 9 | seed\[32\] | what papers call its key\[32\] |
//! | 10 | fleet public key\[1312\] ‖ (length\[3\] ‖ paper) × n | a byte for each, 1: it is good, and newer than those before it; and the mark\[4\] of what they come to |
//! | 20 | seed\[32\] of a phone or a backup code | the public key\[1312\] it signs with who a vault is for |
//! | 21 | seed\[32\] ‖ statement | signature\[2420\] |
//! | 22 | public key\[1312\] ‖ signature\[2420\] ‖ statement | nothing; refused if it is not good |
//! | 23 | seed\[64\] of a phone or a backup code | the public key\[1184\] that a new vault key is sealed to for it |
//! | 24 | random\[32\] ‖ vault key\[32\] ‖ public key\[1184\] ‖ statement | that key, sealed\[1136\] |
//! | 25 | seed\[64\] ‖ sealed\[1136\] ‖ statement | the vault key\[32\] |
//! | 4 | pairing code | identity\[32\] ‖ transport key\[64\] |

#![cfg_attr(target_arch = "wasm32", no_std)]

extern crate alloc;

use alloc::vec::Vec;

use hs_access::{Here, Kind, People, Taken};
use hs_card::{Card, CarryOn, FLEET_PUBLIC_LEN, FleetKey, FleetPublic, MAX_MEMBERS, Roster, vault};
use hs_crypto::aead::{TAG_LEN, open, seal};
use hs_crypto::identity::{CIPHERTEXT_LEN, IdentityPublic, IdentitySecret, PUBLIC_LEN, SEED_LEN};
use hs_crypto::kdf::{Prk, SymmetricKey};
use hs_provision::PairingCode;

fn pairing(text: &[u8]) -> Option<PairingCode> {
    PairingCode::from_text(core::str::from_utf8(text).ok()?).ok()
}

/// Goes through papers as a device does, so that the app goes by nothing that one made up.
fn check(input: &[u8]) -> Option<Vec<u8>> {
    let (key, mut rest) = input.split_at_checked(FLEET_PUBLIC_LEN)?;
    let mut people = People::new(&FleetPublic::from_bytes(key)?, Here::default(), 0);
    let mut out = Vec::new();
    while let Some((length, more)) = rest.split_first_chunk::<3>() {
        let length = u32::from_be_bytes([0, length[0], length[1], length[2]]);
        let (paper, more) = more.split_at_checked(length as usize)?;
        out.push(u8::from(people.take(paper) == Ok(Taken::New)));
        rest = more;
    }
    out.extend_from_slice(&people.mark().to_be_bytes());
    rest.is_empty().then_some(out)
}

/// Carries out one operation. `None`: the input makes no sense.
pub fn call(op: u32, input: &[u8]) -> Option<Vec<u8>> {
    if op == 4 {
        let code = pairing(input)?;
        return Some([&code.identity.0[..], &code.transport.0].concat());
    }
    if op == 10 {
        return check(input);
    }
    if op >= 22 {
        return for_a_phone(op, input);
    }
    let (seed, rest) = input.split_first_chunk::<32>()?;
    match op {
        6 => return Some(vault::log_from_seed(seed).to_vec()),
        7 => return vault::sign(seed, rest),
        8 => {
            let (kind, body) = rest.split_first()?;
            return Some(hs_access::sign(Kind((*kind).into()), body, &[*seed]));
        }
        9 => return Some(hs_access::key_hash(seed).to_vec()),
        20 => return Some(vault::member_public(seed)),
        21 => return Some(vault::sign_statement(seed, rest)),
        _ => {}
    }
    let key = FleetKey::from_seed(seed);
    match op {
        1 => {
            let public = key.public();
            Some([&public.as_bytes()[..], &public.id().0].concat())
        }
        2 => {
            let (signer, rest) = rest.split_first_chunk::<32>()?;
            let (cell, rest) = rest.split_first_chunk::<2>()?;
            let (issued, code) = rest.split_first_chunk::<8>()?;
            let code = pairing(code)?;
            Some(key.sign_card(&Card {
                identity: code.identity,
                transport: code.transport.0,
                signer: *signer,
                cell: u16::from_be_bytes(*cell),
                issued: u64::from_be_bytes(*issued),
            }))
        }
        3 => {
            let (cell, rest) = rest.split_first_chunk::<2>()?;
            let (serial, mut rest) = rest.split_first_chunk::<8>()?;
            let (mut members, mut helpers) = (Vec::new(), Vec::new());
            while let Some((len, more)) = rest.split_first_chunk::<2>() {
                let len = u16::from_be_bytes(*len);
                let (code, more) = more.split_at_checked(usize::from(len & 0x7fff))?;
                let identity = pairing(code)?.identity;
                members.push(identity);
                if len >> 15 == 1 {
                    helpers.push(identity);
                }
                rest = more;
            }
            if !rest.is_empty() || members.len() > MAX_MEMBERS {
                return None;
            }
            Some(key.sign_roster(&Roster {
                cell: u16::from_be_bytes(*cell),
                serial: u64::from_be_bytes(*serial),
                members,
                helpers,
            }))
        }
        5 => {
            let (cell, rest) = rest.split_first_chunk::<2>()?;
            let (count, rest) = rest.split_first_chunk::<4>()?;
            let (after, code) = rest.split_first_chunk::<32>()?;
            Some(key.sign_carry_on(&CarryOn {
                cell: u16::from_be_bytes(*cell),
                count: u32::from_be_bytes(*count),
                after: *after,
                device: pairing(code)?.identity,
            }))
        }
        _ => None,
    }
}

/// What a vault's new key is sealed with for one phone. Used once: the KEM's secret is new
/// each time. `statement` says of which vault, and which key.
fn sealed_with(shared: &SymmetricKey, statement: &[u8]) -> SymmetricKey {
    let label = b"home-secure vault key for a phone";
    Prk::extract(label, &[shared.expose(), statement]).key(b"key")
}

fn for_a_phone(op: u32, input: &[u8]) -> Option<Vec<u8>> {
    match op {
        22 => {
            let (public, rest) = input.split_at_checked(hs_card::FLEET_PUBLIC_LEN)?;
            let (signature, statement) = rest.split_at_checked(hs_card::SIGNATURE_LEN)?;
            vault::is_statement(public, signature, statement).then(Vec::new)
        }
        23 => {
            let secret = IdentitySecret::from_seed(input.try_into().ok()?);
            Some(secret.public().to_bytes().to_vec())
        }
        24 => {
            let (random, rest) = input.split_first_chunk::<32>()?;
            let (key, rest) = rest.split_first_chunk::<32>()?;
            let (public, statement) = rest.split_first_chunk::<PUBLIC_LEN>()?;
            let public = IdentityPublic::from_bytes(public).ok()?;
            let mut random = |out: &mut [u8]| out.copy_from_slice(&random[..out.len()]);
            let (to_it, shared) = public.encapsulate(&mut random);
            let mut key = *key;
            let tag = seal(&sealed_with(&shared, statement), 0, b"", &mut key);
            Some([&to_it[..], &key, &tag].concat())
        }
        25 => {
            let (seed, rest) = input.split_first_chunk::<SEED_LEN>()?;
            let (to_it, rest) = rest.split_first_chunk::<CIPHERTEXT_LEN>()?;
            let (key, rest) = rest.split_first_chunk::<32>()?;
            let (tag, statement) = rest.split_first_chunk::<TAG_LEN>()?;
            let shared = IdentitySecret::from_seed(*seed).decapsulate(to_it);
            let mut key = *key;
            open(&sealed_with(&shared, statement), 0, b"", &mut key, tag).ok()?;
            Some(key.to_vec())
        }
        _ => None,
    }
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
        // The seed is a secret; do not leave it lying in memory.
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
    use hs_provision::DeviceSecrets;

    #[test]
    fn what_it_signs_is_what_a_device_takes() {
        let seed = [7; 32];
        let codes: Vec<PairingCode> = [1, 2]
            .map(|n| {
                let transport = transport_key(n);
                DeviceSecrets::from_root_with_transport(&[n; 32], transport)
                    .pairing_code()
                    .clone()
            })
            .to_vec();
        let texts: Vec<Vec<u8>> = codes
            .iter()
            .map(|code| code.to_text().as_str().as_bytes().to_vec())
            .collect();
        let public = call(1, &seed).unwrap();
        assert_eq!(public.len(), FLEET_PUBLIC_LEN + 8);
        let fleet = FleetPublic::from_bytes(&public[..FLEET_PUBLIC_LEN]).unwrap();
        assert_eq!(fleet.id().0, public[FLEET_PUBLIC_LEN..]);

        let card = [&seed[..], &[3; 32], &[0, 9], &5u64.to_be_bytes(), &texts[0]].concat();
        let card = Card::verify(&call(2, &card).unwrap(), &fleet).unwrap();
        assert_eq!(card.identity, codes[0].identity);
        assert_eq!((card.signer, card.cell, card.issued), ([3; 32], 9, 5));

        let mut roster = [&seed[..], &[0, 9], &6u64.to_be_bytes()].concat();
        for text in &texts {
            roster.extend_from_slice(&(text.len() as u16).to_be_bytes());
            roster.extend_from_slice(text);
        }
        let signed = Roster::verify(&call(3, &roster).unwrap(), &fleet).unwrap();
        assert_eq!((signed.cell, signed.serial), (9, 6));
        assert_eq!(signed.members, [codes[0].identity, codes[1].identity]);
        roster.pop();
        assert!(call(3, &roster).is_none());

        let who = call(4, &texts[1]).unwrap();
        assert_eq!(who[..32], codes[1].identity.0);
        assert_eq!(who[32..], codes[1].transport.0);
    }

    #[test]
    fn a_new_vault_key_is_for_the_phone_it_is_sealed_to() {
        let public = call(23, &[4; 64]).unwrap();
        let sealed = call(24, &[&[1; 32][..], &[7; 32], &public, b"log one"].concat()).unwrap();
        assert_eq!(sealed.len(), 1136);
        let opened =
            |seed: u8, sealed: &[u8], of: &[u8]| call(25, &[&[seed; 64][..], sealed, of].concat());
        assert_eq!(opened(4, &sealed, b"log one").unwrap(), [7; 32]);
        assert_eq!(opened(5, &sealed, b"log one"), None);
        assert_eq!(opened(4, &sealed, b"log two"), None);

        let seed = [6; 32];
        let signature = call(21, &[&seed[..], b"said"].concat()).unwrap();
        let public = call(20, &seed).unwrap();
        assert!(call(22, &[&public[..], &signature, b"said"].concat()).is_some());
        assert!(call(22, &[&public[..], &signature, b"else"].concat()).is_none());
    }

    /// The app takes what an admin has signed, and nothing else.
    #[test]
    fn papers_are_checked_as_on_a_device() {
        use hs_access::make::{self, Somebody, Told};

        let who = |n: u8| Somebody {
            seed: [n; 32],
            identity: [n; 32],
            name: "",
        };
        let (ann, eve) = (who(7), who(8));
        let public = call(1, &ann.seed).unwrap();
        let told = |serial, by| {
            let people = [(ann, 0, &[][..]), (eve, 0, &[])];
            make::access(
                &Told {
                    fleet: public[FLEET_PUBLIC_LEN..].try_into().unwrap(),
                    serial,
                    people: &people,
                    ..Told::default()
                },
                by,
            )
        };
        let asked = |papers: &[Vec<u8>]| {
            let mut input = public[..FLEET_PUBLIC_LEN].to_vec();
            for paper in papers {
                input.extend_from_slice(&(paper.len() as u32).to_be_bytes()[1..]);
                input.extend_from_slice(paper);
            }
            call(10, &input).unwrap()
        };
        let good = asked(&[told(1, &ann)]);
        assert_eq!(good[0], 1);
        let forged = asked(&[told(1, &ann), told(2, &eve)]);
        assert_eq!(forged[..2], [1, 0]);
        assert_eq!(forged[2..], good[1..], "it changes nothing");
        // What this module signs is taken too.
        let ours = told(3, &ann);
        let body = <hs_access::Signed<'_> as hs_proto::Message>::decode(&ours)
            .unwrap()
            .body;
        let signed = call(8, &[&ann.seed[..], &[2], body].concat()).unwrap();
        assert_eq!(signed, ours);
        assert_eq!(asked(&[signed])[0], 1);
    }

    fn transport_key(n: u8) -> hs_cert::TransportPublic {
        hs_cert::TransportPublic([n; 64])
    }
}
