//! Beside RustCrypto's `ml-kem`.

use super::*;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};

fn bytes<const N: usize>(seed: &mut u64) -> [u8; N] {
    core::array::from_fn(|_| {
        *seed = seed
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(0x1405_7b7e_f767_814f);
        (*seed >> 56) as u8
    })
}

#[test]
fn it_agrees_with_the_usual_one() {
    let mut seed = 1;
    for round in 0..200 {
        let key: [u8; SEED_LEN] = bytes(&mut seed);
        let theirs = DecapsulationKey::from_seed(key.into());
        let mut ours = [0; PUBLIC_LEN];
        public(&key, &mut ours);
        assert_eq!(ours[..], theirs.encapsulation_key().to_bytes()[..]);

        let random: [u8; 32] = bytes(&mut seed);
        let (said, shared) = theirs
            .encapsulation_key()
            .encapsulate_deterministic(&random.into());
        let mut ciphertext = [0; CIPHERTEXT_LEN];
        let mine = encapsulate(&ours, &random, &mut ciphertext).unwrap();
        assert_eq!((&ciphertext[..], &mine[..]), (&said[..], &shared[..]));
        assert_eq!(decapsulate(&key, &ours, &ciphertext), mine);

        // One that was changed anywhere, or is nonsense.
        let mut other = ciphertext;
        match round % 2 {
            0 => other[usize::from(random[0]) * 1087 / 255] ^= 1 << (random[1] % 8),
            _ => other = bytes(&mut seed),
        }
        let refused = decapsulate(&key, &ours, &other);
        assert_ne!(refused, mine);
        assert_eq!(
            refused[..],
            theirs.decapsulate(&Ciphertext::from(other))[..]
        );
    }
}

#[test]
fn a_key_with_a_number_too_large_is_refused() {
    let mut key = [0; PUBLIC_LEN];
    public(&[7; 64], &mut key);
    for (at, value, fits) in [(0, 3328u16, true), (0, 3329, false), (383, 4095, false)] {
        let mut key = key;
        // The first or the second of two numbers.
        let from = at / 3 * 3;
        match at % 3 {
            0 => {
                key[from] = value as u8;
                key[from + 1] = key[from + 1] & 0xf0 | (value >> 8) as u8;
            }
            _ => {
                key[from + 1] = key[from + 1] & 15 | (value << 4) as u8;
                key[from + 2] = (value >> 4) as u8;
            }
        }
        assert_eq!(check(&key).is_ok(), fits);
        assert_eq!(EncapsulationKey::new(&key.into()).is_ok(), fits);
        assert_eq!(encapsulate(&key, &[1; 32], &mut [0; 1088]).is_ok(), fits);
    }
}
