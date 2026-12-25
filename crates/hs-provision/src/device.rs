//! Device-side secrets, all derived from one root.

use hs_cert::TransportPublic;
use hs_crypto::dh::DhSecret;
use hs_crypto::identity::{Fingerprint, IdentitySecret, SEED_LEN};
use hs_crypto::kdf::Prk;
use zeroize::Zeroizing;

use crate::code::PairingCode;
use crate::nearby::Onboarding;

const ROOT_LABEL: &[u8] = b"home-safe/device-root/v1";

/// The secrets a device holds from the factory.
///
/// Everything is derived from a single 32-byte root secret, which is the only
/// thing that has to be generated (from the hardware RNG, on first boot) and
/// stored (in encrypted flash). Derivation is one-way, so leaking one derived
/// secret does not reveal the others.
pub struct DeviceSecrets {
    identity_seed: Zeroizing<[u8; SEED_LEN]>,
    #[cfg_attr(not(feature = "device"), allow(dead_code))]
    transport_seed: Zeroizing<[u8; 32]>,
    pub(crate) provision_dh: DhSecret,
    pub(crate) code: PairingCode,
    backup_key: Zeroizing<[u8; 32]>,
}

/// Length of [`backup_password`].
pub const BACKUP_PASSWORD_LEN: usize = 19;

/// The password of the Wi-Fi network a device makes while its owner's is gone, from
/// [`DeviceSecrets::backup_key`]: four groups of four letters and digits, 80 bits,
/// none of which looks like another. A new owner has a new one.
pub fn backup_password(key: &[u8; 32], owner: &Fingerprint) -> [u8; BACKUP_PASSWORD_LEN] {
    let mut drawn = Zeroizing::new([0u8; 16]);
    Prk::extract(b"home-safe/backup-wifi/v1", &[key])
        .expand(&owner.0, &mut drawn[..])
        .expect("16 bytes is a valid HKDF output length");
    let mut password = [b'-'; BACKUP_PASSWORD_LEN];
    for (i, byte) in drawn.iter().enumerate() {
        password[i + i / 4] = b"0123456789abcdefghjkmnpqrstvwxyz"[usize::from(byte & 31)];
    }
    password
}

impl DeviceSecrets {
    /// Derives all device secrets from the root secret.
    #[cfg(feature = "device")]
    pub fn from_root(root: &[u8; 32]) -> Self {
        let mut secrets = Self::from_root_with_transport(root, TransportPublic([0; 64]));
        secrets.code.transport = secrets.transport().public();
        secrets
    }

    /// As [`DeviceSecrets::from_root`], for a caller that already knows the
    /// transport public key that it would compute, typically because it was
    /// saved at first boot. This skips an elliptic-curve multiplication and
    /// needs no elliptic-curve code.
    ///
    /// `transport` goes into the pairing code as given. Passing anything but
    /// the key derived from this root produces a pairing code that browsers
    /// cannot connect with.
    pub fn from_root_with_transport(root: &[u8; 32], transport: TransportPublic) -> Self {
        let prk = Prk::extract(ROOT_LABEL, &[root]);
        let derive = |label: &[u8]| Zeroizing::new(*prk.key(label).expose());
        let mut identity_seed = Zeroizing::new([0u8; SEED_LEN]);
        prk.expand(b"identity seed", &mut identity_seed[..])
            .expect("64 bytes is a valid HKDF output length");
        let provision_dh = DhSecret::from_bytes(*derive(b"provisioning dh"));
        // Computed once here: fingerprinting the identity runs ML-KEM key
        // generation, which is too slow to repeat for every audio frame.
        let code = PairingCode {
            provision_key: provision_dh.public(),
            pairing_secret: *derive(b"pairing secret"),
            identity: IdentitySecret::from_seed(*identity_seed)
                .public()
                .fingerprint(),
            transport,
            onboarding: Onboarding::SOUND,
        };
        Self {
            identity_seed,
            transport_seed: derive(b"transport key"),
            provision_dh,
            code,
            backup_key: derive(b"backup wifi"),
        }
    }

    /// What the passwords of its backup network come from ([`backup_password`]).
    pub fn backup_key(&self) -> &[u8; 32] {
        &self.backup_key
    }

    /// The key the device's TLS handshakes are signed with, and that its
    /// WebTransport certificates are for.
    ///
    /// Deriving it costs an elliptic-curve multiplication; keep the result
    /// around instead of calling this per connection.
    #[cfg(feature = "device")]
    pub fn transport(&self) -> hs_cert::TransportSecret {
        hs_cert::TransportSecret::from_seed(&self.transport_seed)
    }

    /// The device's long-term post-quantum identity.
    ///
    /// Expanding the identity runs ML-KEM key generation; keep the result
    /// around instead of calling this per connection.
    pub fn identity(&self) -> IdentitySecret {
        IdentitySecret::from_seed(*self.identity_seed)
    }

    /// Says how this device can be set up, which its pairing code then
    /// carries. Sound alone unless this is called.
    pub fn set_onboarding(&mut self, onboarding: Onboarding) {
        self.code.onboarding = onboarding;
    }

    /// The pairing code to print as this device's QR code.
    pub fn pairing_code(&self) -> &PairingCode {
        &self.code
    }
}

impl core::fmt::Debug for DeviceSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeviceSecrets(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_password_is_the_owners() {
        let a = DeviceSecrets::from_root(&[1u8; 32]);
        let b = DeviceSecrets::from_root(&[2u8; 32]);
        let of = |secrets: &DeviceSecrets, owner| {
            backup_password(secrets.backup_key(), &Fingerprint([owner; 32]))
        };
        let password = of(&a, 5);
        assert_eq!(password, of(&a, 5));
        assert_ne!(password, of(&a, 6));
        assert_ne!(password, of(&b, 5));
        for (i, c) in password.iter().enumerate() {
            let fits = match i % 5 {
                4 => *c == b'-',
                _ => c.is_ascii_digit() || c.is_ascii_lowercase() && !b"ilou".contains(c),
            };
            assert!(fits, "{}", core::str::from_utf8(&password).unwrap());
        }
    }

    #[test]
    fn derivation_is_deterministic_and_separated() {
        let a = DeviceSecrets::from_root(&[1u8; 32]);
        let b = DeviceSecrets::from_root(&[1u8; 32]);
        let c = DeviceSecrets::from_root(&[2u8; 32]);
        assert_eq!(a.pairing_code(), b.pairing_code());
        assert_ne!(a.pairing_code(), c.pairing_code());

        // The derived secrets must all differ from each other and the root.
        let code = a.pairing_code();
        assert_ne!(a.identity_seed[..32], code.pairing_secret);
        assert_ne!(code.pairing_secret, [1u8; 32]);
        assert_ne!(code.provision_key.0, code.pairing_secret);
        assert_eq!(code.identity, a.identity().public().fingerprint());
        assert_ne!(a.transport_seed[..], code.pairing_secret);
        assert_ne!(a.transport_seed[..], a.identity_seed[..32]);

        // The transport key in the code is the one the device holds, and a
        // device that saved it at first boot gets the same code back.
        assert_eq!(code.transport, a.transport().public());
        assert_ne!(code.transport, c.pairing_code().transport);
        let restarted = DeviceSecrets::from_root_with_transport(&[1u8; 32], code.transport);
        assert_eq!(restarted.pairing_code(), code);
    }
}
