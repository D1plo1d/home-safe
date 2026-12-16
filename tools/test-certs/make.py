"""Makes the certificates the tests use: a test root, an intermediate and a
server certificate for `localhost` and `lookup.test`, laid out like a real
public chain (ECDSA throughout, as the device accepts); the same server
certificate signed by the root directly, for a server that sends just one;
and a second root and server certificate that no device trusts. Also the
test root as a bundle of roots, for a test page to give devices.

The outputs are committed; run this only to change them:

    python3 tools/test-certs/make.py

Needs the `cryptography` package (it comes with `aioquic`).
"""

import datetime
import hashlib
import ipaddress
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = pathlib.Path(__file__).parent
UTC = datetime.timezone.utc


def key(curve, seed):
    # Deterministic keys, so that making the files again changes nothing
    # but their signatures.
    order = {
        "P-256": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "P-384": int(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            16,
        ),
    }[curve]
    value = int.from_bytes(seed.encode() * 4, "big") % (order - 1) + 1
    return ec.derive_private_key(value, ec.SECP256R1() if curve == "P-256" else ec.SECP384R1())


def name(common):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def certificate(subject, subject_key, issuer, issuer_key, hash_, ca, start, end, names=()):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(subject_key.public_key())
        .serial_number(int.from_bytes(subject.encode()[:16], "big"))
        .not_valid_before(datetime.datetime(*start, tzinfo=UTC))
        .not_valid_after(datetime.datetime(*end, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca and issuer != subject else None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if names:
        sans = [
            x509.IPAddress(ipaddress.ip_address(n)) if n[0].isdigit() else x509.DNSName(n)
            for n in names
        ]
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    return builder.sign(issuer_key, hash_)


def write(stem, cert):
    (HERE / f"{stem}.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))


def main():
    root_key = key("P-384", "root")
    intermediate_key = key("P-256", "intermediate")
    server_key = key("P-256", "server")
    stranger_key = key("P-384", "stranger")
    root = certificate("Home Secure Test Root", root_key, "Home Secure Test Root", root_key,
                       hashes.SHA384(), True, (2020, 1, 1), (2050, 1, 1))
    intermediate = certificate("Home Secure Test Intermediate", intermediate_key,
                               "Home Secure Test Root", root_key, hashes.SHA384(), True,
                               (2020, 1, 1), (2050, 1, 1))
    names = ["localhost", "lookup.test", "127.0.0.1"]
    server = certificate("lookup.test", server_key, "Home Secure Test Intermediate",
                         intermediate_key, hashes.SHA256(), False, (2025, 1, 1), (2040, 1, 1),
                         names)
    # The same server key, signed by the root itself: for a test server
    # that sends a single certificate.
    direct = certificate("lookup.test", server_key, "Home Secure Test Root", root_key,
                         hashes.SHA384(), False, (2025, 1, 1), (2040, 1, 1), names)
    stranger = certificate("Somebody Else's Root", stranger_key, "Somebody Else's Root",
                           stranger_key, hashes.SHA384(), True, (2020, 1, 1), (2050, 1, 1))
    impostor = certificate("lookup.test", server_key, "Somebody Else's Root", stranger_key,
                           hashes.SHA384(), False, (2025, 1, 1), (2040, 1, 1), names)
    for stem, cert in [("root", root), ("intermediate", intermediate), ("server", server), ("direct", direct),
                       ("stranger", stranger), ("impostor", impostor)]:
        write(stem, cert)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    (HERE / "server-chain.pem").write_bytes(pem(server) + pem(intermediate))
    (HERE / "impostor-chain.pem").write_bytes(pem(impostor))
    (HERE / "server-key.pem").write_bytes(server_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (HERE / "server-key.raw").write_bytes(server_key.private_numbers().private_value.to_bytes(32, "big"))
    # The test root as a bundle of roots (crates/hs-chain), version 1, in
    # hex: what a test page gives devices in place of the app's.
    spki = root.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    bundle = (1).to_bytes(4, "big") + bytes([1]) + hashlib.sha256(root.subject.public_bytes()).digest()
    bundle += bytes([len(spki)]) + spki
    (HERE / "roots.hex").write_text(bundle.hex() + "\n")


main()
