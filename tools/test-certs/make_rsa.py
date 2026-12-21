"""Makes an RSA chain for tests of RSA certificates (Tailscale's relays have
had RSA certificates from several authorities): a 4096-bit root signing with
SHA-384, a 2048-bit intermediate, and a 2048-bit server certificate for
`relay.test`, `localhost` and 127.0.0.1, with the server's key for test
servers. The outputs are committed; run this only to change them:

    python3 tools/test-certs/make_rsa.py
"""

import pathlib
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from make import HERE, certificate, write  # noqa: E402


def main():
    root_key = rsa.generate_private_key(65537, 4096)
    intermediate_key = rsa.generate_private_key(65537, 2048)
    server_key = rsa.generate_private_key(65537, 2048)
    root = certificate("Home Secure Test RSA Root", root_key, "Home Secure Test RSA Root", root_key,
                       hashes.SHA384(), True, (2020, 1, 1), (2050, 1, 1))
    intermediate = certificate("Home Secure Test RSA Intermediate", intermediate_key,
                               "Home Secure Test RSA Root", root_key, hashes.SHA256(), True,
                               (2020, 1, 1), (2050, 1, 1))
    server = certificate("relay.test", server_key, "Home Secure Test RSA Intermediate",
                         intermediate_key, hashes.SHA256(), False, (2025, 1, 1), (2040, 1, 1),
                         ["relay.test", "localhost", "127.0.0.1"])
    for stem, cert in [("rsa-root", root), ("rsa-intermediate", intermediate), ("rsa-server", server)]:
        write(stem, cert)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    (HERE / "rsa-server-chain.pem").write_bytes(pem(server) + pem(intermediate))
    (HERE / "rsa-server-key.pem").write_bytes(server_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


if __name__ == "__main__":
    main()
