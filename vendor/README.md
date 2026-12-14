# Vendored code

## embedded-quic

`embedded-quic` 0.5.0 from crates.io (https://github.com/microtun/embedded-quic,
MIT OR Apache-2.0), with one change: **a server can present an X.509
certificate.**

Upstream authenticates with raw public keys only (RFC 7250) and refuses a
client that does not offer them. Web browsers never offer them; they expect
an X.509 certificate, which WebTransport lets a page pin by hash. The patch:

- `Config::x509_certificate`: an optional DER certificate for the server's
  key. It is sent as opaque bytes and never parsed.
- `tls/server.rs`: a client that does not offer raw public keys is served
  that certificate instead of being refused, and the raw-public-key
  certificate type is only confirmed to clients that offered it.
- `tls/certificate.rs`, `tls/mod.rs`: the Certificate message writer takes
  the bytes to send, with a size limit suited to a certificate.

Clients that offer raw public keys behave exactly as before, and the crate's
own tests pass unchanged (`RUST_MIN_STACK=33554432 cargo test`; the larger
stack is needed by upstream's loopback tests in debug builds).

Verified against Chrome by the end-to-end test (`web/bootstrap/tests/e2e.mjs`). This change should be offered
upstream; until it lands there, this copy is what the project builds.

To update: replace the directory with the new upstream release and reapply
the patch, which touches only the four files above.
