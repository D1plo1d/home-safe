# Vendored code

## embedded-quic

`embedded-quic` 0.5.0 from crates.io (https://github.com/microtun/embedded-quic,
MIT OR Apache-2.0), with three changes. The two that matter: **a server can present an X.509
certificate**, and **a client can talk to an ordinary X.509 server**.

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

The second, for a device sending to its lookup server over HTTP/3:

- `PeerAuth::AnyX509Server` (client only): no `server_certificate_type`
  extension is sent, so any TLS server answers with its X.509 chain. The
  leaf's key must still sign the handshake (CertificateVerify); the chain
  is not checked but kept, as DER, for the application to check
  (`Connection::peer_certificates`, with `alloc`).
- `tls/client.rs` (the ClientHello and EncryptedExtensions),
  `tls/certificate.rs` (reading the chain and the leaf's key with a small
  DER walk), `tls/mod.rs` (keeping it), `connection/mod.rs` (the accessor,
  and refusing the mode on a server), `config.rs` (the mode).

A third, small one, in `tls/kex/mlkem.rs`: a client generating its ML-KEM key
and using it are separate functions, and with `alloc` the key between them is
on the heap. That takes 11 kB off the deepest stack of a handshake
(`bench/stack`).

Clients that offer raw public keys behave exactly as before, and the crate's
own tests pass unchanged (`RUST_MIN_STACK=33554432 cargo test`; the larger
stack is needed by upstream's loopback tests in debug builds).

Verified against Chrome by the end-to-end test (`web/bootstrap/tests/e2e.mjs`). This change should be offered
upstream; until it lands there, this copy is what the project builds.

To update: replace the directory with the new upstream release and reapply
the patches, which touch only the files above.
