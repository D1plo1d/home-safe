//! Certificate encoding, parsing and proof of possession.

use super::*;

impl Tls {
    /// Validate the single raw public key and its authentication policy.
    pub(super) fn on_certificate(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(illegal("tls: non-empty certificate context"));
        }
        let mut list = Reader::new(r.vec24().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing certificate data"));
        }
        if list.is_empty() {
            // Only a client may send an empty Certificate.
            if self.is_client {
                return Err(TransportError::tls(
                    alert::DECODE_ERROR,
                    "tls: empty server certificate",
                ));
            }
            // A server only requests a certificate when it requires one.
            return Err(TransportError::tls(
                alert::CERTIFICATE_REQUIRED,
                "tls: client certificate required",
            ));
        }
        if self.is_client && matches!(cfg.peer_auth, PeerAuth::AnyX509Server) {
            return self.on_x509_chain(msg, list);
        }
        // RFC 7250 uses exactly one SubjectPublicKeyInfo entry.
        let spki = list.vec24().map_err(dec)?;
        let mut exts = Reader::new(list.vec16().map_err(dec)?);
        let mut seen = Vec::new();
        while !exts.is_empty() {
            next_extension(&mut exts, &mut seen)?;
        }
        if !list.is_empty() {
            return Err(TransportError::tls(
                alert::BAD_CERTIFICATE,
                "tls: multiple RPK entries",
            ));
        }
        // An explicitly insecure client still validates key encoding and
        // proof of possession; every other authenticated peer must be pinned.
        if !matches!(cfg.peer_auth, PeerAuth::Pinned(_))
            && !(self.is_client && matches!(cfg.peer_auth, PeerAuth::InsecureAcceptAnyServer))
        {
            return Err(TransportError::tls(
                alert::UNSUPPORTED_CERTIFICATE,
                "tls: certificate type not accepted",
            ));
        }
        // The exact DER prefix fixes the algorithm (and curve). Validate the
        // key before checking its pin.
        let key = PeerKey::from_spki(spki)?;
        let digest = auth::spki_sha256(spki);
        if let PeerAuth::Pinned(pins) = cfg.peer_auth
            && !pin_matches(pins, &digest)
        {
            return Err(TransportError::tls(
                alert::BAD_CERTIFICATE,
                "tls: peer key not trusted",
            ));
        }
        self.peer_key = Some(key);
        self.peer_spki_sha256 = Some(digest);
        self.record_handshake(msg);
        Ok(())
    }

    /// A server's X.509 chain, for a client that accepts any: the leaf's key
    /// must prove possession; the chain is kept for the application.
    fn on_x509_chain(&mut self, msg: &[u8], mut list: Reader<'_>) -> Result<(), TransportError> {
        let mut leaf = None;
        #[cfg(feature = "alloc")]
        let mut chain = alloc::vec::Vec::with_capacity(list.remaining());
        while !list.is_empty() {
            let cert = list.vec24().map_err(dec)?;
            let mut exts = Reader::new(list.vec16().map_err(dec)?);
            let mut seen = Vec::new();
            while !exts.is_empty() {
                next_extension(&mut exts, &mut seen)?;
            }
            if leaf.is_none() {
                leaf = Some(cert);
            }
            #[cfg(feature = "alloc")]
            {
                let [_, a, b, c] = (cert.len() as u32).to_be_bytes();
                chain.extend_from_slice(&[a, b, c]);
                chain.extend_from_slice(cert);
            }
        }
        let leaf = leaf.ok_or(TransportError::tls(
            alert::DECODE_ERROR,
            "tls: empty server certificate",
        ))?;
        let spki = x509_spki(leaf).ok_or_else(|| {
            TransportError::tls(alert::BAD_CERTIFICATE, "tls: malformed X.509 certificate")
        })?;
        let key = PeerKey::from_spki(spki)?;
        self.peer_spki_sha256 = Some(auth::spki_sha256(spki));
        self.peer_key = Some(key);
        #[cfg(feature = "alloc")]
        {
            self.peer_chain = chain;
        }
        self.record_handshake(msg);
        Ok(())
    }

    pub(super) fn on_certificate_verify(
        &mut self,
        msg: &[u8],
        body: &[u8],
        context: &[u8],
    ) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        let scheme = r.u16().map_err(dec)?;
        let sig = r.vec16().map_err(dec)?;
        if !r.is_empty() {
            return Err(illegal("tls: trailing signature data"));
        }
        // Only a state reached through a nonempty, validated Certificate can
        // dispatch CertificateVerify. That transition stores peer_key.
        let key = self.peer_key.as_ref().expect("peer key");
        // Each accepted key type has exactly one scheme, and every accepted
        // key type's scheme was offered (RFC 8446 §4.4.3).
        if scheme != key.scheme() {
            return Err(illegal("tls: unoffered signature scheme"));
        }
        let mut content = [0u8; VERIFY_INPUT_LEN];
        let n = signed_content(&mut content, context, self.transcript_hash().as_slice());
        // The signature covers the transcript through Certificate. Append this
        // CertificateVerify only after the signature check succeeds (RFC 8446 §4.4.3).
        key.verify(&content[..n], sig)?;
        self.record_handshake(msg);
        Ok(())
    }

    /// Write one certificate entry (a raw public key, or an X.509
    /// certificate for a client that did not offer raw public keys), or an
    /// empty Certificate. Write piecewise to avoid a second full-size buffer
    /// on the stack.
    pub(super) fn write_certificate(
        &mut self,
        own: Option<&[u8]>,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let spki = own;
        let list_len = spki.map_or(0, |key| 3 + key.len() + 2);
        let body_len = 1 + 3 + list_len;
        if HANDSHAKE_HEADER_LEN + body_len > MAX_OWN_CERTIFICATE_MSG {
            return Err(full(BufferFull));
        }
        let u24 = |n: usize| {
            let [_, a, b, c] = (n as u32).to_be_bytes();
            [a, b, c]
        };
        let [a, b, c] = u24(body_len);
        let [d, e, f] = u24(list_len);
        // Empty certificate_request_context for the main handshake.
        self.emit(
            sink,
            Level::Handshake,
            &[hs::CERTIFICATE, a, b, c, 0, d, e, f],
        )?;
        if let Some(spki) = spki {
            self.emit(sink, Level::Handshake, &u24(spki.len()))?;
            self.emit(sink, Level::Handshake, spki)?;
            // Empty per-CertificateEntry extension vector.
            self.emit(sink, Level::Handshake, &[0, 0])?;
        }
        Ok(())
    }

    pub(super) fn write_certificate_verify(
        &mut self,
        id: &Identity,
        context: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut content = [0u8; VERIFY_INPUT_LEN];
        let n = signed_content(&mut content, context, self.transcript_hash().as_slice());
        let mut sig = [0u8; MAX_SIG_LEN];
        let sig_len = id.sign(&content[..n], &mut sig)?;
        // Two uint16 fields precede the signature: scheme and byte length.
        let mut buf = [0u8; HANDSHAKE_HEADER_LEN + 2 + 2 + MAX_SIG_LEN];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CERTIFICATE_VERIFY)?;
            w.vec24(|w| {
                w.u16(id.scheme())?;
                w.vec16(|w| w.bytes(&sig[..sig_len]))
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Handshake, &buf[..n])
    }
}

/// One DER element: its tag, the whole element and what follows it.
fn der_element(buf: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(n)?;
        (
            bytes.iter().fold(0, |len, &b| len << 8 | usize::from(b)),
            rest,
        )
    };
    let (content, after) = rest.split_at_checked(len)?;
    let whole = &buf[..buf.len() - after.len()];
    Some((tag, whole, content, after))
}

/// The DER SubjectPublicKeyInfo of an X.509 certificate (RFC 5280 §4.1).
pub(crate) fn x509_spki(cert: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    let (SEQUENCE, _, cert, _) = der_element(cert)? else {
        return None;
    };
    let (SEQUENCE, _, tbs, _) = der_element(cert)? else {
        return None;
    };
    let mut rest = tbs;
    // version [0] EXPLICIT, optional.
    if rest.first() == Some(&0xa0) {
        rest = der_element(rest)?.3;
    }
    // serialNumber, signature, issuer, validity, subject.
    for tag in [0x02, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        let (found, _, _, after) = der_element(rest)?;
        if found != tag {
            return None;
        }
        rest = after;
    }
    match der_element(rest)? {
        (SEQUENCE, spki, _, _) => Some(spki),
        _ => None,
    }
}
