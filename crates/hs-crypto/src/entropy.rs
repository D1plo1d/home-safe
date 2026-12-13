/// A source of cryptographically secure random bytes.
///
/// Home Secure never reaches for an ambient RNG. Every operation that needs
/// randomness takes an `Entropy`, so the platform decides where it comes from:
/// the hardware RNG on the device, `crypto.getRandomValues` in the browser, a
/// fixed stream in tests.
///
/// Implementations **must** return uniformly random bytes that are
/// unpredictable to an attacker. Anything less breaks every protocol built on
/// this crate.
pub trait Entropy {
    /// Fills `dest` with random bytes.
    fn fill(&mut self, dest: &mut [u8]);

    /// Returns `N` random bytes.
    fn array<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

impl<F: FnMut(&mut [u8])> Entropy for F {
    fn fill(&mut self, dest: &mut [u8]) {
        self(dest)
    }
}
