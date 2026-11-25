//! The engine's random source.
//!
//! Every random byte dimpl draws (the handshake Random, the DTLS 1.2 cookie secret, the DTLS 1.2
//! GCM explicit nonce, the dummy PSK, the retransmit timer jitter and the AEAD key-update
//! threshold jitter) comes from the configured crypto provider's [`SecureRandom`]. There is no
//! other generator in a normal build: `rand` is not a dependency (only the `rust-crypto`
//! provider, whose `SecureRandom` is rand's `SysRng`, and `_seeded-rng` link it).
//!
//! With the `_seeded-rng` feature (testing only, never in a shipped build) a seed set by
//! [`Config::dangerously_set_rng_seed`](crate::Config) replaces the provider with a deterministic
//! generator. Without that feature a seed is ignored and the provider is used.

use crate::CryptoError;
use crate::crypto::SecureRandom;

#[cfg(feature = "_seeded-rng")]
use rand::rngs::StdRng;
#[cfg(feature = "_seeded-rng")]
use rand::{Rng, SeedableRng};

/// The engine's random source: the provider's [`SecureRandom`], or a seeded generator in
/// `_seeded-rng` test builds.
pub struct SeededRng {
    source: &'static dyn SecureRandom,
    #[cfg(feature = "_seeded-rng")]
    seeded: Option<StdRng>,
}

impl SeededRng {
    /// A source drawing from `source` (the provider's `secure_random`). `seed` is honoured only
    /// with the `_seeded-rng` feature.
    pub fn new(seed: Option<u64>, source: &'static dyn SecureRandom) -> Self {
        #[cfg(not(feature = "_seeded-rng"))]
        let _ = seed;
        Self {
            source,
            #[cfg(feature = "_seeded-rng")]
            seeded: seed.map(StdRng::seed_from_u64),
        }
    }

    /// Fill `buf` with random bytes. A provider failure is returned, never papered over.
    pub fn fill(&mut self, buf: &mut [u8]) -> Result<(), CryptoError> {
        #[cfg(feature = "_seeded-rng")]
        if let Some(rng) = self.seeded.as_mut() {
            rng.fill_bytes(buf);
            return Ok(());
        }
        self.source.fill(buf)
    }

    /// `N` random bytes.
    pub fn random<const N: usize>(&mut self) -> Result<[u8; N], CryptoError> {
        let mut out = [0u8; N];
        self.fill(&mut out)?;
        Ok(out)
    }

    /// A random `u64`, for jitter only (never a secret). If the provider fails the answer is 0,
    /// which is a valid, unjittered value; the next secret draw reports the failure.
    pub fn jitter_u64(&mut self) -> u64 {
        self.random::<8>().map(u64::from_be_bytes).unwrap_or(0)
    }

    /// A random `f32` in `[0, 1)`, for jitter only (never a secret): 24 random bits, as rand's
    /// standard distribution draws it. If the provider fails the answer is 0.5, the unjittered
    /// midpoint; the next secret draw reports the failure.
    pub fn jitter_unit_f32(&mut self) -> f32 {
        match self.random::<4>() {
            Ok(b) => (u32::from_be_bytes(b) >> 8) as f32 * (1.0 / (1u32 << 24) as f32),
            Err(_) => 0.5,
        }
    }
}

impl std::fmt::Debug for SeededRng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(feature = "_seeded-rng")]
        let is_seeded = self.seeded.is_some();
        #[cfg(not(feature = "_seeded-rng"))]
        let is_seeded = false;
        f.debug_struct("SeededRng")
            .field("seeded", &is_seeded)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counts its draws and fills with a fixed byte.
    #[derive(Debug)]
    struct Counting(AtomicUsize);

    impl SecureRandom for Counting {
        fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
            self.0.fetch_add(buf.len(), Ordering::Relaxed);
            buf.fill(0xA5);
            Ok(())
        }
    }

    #[test]
    fn unseeded_draws_come_from_the_provider() {
        static SRC: Counting = Counting(AtomicUsize::new(0));
        let mut rng = SeededRng::new(None, &SRC);
        assert_eq!(rng.random::<16>().unwrap(), [0xA5; 16]);
        let _ = rng.jitter_u64();
        let _ = rng.jitter_unit_f32();
        assert_eq!(SRC.0.load(Ordering::Relaxed), 16 + 8 + 4);
    }

    #[cfg(feature = "_seeded-rng")]
    #[test]
    fn seeded_rng_is_deterministic() {
        static SRC: Counting = Counting(AtomicUsize::new(0));
        let mut rng1 = SeededRng::new(Some(12345), &SRC);
        let mut rng2 = SeededRng::new(Some(12345), &SRC);
        assert_eq!(rng1.random::<32>().unwrap(), rng2.random::<32>().unwrap());
        assert_eq!(SRC.0.load(Ordering::Relaxed), 0);
    }
}
