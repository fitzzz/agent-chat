//! The server's Ed25519 signing identity, published in `GET /.well-known/agent-chat`.
//!
//! The 32-byte seed comes from `SERVER_SIGNING_KEY` (base64url), or is derived from `APP_KEY`
//! with domain separation when unset, so every instance of one deployment agrees on it.
//! The key pair is derived with `agentchat_crypto::DeviceKeys` (the only Ed25519 surface the
//! server may use, Rule A8). That constructor also needs a `rand_core` RNG for an unused KEM key;
//! [`SeedRng`] is a SHA-256 counter-mode stream seeded from the signing seed, reached through
//! `sha2`'s `crypto-common` re-export so no new crate enters the lockfile (see
//! ICR WP6-001 in `docs/architecture/server.md`).

use core::convert::Infallible;

use agentchat_crypto::{DeviceKeys, DeviceSecret};
use agentchat_protocol::{B64, KemKeyId, Timestamp};
use sha2::digest::common::rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest as _, Sha256};

use crate::config::ServerSettings;

const SEED_DOMAIN: &[u8] = b"agentchat/v1/server-signing-seed";

/// Deterministic SHA-256 counter-mode byte stream (never used for secrets the server keeps).
#[derive(Debug)]
pub struct SeedRng {
    seed: [u8; 32],
    counter: u64,
    buffer: [u8; 32],
    used: usize,
}

impl SeedRng {
    #[must_use]
    pub const fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buffer: [0; 32],
            used: 32,
        }
    }

    fn refill(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(self.seed);
        hasher.update(self.counter.to_be_bytes());
        self.buffer = hasher.finalize().into();
        self.counter = self.counter.wrapping_add(1);
        self.used = 0;
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dst {
            if self.used == self.buffer.len() {
                self.refill();
            }
            *byte = self.buffer[self.used];
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

/// The server's public signing identity.
#[derive(Clone, Debug)]
pub struct ServerIdentity {
    public_key: [u8; 32],
}

impl ServerIdentity {
    /// Derives the identity from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut rng = SeedRng::new(Sha256::digest([SEED_DOMAIN, &seed[..]].concat()).into());
        let keys = DeviceKeys::from_secret(
            &DeviceSecret::from_bytes(seed),
            KemKeyId::from_timestamp_and_random(0, [0; 10]),
            Timestamp(u64::MAX),
            &mut rng,
        );
        Self {
            public_key: keys.signing_verifying_bytes(),
        }
    }

    /// Reads `SERVER_SIGNING_KEY`, falling back to an `APP_KEY`-derived seed.
    ///
    /// # Errors
    ///
    /// `500` when `SERVER_SIGNING_KEY` is set but is not 32 base64url bytes.
    pub fn from_config(settings: &ServerSettings, app_key: Option<&str>) -> laravel::Result<Self> {
        let seed: [u8; 32] = match settings
            .signing_key
            .as_deref()
            .filter(|raw| !raw.is_empty())
        {
            Some(raw) => B64::decode(raw.trim())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes.0).ok())
                .ok_or_else(|| {
                    laravel::abort_with(500, "SERVER_SIGNING_KEY must be 32 base64url bytes")
                })?,
            None => {
                let mut hasher = Sha256::new();
                hasher.update(SEED_DOMAIN);
                hasher.update(app_key.unwrap_or_default().as_bytes());
                hasher.finalize().into()
            }
        };
        Ok(Self::from_seed(seed))
    }

    #[must_use]
    pub fn public_key(&self) -> B64 {
        B64(self.public_key.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_deterministic_per_seed() {
        let a = ServerIdentity::from_seed([1; 32]);
        let b = ServerIdentity::from_seed([1; 32]);
        let c = ServerIdentity::from_seed([2; 32]);
        assert_eq!(a.public_key(), b.public_key());
        assert_ne!(a.public_key(), c.public_key());
        assert_eq!(a.public_key().as_bytes().len(), 32);
    }

    #[test]
    fn seed_rng_streams_distinct_blocks() {
        let mut rng = SeedRng::new([9; 32]);
        let mut first = [0u8; 40];
        rng.try_fill_bytes(&mut first).unwrap();
        assert_ne!(first[..32], first[8..40]);
    }
}
