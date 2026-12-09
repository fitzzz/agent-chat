//! Shared deterministic fixtures for crypto integration tests.
#![allow(dead_code, reason = "each integration test binary uses a subset")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

use core::convert::Infallible;

use agentchat_crypto::{DeviceKeys, DeviceSecret};
use agentchat_protocol::{
    CipherSuite, DeviceAddr, DeviceId, EnvelopeHeader, EnvelopeId, GrantId, KemKeyId,
    ParticipantId, Timestamp,
};
use rand_core::{TryCryptoRng, TryRng};

/// xorshift64* deterministic RNG (test-only; NOT cryptographically secure).
#[derive(Debug, Clone)]
pub struct DeterministicRng(pub u64);

impl DeterministicRng {
    pub fn below(&mut self, n: usize) -> usize {
        (self.try_next_u64().unwrap() % (n.max(1) as u64)) as usize
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.try_fill_bytes(&mut v).unwrap();
        v
    }
}

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.try_next_u64()? >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Ok(x.wrapping_mul(0x2545_F491_4F6C_DD1D))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

pub const NOW: Timestamp = Timestamp(1_765_238_400_000); // 2025-12-09T00:00:00Z

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct Party {
    pub seed: u8,
    pub addr: DeviceAddr,
    pub keys: DeviceKeys,
}

pub fn party(seed: u8, suite: CipherSuite, rng: &mut DeterministicRng) -> Party {
    let secret = DeviceSecret::from_bytes([seed; 32]);
    let keys = DeviceKeys::from_secret_with_suite(
        &secret,
        suite,
        KemKeyId::from_timestamp_and_random(NOW.0, [seed; 10]),
        NOW.saturating_add_secs(agentchat_crypto::KEM_ROTATION_S),
        rng,
    )
    .unwrap();
    Party {
        seed,
        addr: DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(
                NOW.0,
                [seed, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            device: DeviceId::from_timestamp_and_random(NOW.0, [seed, 2, 0, 0, 0, 0, 0, 0, 0, 0]),
        },
        keys,
    }
}

pub fn header(from: &Party, to: &Party, seq: u8) -> EnvelopeHeader {
    let to_pub = to.keys.public_keys();
    EnvelopeHeader {
        v: 1,
        id: EnvelopeId::from_timestamp_and_random(NOW.0, [seq; 10]),
        from: from.addr.clone(),
        to: to.addr.clone(),
        to_kem_key: to_pub.kem_key_id,
        grant: GrantId::from_timestamp_and_random(NOW.0, [0xAA; 10]),
        sent_at: NOW,
        ttl_s: 3_600,
        suite: to_pub.suite,
    }
}
