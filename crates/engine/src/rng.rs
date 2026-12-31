//! Randomness & identifier helpers built strictly on `ports::Entropy` / `ports::Clock`
//! (no ambient RNG or clock reads inside the engine).

use core::convert::Infallible;
use std::sync::Arc;

use agentchat_crypto::audit_chain_next;
use agentchat_ports::{Clock, Entropy};
use agentchat_protocol::{
    AttachmentId, BlobId, EnvelopeId, GrantId, HoldId, KemKeyId, NoteId, ShareId, SharedSessionId,
    TaskId, ThreadId, Timestamp,
};
use rand_core::{TryCryptoRng, TryRng};

/// `rand_core` CSPRNG adapter over the injected `Entropy` port (OS RNG in production,
/// `SeededEntropy` in hermetic tests).
pub struct EntropyRng<'a>(pub &'a dyn Entropy);

impl core::fmt::Debug for EntropyRng<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EntropyRng")
    }
}

impl TryRng for EntropyRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.0.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for EntropyRng<'_> {}

/// Deterministic SHA-256 counter-mode generator keyed by a secret 32-byte seed. Used ONLY to
/// re-derive the device's persisted KEM keypair across restarts from its stored seed.
#[derive(Clone)]
pub struct SeedRng {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    pos: usize,
}

impl core::fmt::Debug for SeedRng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SeedRng([REDACTED])")
    }
}

impl SeedRng {
    #[must_use]
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buf: [0; 32],
            pos: 32,
        }
    }

    fn refill(&mut self) {
        let mut msg = b"agentchat/v1/engine/kem-seed-rng".to_vec();
        msg.extend_from_slice(&self.counter.to_be_bytes());
        self.buf = audit_chain_next(&self.seed, &msg);
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }
}

impl Drop for SeedRng {
    fn drop(&mut self) {
        self.seed = [0; 32];
        self.buf = [0; 32];
    }
}

impl TryRng for SeedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dst.iter_mut() {
            if self.pos >= self.buf.len() {
                self.refill();
            }
            *byte = self.buf[self.pos];
            self.pos += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

/// Typed `<prefix>_<ULID>` identifier generator.
#[derive(Clone)]
pub struct IdGen {
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
}

impl core::fmt::Debug for IdGen {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IdGen")
    }
}

macro_rules! id_fn {
    ($name:ident, $ty:ty) => {
        #[must_use]
        pub fn $name(&self) -> $ty {
            <$ty>::from_timestamp_and_random(self.clock.now().as_millis(), self.random10())
        }
    };
}

impl IdGen {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, entropy: Arc<dyn Entropy>) -> Self {
        Self { clock, entropy }
    }

    #[must_use]
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    #[must_use]
    pub fn random10(&self) -> [u8; 10] {
        let mut out = [0u8; 10];
        self.entropy.fill(&mut out);
        out
    }

    #[must_use]
    pub fn bytes32(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.entropy.fill(&mut out);
        out
    }

    #[must_use]
    pub fn u64(&self) -> u64 {
        let mut out = [0u8; 8];
        self.entropy.fill(&mut out);
        u64::from_le_bytes(out)
    }

    id_fn!(envelope, EnvelopeId);
    id_fn!(task, TaskId);
    id_fn!(thread, ThreadId);
    id_fn!(hold, HoldId);
    id_fn!(session, SharedSessionId);
    id_fn!(share, ShareId);
    id_fn!(grant, GrantId);
    id_fn!(note, NoteId);
    id_fn!(kem, KemKeyId);
    id_fn!(attachment, AttachmentId);
    id_fn!(blob, BlobId);
}

/// Lowercase hex encoding (no external dependency).
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Strict lowercase/uppercase hex decoding.
#[must_use]
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_rng_is_deterministic_and_seed_separated() {
        let mut a = SeedRng::new([1; 32]);
        let mut b = SeedRng::new([1; 32]);
        let mut c = SeedRng::new([2; 32]);
        let (mut x, mut y, mut z) = ([0u8; 80], [0u8; 80], [0u8; 80]);
        a.try_fill_bytes(&mut x).unwrap();
        b.try_fill_bytes(&mut y).unwrap();
        c.try_fill_bytes(&mut z).unwrap();
        assert_eq!(x, y);
        assert_ne!(x, z);
    }

    #[test]
    fn hex_roundtrip() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(to_hex(&bytes), "0001abff");
        assert_eq!(from_hex("0001ABff").unwrap(), bytes.to_vec());
        assert!(from_hex("0g").is_none());
        assert!(from_hex("abc").is_none());
    }
}
