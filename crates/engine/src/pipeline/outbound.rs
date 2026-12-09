use agentchat_crypto::{CryptoError, DeviceKeys};
use agentchat_policy::{Cleared, OutboundMessage};
use agentchat_protocol::{DevicePublicKeys, EnvelopeHeader, SealedEnvelope};
use rand_core::CryptoRng;

/// Sole authorized `crypto::seal_envelope` call site across the entire workspace (Law L10 / Rule A12).
pub fn seal(
    header: &EnvelopeHeader,
    cleared: &Cleared<OutboundMessage>,
    sender: &DeviceKeys,
    recipient: &DevicePublicKeys,
    rng: &mut impl CryptoRng,
) -> Result<SealedEnvelope, CryptoError> {
    let body_bytes = serde_json::to_vec(&cleared.get().body).map_err(|_| CryptoError::Seal)?;
    agentchat_crypto::seal_envelope(header, &body_bytes, sender, recipient, rng)
}
