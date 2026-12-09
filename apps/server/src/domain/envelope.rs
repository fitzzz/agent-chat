//! Structural checks the blind relay runs on a signed [`SealedEnvelope`] header. The server
//! verifies the sender's Ed25519 signature with `agentchat_crypto::verify_envelope` and never
//! holds a key that could open the HPKE ciphertext.

use agentchat_protocol::{EnvelopeHeader, PROTOCOL_VERSION, ReasonCode, SealedEnvelope};

use super::limits::{MAILBOX_TTL_S, MAX_CLOCK_SKEW_S, MAX_ENVELOPE_BYTES};

/// Wire size of an envelope as the relay stores it (its base64url fields).
#[must_use]
pub fn wire_size(sealed: &SealedEnvelope) -> usize {
    let b64 = |len: usize| len.div_ceil(3) * 4;
    b64(sealed.hdr.as_bytes().len())
        + b64(sealed.enc.as_bytes().len())
        + b64(sealed.ct.as_bytes().len())
        + b64(sealed.sig.as_bytes().len())
}

/// Rejects envelopes larger than `max_envelope_bytes`.
///
/// # Errors
///
/// [`ReasonCode::TooLarge`] when the envelope exceeds the limit.
pub fn check_size(sealed: &SealedEnvelope) -> Result<usize, ReasonCode> {
    let size = wire_size(sealed);
    if size > MAX_ENVELOPE_BYTES {
        return Err(ReasonCode::TooLarge);
    }
    Ok(size)
}

/// Checks version, TTL, and clock skew, returning when the mailbox row expires (epoch ms).
///
/// # Errors
///
/// A coarse [`ReasonCode`] for an unsupported version, an out-of-range TTL, a header from the
/// future, or an already-expired envelope.
pub fn check_timing(header: &EnvelopeHeader, now_ms: u64) -> Result<u64, ReasonCode> {
    if header.v != PROTOCOL_VERSION {
        return Err(ReasonCode::UnsupportedVersion);
    }
    if header.ttl_s == 0 || header.ttl_s > MAILBOX_TTL_S {
        return Err(ReasonCode::PolicyDenied);
    }
    let sent_at = header.sent_at.as_millis();
    if sent_at > now_ms.saturating_add(MAX_CLOCK_SKEW_S * 1_000) {
        return Err(ReasonCode::PolicyDenied);
    }
    let expires_at = sent_at
        .saturating_add(u64::from(header.ttl_s) * 1_000)
        .min(now_ms.saturating_add(u64::from(MAILBOX_TTL_S) * 1_000));
    if expires_at <= now_ms {
        return Err(ReasonCode::Expired);
    }
    Ok(expires_at)
}

#[cfg(test)]
mod tests {
    use agentchat_protocol::{
        B64, CipherSuite, DeviceAddr, DeviceId, EnvelopeId, GrantId, KemKeyId, ParticipantId,
        Timestamp,
    };

    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    fn header(sent_at: u64, ttl_s: u32) -> EnvelopeHeader {
        let addr = |n: u8| DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(NOW, [n; 10]),
            device: DeviceId::from_timestamp_and_random(NOW, [n; 10]),
        };
        EnvelopeHeader {
            v: PROTOCOL_VERSION,
            id: EnvelopeId::from_timestamp_and_random(NOW, [9; 10]),
            from: addr(1),
            to: addr(2),
            to_kem_key: KemKeyId::from_timestamp_and_random(NOW, [3; 10]),
            grant: GrantId::from_timestamp_and_random(NOW, [4; 10]),
            sent_at: Timestamp(sent_at),
            ttl_s,
            suite: CipherSuite::X25519ChaCha20,
        }
    }

    #[test]
    fn timing_window_and_ttl_cap() {
        assert_eq!(check_timing(&header(NOW, 3_600), NOW), Ok(NOW + 3_600_000));
        assert_eq!(
            check_timing(&header(NOW, MAILBOX_TTL_S), NOW),
            Ok(NOW + u64::from(MAILBOX_TTL_S) * 1_000)
        );
        assert_eq!(
            check_timing(&header(NOW, MAILBOX_TTL_S + 1), NOW),
            Err(ReasonCode::PolicyDenied)
        );
        assert_eq!(
            check_timing(&header(NOW, 0), NOW),
            Err(ReasonCode::PolicyDenied)
        );
        assert_eq!(
            check_timing(&header(NOW + 301_000, 60), NOW),
            Err(ReasonCode::PolicyDenied)
        );
        assert!(check_timing(&header(NOW + 299_000, 60), NOW).is_ok());
        assert_eq!(
            check_timing(&header(NOW - 120_000, 60), NOW),
            Err(ReasonCode::Expired)
        );
        let mut future_version = header(NOW, 60);
        future_version.v = PROTOCOL_VERSION + 1;
        assert_eq!(
            check_timing(&future_version, NOW),
            Err(ReasonCode::UnsupportedVersion)
        );
    }

    #[test]
    fn size_limit_counts_base64url_wire_bytes() {
        let small = SealedEnvelope {
            hdr: B64(vec![0; 300]),
            enc: B64(vec![0; 32]),
            ct: B64(vec![0; 1_000]),
            sig: B64(vec![0; 64]),
        };
        assert!(check_size(&small).is_ok());
        let big = SealedEnvelope {
            ct: B64(vec![0; MAX_ENVELOPE_BYTES]),
            ..small
        };
        assert_eq!(check_size(&big), Err(ReasonCode::TooLarge));
    }
}
