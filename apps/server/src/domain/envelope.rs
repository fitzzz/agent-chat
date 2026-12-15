//! Structural checks the blind relay runs on a signed [`SealedEnvelope`] header. The server
//! verifies the sender's Ed25519 signature with `agentchat_crypto::verify_envelope` and never
//! holds a key that could open the HPKE ciphertext.

use agentchat_protocol::{EnvelopeHeader, PROTOCOL_VERSION, ReasonCode, SealedEnvelope};

use super::limits::{MAILBOX_TTL_S, MAX_CLOCK_SKEW_S, MAX_ENVELOPE_BYTES};

/// Serializes the envelope to canonical JSON once and rejects payloads exceeding
/// `max_envelope_bytes`, matching the direct transport wire boundary and stored `sealed_json`.
///
/// # Errors
///
/// [`ReasonCode::TooLarge`] when the serialized JSON exceeds `MAX_ENVELOPE_BYTES`, or
/// [`ReasonCode::PolicyDenied`] if serialization fails.
pub fn serialize_and_check_size(sealed: &SealedEnvelope) -> Result<String, ReasonCode> {
    let json = serde_json::to_string(sealed).map_err(|_| ReasonCode::PolicyDenied)?;
    if json.len() > MAX_ENVELOPE_BYTES {
        return Err(ReasonCode::TooLarge);
    }
    Ok(json)
}

/// Wire size of an envelope as the relay serializes and stores it (exact JSON byte length).
#[must_use]
pub fn wire_size(sealed: &SealedEnvelope) -> usize {
    serde_json::to_string(sealed).map_or(usize::MAX, |json| json.len())
}

/// Rejects envelopes larger than `max_envelope_bytes`.
///
/// # Errors
///
/// [`ReasonCode::TooLarge`] when the envelope exceeds the limit.
pub fn check_size(sealed: &SealedEnvelope) -> Result<usize, ReasonCode> {
    serialize_and_check_size(sealed).map(|json| json.len())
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
    fn seven_day_mailbox_ttl_and_relay_storage_caps() {
        use crate::domain::limits::{
            MAILBOX_MAX_BYTES_PER_GRANT, MAILBOX_MAX_BYTES_PER_RECIPIENT,
            MAILBOX_MAX_ROWS_PER_RECIPIENT,
        };

        assert_eq!(MAILBOX_TTL_S, 604_800);
        assert_eq!(
            check_timing(&header(NOW, 604_800), NOW),
            Ok(NOW + 604_800_000)
        );
        assert_eq!(
            check_timing(&header(NOW, 604_801), NOW),
            Err(ReasonCode::PolicyDenied)
        );
        assert_eq!(MAILBOX_MAX_BYTES_PER_RECIPIENT, 64 * 1024 * 1024);
        assert_eq!(MAILBOX_MAX_ROWS_PER_RECIPIENT, 1_000);
        assert_eq!(MAILBOX_MAX_BYTES_PER_GRANT, 16 * 1024 * 1024);
    }

    #[test]
    fn size_limit_counts_exact_serialized_json_bytes() {
        let small = SealedEnvelope {
            hdr: B64(vec![0; 300]),
            enc: B64(vec![0; 32]),
            ct: B64(vec![0; 1_000]),
            sig: B64(vec![0; 64]),
        };
        let json = serialize_and_check_size(&small).unwrap();
        assert_eq!(check_size(&small), Ok(json.len()));
        assert_eq!(wire_size(&small), json.len());

        // Construct an envelope right at and just above MAX_ENVELOPE_BYTES.
        let empty = SealedEnvelope {
            hdr: B64(vec![]),
            enc: B64(vec![]),
            ct: B64(vec![]),
            sig: B64(vec![]),
        };
        let overhead = serde_json::to_string(&empty).unwrap().len();
        // Find raw ct lengths whose unpadded base64url length lands exactly at and 1 byte over cap.
        let max_b64 = MAX_ENVELOPE_BYTES - overhead;
        // Pick raw bytes so b64url_len(raw) == max_b64 (divisible by 4 => exact multiple of 3 bytes).
        let exact_raw = (max_b64 / 4) * 3;
        let mut at_cap = SealedEnvelope {
            ct: B64(vec![0; exact_raw]),
            ..empty.clone()
        };
        while serde_json::to_string(&at_cap).unwrap().len() + 2 <= MAX_ENVELOPE_BYTES {
            at_cap.ct.0.push(0);
        }
        assert!(serde_json::to_string(&at_cap).unwrap().len() <= MAX_ENVELOPE_BYTES);
        assert!(serialize_and_check_size(&at_cap).is_ok());
        let mut over_cap = at_cap;
        while serde_json::to_string(&over_cap).unwrap().len() <= MAX_ENVELOPE_BYTES {
            over_cap.ct.0.push(0);
        }
        assert_eq!(
            serialize_and_check_size(&over_cap),
            Err(ReasonCode::TooLarge)
        );
    }
}
