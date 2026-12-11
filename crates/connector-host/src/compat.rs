//! Channel 1: Ed25519-signed, strictly step-down compat feed (Law L8).
//!
//! `index.json` + detached `index.sig` are verified against the pinned offline root keys,
//! must carry a strictly increasing `sequence` (rollback protection) and an unexpired
//! `expires_at`. Entries can only DISABLE a rung or a connector for a precise
//! `(connector, harness_semver_range, os, rung)` tuple — never enable or widen anything.

use agentchat_connector_api::{CompatAction, CompatEntry, VerifiedCompatFeed};
use agentchat_platform_api::Os;
use agentchat_protocol::Timestamp;
use semver::Version;

/// Domain-separation tag for compat feed signatures.
pub const COMPAT_FEED_DOMAIN: &[u8] = b"agentchat/v1/compat-feed";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedError {
    BadSignature,
    Malformed(String),
    Rollback {
        sequence: u64,
        last_applied: u64,
    },
    Expired {
        expires_at: Timestamp,
        now: Timestamp,
    },
    NoPinnedKeys,
}

impl core::fmt::Display for FeedError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadSignature => f.write_str("compat feed signature does not verify"),
            Self::Malformed(d) => write!(f, "malformed compat feed: {d}"),
            Self::Rollback {
                sequence,
                last_applied,
            } => write!(
                f,
                "compat feed sequence {sequence} is not newer than applied {last_applied}"
            ),
            Self::Expired { expires_at, now } => write!(
                f,
                "compat feed expired at {} (now {})",
                expires_at.as_millis(),
                now.as_millis()
            ),
            Self::NoPinnedKeys => f.write_str("no pinned compat feed root keys configured"),
        }
    }
}

impl std::error::Error for FeedError {}

/// Verifies the detached signature of `index_json` against ANY pinned root key, then checks
/// freshness. Returns the typed, verified feed.
pub fn verify_feed(
    index_json: &[u8],
    signature: &[u8],
    pinned_keys: &[[u8; 32]],
    now: Timestamp,
    last_applied: Option<u64>,
) -> Result<VerifiedCompatFeed, FeedError> {
    if pinned_keys.is_empty() {
        return Err(FeedError::NoPinnedKeys);
    }
    let sig: [u8; 64] = signature.try_into().map_err(|_| FeedError::BadSignature)?;
    let verified = pinned_keys.iter().any(|key| {
        agentchat_crypto::verify_detached_ed25519(key, COMPAT_FEED_DOMAIN, index_json, &sig).is_ok()
    });
    if !verified {
        return Err(FeedError::BadSignature);
    }
    let feed: VerifiedCompatFeed =
        serde_json::from_slice(index_json).map_err(|e| FeedError::Malformed(e.to_string()))?;
    check_freshness(&feed, now, last_applied)?;
    Ok(feed)
}

/// Monotonic sequence + expiry check (also re-run by `ConnectorHost::apply_compat_feed`).
pub fn check_freshness(
    feed: &VerifiedCompatFeed,
    now: Timestamp,
    last_applied: Option<u64>,
) -> Result<(), FeedError> {
    if feed.expires_at <= feed.issued_at {
        return Err(FeedError::Malformed(
            "expires_at must be after issued_at".to_string(),
        ));
    }
    if now >= feed.expires_at {
        return Err(FeedError::Expired {
            expires_at: feed.expires_at,
            now,
        });
    }
    if let Some(last) = last_applied
        && feed.sequence <= last
    {
        return Err(FeedError::Rollback {
            sequence: feed.sequence,
            last_applied: last,
        });
    }
    Ok(())
}

/// Extracts the first semver-shaped token from a harness version string
/// (`"2.1.340 (Claude Code)"`, `"codex-cli 0.175.0"`, `"hc 0.1.23"`, `"v2.5.0"`).
#[must_use]
pub fn parse_harness_version(raw: &str) -> Option<Version> {
    raw.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',')
        .map(|tok| tok.trim_start_matches('v'))
        .find_map(|tok| Version::parse(tok).ok())
}

/// What a compat feed demands of one connector on this machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StepDown {
    pub disable_connector: bool,
    pub disabled_rungs: Vec<String>,
    pub reasons: Vec<String>,
}

/// Computes the step-down for `connector_id` at `harness_version` on `os`.
///
/// An entry with a concrete version range only applies when the harness version is KNOWN and
/// inside the range — healthy (or unknown) versions are never touched; a bare `*` range
/// applies regardless of version.
#[must_use]
pub fn step_down_for(
    entries: &[CompatEntry],
    connector_id: &str,
    harness_version: Option<&str>,
    os: Os,
) -> StepDown {
    let version = harness_version.and_then(parse_harness_version);
    let mut out = StepDown::default();
    for entry in entries {
        if entry.connector_id != connector_id {
            continue;
        }
        if entry.os.is_some_and(|o| o != os) {
            continue;
        }
        let wildcard = entry.version_req.comparators.is_empty();
        let in_range = wildcard
            || version
                .as_ref()
                .is_some_and(|v| entry.version_req.matches(v));
        if !in_range {
            continue;
        }
        match entry.action {
            CompatAction::DisableConnector => out.disable_connector = true,
            CompatAction::DisableRung => {
                if let Some(rung) = &entry.rung_id
                    && !out.disabled_rungs.contains(rung)
                {
                    out.disabled_rungs.push(rung.clone());
                }
            }
        }
        out.reasons.push(entry.reason.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use agentchat_crypto::{DeviceKeys, DeviceSecret};
    use agentchat_protocol::KemKeyId;
    use agentchat_testkit::SeededEntropy;
    use semver::VersionReq;

    use super::*;

    fn keys(seed: u8) -> DeviceKeys {
        let entropy = SeededEntropy::new(u64::from(seed));
        let mut rng = entropy.rng();
        DeviceKeys::from_secret(
            &DeviceSecret::from_bytes([seed; 32]),
            KemKeyId::parse("kem_01HZX3F5K8Q4W9M2N6P7R8S9T0").unwrap(),
            Timestamp(u64::MAX / 2),
            &mut rng,
        )
    }

    fn feed(sequence: u64, expires: u64) -> VerifiedCompatFeed {
        VerifiedCompatFeed {
            sequence,
            issued_at: Timestamp(1_000),
            expires_at: Timestamp(expires),
            entries: vec![CompatEntry {
                connector_id: "herdr".to_string(),
                version_req: VersionReq::parse(">=0.1.20, <0.1.24").unwrap(),
                os: None,
                rung_id: Some("hc-openrpc".to_string()),
                action: CompatAction::DisableRung,
                reason: "terminal.send renamed".to_string(),
            }],
        }
    }

    fn signed(k: &DeviceKeys, f: &VerifiedCompatFeed) -> (Vec<u8>, [u8; 64]) {
        let json = serde_json::to_vec(f).unwrap();
        let sig = k.sign_detached(COMPAT_FEED_DOMAIN, &json);
        (json, sig)
    }

    #[test]
    fn accepts_signed_fresh_feed_from_any_pinned_key() {
        let root_a = keys(1);
        let root_b = keys(2);
        let (json, sig) = signed(&root_b, &feed(5, 10_000));
        let pinned = [
            root_a.signing_verifying_bytes(),
            root_b.signing_verifying_bytes(),
        ];
        let got = verify_feed(&json, &sig, &pinned, Timestamp(2_000), Some(4)).unwrap();
        assert_eq!(got.sequence, 5);
    }

    #[test]
    fn rejects_bad_signature_tampering_and_unpinned_keys() {
        let root = keys(1);
        let attacker = keys(9);
        let pinned = [root.signing_verifying_bytes()];
        let (json, sig) = signed(&attacker, &feed(5, 10_000));
        assert_eq!(
            verify_feed(&json, &sig, &pinned, Timestamp(2_000), None),
            Err(FeedError::BadSignature)
        );
        let (mut json, sig) = signed(&root, &feed(5, 10_000));
        json[10] ^= 0x01;
        assert_eq!(
            verify_feed(&json, &sig, &pinned, Timestamp(2_000), None),
            Err(FeedError::BadSignature)
        );
        assert_eq!(
            verify_feed(&json, &sig[..10], &pinned, Timestamp(2_000), None),
            Err(FeedError::BadSignature)
        );
        assert_eq!(
            verify_feed(&json, &sig, &[], Timestamp(2_000), None),
            Err(FeedError::NoPinnedKeys)
        );
    }

    #[test]
    fn rejects_rollback_and_expired_feeds() {
        let root = keys(1);
        let pinned = [root.signing_verifying_bytes()];
        let (json, sig) = signed(&root, &feed(5, 10_000));
        assert!(matches!(
            verify_feed(&json, &sig, &pinned, Timestamp(2_000), Some(5)),
            Err(FeedError::Rollback { .. })
        ));
        assert!(matches!(
            verify_feed(&json, &sig, &pinned, Timestamp(2_000), Some(7)),
            Err(FeedError::Rollback { .. })
        ));
        assert!(matches!(
            verify_feed(&json, &sig, &pinned, Timestamp(10_000), None),
            Err(FeedError::Expired { .. })
        ));
    }

    #[test]
    fn harness_versions_parse_from_real_banners() {
        assert_eq!(
            parse_harness_version("2.1.340 (Claude Code)"),
            Some(Version::new(2, 1, 340))
        );
        assert_eq!(
            parse_harness_version("codex-cli 0.175.0"),
            Some(Version::new(0, 175, 0))
        );
        assert_eq!(
            parse_harness_version("hc 0.1.23"),
            Some(Version::new(0, 1, 23))
        );
        assert_eq!(
            parse_harness_version("opencode v2.5.0"),
            Some(Version::new(2, 5, 0))
        );
        assert_eq!(parse_harness_version("unknown"), None);
    }

    #[test]
    fn step_down_only_touches_the_broken_version_range() {
        let entries = feed(1, 10_000).entries;
        let broken = step_down_for(&entries, "herdr", Some("hc 0.1.23"), Os::Linux);
        assert_eq!(broken.disabled_rungs, vec!["hc-openrpc".to_string()]);
        let healthy = step_down_for(&entries, "herdr", Some("hc 0.1.24"), Os::Linux);
        assert!(healthy.disabled_rungs.is_empty());
        let unknown = step_down_for(&entries, "herdr", None, Os::Linux);
        assert!(unknown.disabled_rungs.is_empty());
        let other = step_down_for(&entries, "codex", Some("0.1.23"), Os::Linux);
        assert_eq!(other, StepDown::default());
    }

    #[test]
    fn os_scoped_entries_and_wildcards() {
        let entries = vec![CompatEntry {
            connector_id: "codex".to_string(),
            version_req: VersionReq::STAR,
            os: Some(Os::Windows),
            rung_id: None,
            action: CompatAction::DisableConnector,
            reason: "named pipe protocol differs".to_string(),
        }];
        assert!(step_down_for(&entries, "codex", None, Os::Windows).disable_connector);
        assert!(step_down_for(&entries, "codex", Some("1.2.3"), Os::Windows).disable_connector);
        assert!(
            step_down_for(&entries, "codex", Some("1.2.3-beta.1"), Os::Windows).disable_connector
        );
        assert!(!step_down_for(&entries, "codex", None, Os::Linux).disable_connector);
        assert!(
            !step_down_for(&entries, "codex", Some("1.2.3-beta.1"), Os::Linux).disable_connector
        );
    }
}
