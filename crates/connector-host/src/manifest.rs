//! Channel 2: signed, ceiling-bounded `connector.toml` manifest hot-swap.

use std::collections::BTreeSet;

use agentchat_connector_api::{
    CONNECTOR_MANIFEST_SCHEMA, Capability, ConnectorError, ConnectorManifest, DoorKind,
};
use agentchat_platform_api::Os;

/// Domain-separation tag for signed manifest bundles.
pub const MANIFEST_BUNDLE_DOMAIN: &[u8] = b"agentchat/v1/connector-manifest";

/// Nightly contract attestation proving a rung was verified for one harness version and OS.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContractAttestation {
    pub harness_version: String,
    pub os: Os,
    pub rung_id: String,
}

/// A signed manifest update (`.acb` bundle contents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestBundle {
    pub manifest_toml: String,
    pub signature: [u8; 64],
    pub attestations: Vec<ContractAttestation>,
}

/// Result of a hot-swap attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestOutcome {
    Applied { version: semver::Version },
    RolledBack { reason: String },
}

/// Validates that a connector ID is a single portable path-safe identifier (no separators,
/// parent traversal, drive letters, or control characters).
pub fn validate_connector_id(id: &str) -> Result<(), ConnectorError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ConnectorError::InvalidManifest(
            "connector id must be 1..=64 ASCII identifier characters".to_string(),
        ));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(ConnectorError::InvalidManifest(format!(
            "invalid connector id `{id}`: must start with ASCII alphanumeric and contain only [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}

/// Parses a `connector.toml` document into a manifest and checks its schema version.
pub fn parse_manifest(src: &str) -> Result<ConnectorManifest, ConnectorError> {
    let manifest: ConnectorManifest =
        toml::from_str(src).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))?;
    if manifest.schema != CONNECTOR_MANIFEST_SCHEMA {
        return Err(ConnectorError::InvalidManifest(format!(
            "unsupported manifest schema {}",
            manifest.schema
        )));
    }
    validate_connector_id(&manifest.id)?;
    Ok(manifest)
}

/// Doors a connector's compiled default manifest uses — a manifest can never add a new door.
#[must_use]
pub fn door_ceiling(manifest: &ConnectorManifest) -> BTreeSet<DoorKind> {
    manifest.rungs.iter().map(|r| r.door).collect()
}

/// Law L8: every capability and door a manifest claims must stay within the compiled ceiling.
pub fn check_ceiling(
    manifest: &ConnectorManifest,
    ceiling: &BTreeSet<Capability>,
    doors: &BTreeSet<DoorKind>,
) -> Result<(), ConnectorError> {
    let over: Vec<Capability> = manifest
        .max_capabilities
        .difference(ceiling)
        .copied()
        .collect();
    if !over.is_empty() {
        return Err(ConnectorError::CeilingExceeded(format!(
            "`{}` claims {over:?} beyond its compiled ceiling",
            manifest.id
        )));
    }
    for rung in &manifest.rungs {
        if !rung.capabilities.is_subset(&manifest.max_capabilities)
            || !rung.capabilities.is_subset(ceiling)
        {
            return Err(ConnectorError::CeilingExceeded(format!(
                "rung `{}` claims capabilities beyond the ceiling",
                rung.id
            )));
        }
        if !doors.contains(&rung.door) {
            return Err(ConnectorError::CeilingExceeded(format!(
                "rung `{}` introduces new door {:?}",
                rung.id, rung.door
            )));
        }
    }
    Ok(())
}

/// Deterministic canonical bytes signed by a `ManifestBundle`: binds BOTH `manifest_toml`
/// and every `ContractAttestation` so attestations can never be forged or replayed across OSes
/// or harness versions.
#[must_use]
pub fn bundle_signing_payload(
    manifest_toml: &str,
    attestations: &[ContractAttestation],
) -> Vec<u8> {
    let push_bytes = |out: &mut Vec<u8>, bytes: &[u8]| {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    };
    let mut out = Vec::new();
    push_bytes(&mut out, manifest_toml.as_bytes());
    let count = u32::try_from(attestations.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for att in attestations {
        push_bytes(&mut out, att.harness_version.as_bytes());
        let os_tag: &[u8] = match att.os {
            Os::Linux => b"linux",
            Os::Macos => b"macos",
            Os::Windows => b"windows",
        };
        push_bytes(&mut out, os_tag);
        push_bytes(&mut out, att.rung_id.as_bytes());
    }
    out
}

/// Verifies a bundle signature against any pinned key and parses the manifest.
pub fn verify_bundle(
    bundle: &ManifestBundle,
    pinned_keys: &[[u8; 32]],
) -> Result<ConnectorManifest, ConnectorError> {
    let payload = bundle_signing_payload(&bundle.manifest_toml, &bundle.attestations);
    let ok = pinned_keys.iter().any(|key| {
        agentchat_crypto::verify_detached_ed25519(
            key,
            MANIFEST_BUNDLE_DOMAIN,
            &payload,
            &bundle.signature,
        )
        .is_ok()
    });
    if !ok {
        return Err(ConnectorError::InvalidManifest(
            "manifest bundle signature does not verify".to_string(),
        ));
    }
    parse_manifest(&bundle.manifest_toml)
}

/// Every non-preview rung applicable to `os` must carry an attestation for this exact harness
/// version and OS.
pub fn check_attestations(
    manifest: &ConnectorManifest,
    attestations: &[ContractAttestation],
    harness_version: Option<&str>,
    os: Os,
) -> Result<(), ConnectorError> {
    let applicable: Vec<_> = manifest
        .rungs
        .iter()
        .filter(|r| !r.preview && (r.supported_oses.is_empty() || r.supported_oses.contains(&os)))
        .collect();
    if applicable.is_empty() {
        return Ok(());
    }
    let Some(version) = harness_version else {
        return Err(ConnectorError::InvalidManifest(
            "harness version unknown; cannot match contract attestation".to_string(),
        ));
    };
    for rung in applicable {
        let attested = attestations
            .iter()
            .any(|a| a.rung_id == rung.id && a.os == os && a.harness_version == version);
        if !attested {
            return Err(ConnectorError::InvalidManifest(format!(
                "rung `{}` lacks a contract attestation for {version} on {os:?}",
                rung.id
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use agentchat_connector_api::{RungSpec, Runtime, UsedSurface};
    use semver::Version;

    use super::*;

    fn caps(list: &[Capability]) -> BTreeSet<Capability> {
        list.iter().copied().collect()
    }

    fn manifest(max: &[Capability], door: DoorKind) -> ConnectorManifest {
        ConnectorManifest {
            schema: CONNECTOR_MANIFEST_SCHEMA,
            id: "herdr".to_string(),
            name: "Herdr".to_string(),
            version: Version::new(0, 2, 0),
            role: agentchat_connector_api::ConnectorRole::Host,
            detect: Vec::new(),
            max_capabilities: caps(max),
            rungs: vec![RungSpec {
                id: "hc-openrpc".to_string(),
                door,
                priority: 10,
                capabilities: caps(max),
                preview: false,
                supported_oses: Vec::new(),
            }],
            runtime: Runtime::Builtin,
            params: serde_json::Map::new(),
            used_surface: UsedSurface::default(),
        }
    }

    #[test]
    fn manifest_within_ceiling_passes() {
        let ceiling = caps(&[Capability::Discover, Capability::WakeIdle]);
        let doors: BTreeSet<DoorKind> = [DoorKind::HostRpc].into_iter().collect();
        let m = manifest(&[Capability::Discover], DoorKind::HostRpc);
        assert!(check_ceiling(&m, &ceiling, &doors).is_ok());
    }

    #[test]
    fn manifest_exceeding_capability_ceiling_is_rejected() {
        let ceiling = caps(&[Capability::Discover, Capability::WakeIdle]);
        let doors: BTreeSet<DoorKind> = [DoorKind::HostRpc].into_iter().collect();
        let m = manifest(
            &[Capability::Discover, Capability::ForkReadOnly],
            DoorKind::HostRpc,
        );
        assert!(matches!(
            check_ceiling(&m, &ceiling, &doors),
            Err(ConnectorError::CeilingExceeded(_))
        ));
    }

    #[test]
    fn manifest_adding_a_new_door_is_rejected() {
        let ceiling = caps(&[Capability::Discover]);
        let doors: BTreeSet<DoorKind> = [DoorKind::HostRpc].into_iter().collect();
        let m = manifest(&[Capability::Discover], DoorKind::Cli);
        assert!(matches!(
            check_ceiling(&m, &ceiling, &doors),
            Err(ConnectorError::CeilingExceeded(_))
        ));
    }

    #[test]
    fn attestations_must_match_version_and_os() {
        let m = manifest(&[Capability::Discover], DoorKind::HostRpc);
        let att = vec![ContractAttestation {
            harness_version: "hc 0.1.23".to_string(),
            os: Os::Linux,
            rung_id: "hc-openrpc".to_string(),
        }];
        assert!(check_attestations(&m, &att, Some("hc 0.1.23"), Os::Linux).is_ok());
        assert!(check_attestations(&m, &att, Some("hc 0.1.24"), Os::Linux).is_err());
        assert!(check_attestations(&m, &att, Some("hc 0.1.23"), Os::Macos).is_err());
        assert!(check_attestations(&m, &att, None, Os::Linux).is_err());
    }

    #[test]
    fn parses_toml_manifest() {
        let src = r#"
schema = 1
id = "demo"
name = "Demo"
version = "1.0.0"
role = "agent"
max_capabilities = ["discover"]

[runtime]
kind = "builtin"

[[rungs]]
id = "demo-cli"
door = "cli"
priority = 10
capabilities = ["discover"]
"#;
        let m = parse_manifest(src).unwrap();
        assert_eq!(m.id, "demo");
        assert!(parse_manifest(&src.replace("schema = 1", "schema = 9")).is_err());
    }
}
