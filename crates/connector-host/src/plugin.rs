//! Channel 3: out-of-process `connector-rpc` plugins (NDJSON JSON-RPC 2.0 over stdio).
//!
//! Each call spawns the locally trusted plugin executable through the env-scrubbed `SpawnPort`
//! with exactly two request lines (`connector.initialize`, then the operation) and reads the
//! matching response line. Plugins receive ONLY the structured, zero-free-text Doorbell /
//! QuietNote fields plus their fixed daemon-authored rendering (Law L6).

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorError, ConnectorEvent, ConnectorManifest,
    DeliveryOutcome, DetectedSession, IntegrationPlan, NativeSessionId, ProbeReport, RingOptions,
    Runtime, SessionContext, SessionState, SpawnPort, SpawnRequest,
};
use agentchat_platform_api::Os;
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Value, json};

use crate::manifest::validate_connector_id;
use crate::spawn::{SAFE_ENV, check_argv, scrub_allowlist};

/// Wire protocol identifier sent in `connector.initialize`.
pub const CONNECTOR_RPC_PROTOCOL: &str = "connector-rpc/1";
/// Domain-separation tag for publisher signatures over plugin manifests.
pub const PLUGIN_MANIFEST_DOMAIN: &[u8] = b"agentchat/v1/plugin-manifest";

const DEFAULT_TIMEOUT_MS: u64 = 10_000;
const MAX_STDOUT_BYTES: usize = 1_048_576;
static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Explicit local human trust record (`agentchat connector trust <publisher>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginTrust {
    pub publisher_key: [u8; 32],
    /// Domain-separated SHA-256 fingerprint of the trusted executable bytes.
    pub exe_fingerprint: [u8; 32],
    /// Capability ceiling the human confirmed for this plugin.
    pub ceiling: BTreeSet<Capability>,
}

/// Fingerprint used to pin a plugin executable (SHA-256 based, domain separated).
#[must_use]
pub fn exe_fingerprint(bytes: &[u8]) -> [u8; 32] {
    agentchat_crypto::audit_chain_next(&[0u8; 32], bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Verifies that `path` is an absolute regular file (not a symlink) whose on-disk bytes match
/// `expected_fingerprint`.
pub fn verify_staged_executable(
    path: &Path,
    expected_fingerprint: [u8; 32],
) -> Result<(), ConnectorError> {
    if !path.is_absolute() {
        return Err(ConnectorError::InvalidManifest(
            "staged plugin executable path must be absolute".to_string(),
        ));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        ConnectorError::InvalidManifest(format!("staged plugin executable missing: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ConnectorError::InvalidManifest(
            "staged plugin executable must be a regular file, not a symlink".to_string(),
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| ConnectorError::Io(format!("read staged plugin executable: {e}")))?;
    if !agentchat_crypto::proofs_match(&exe_fingerprint(&bytes), &expected_fingerprint) {
        return Err(ConnectorError::InvalidManifest(
            "staged plugin executable does not match the pinned fingerprint".to_string(),
        ));
    }
    Ok(())
}

fn set_staged_executable_perms(path: &Path, os: Os) -> Result<(), ConnectorError> {
    match os {
        Os::Linux | Os::Macos => {
            let status = std::process::Command::new("chmod")
                .arg("0500")
                .arg("--")
                .arg(path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(|e| {
                    ConnectorError::Io(format!("lock staged plugin permissions via chmod: {e}"))
                })?;
            if !status.success() {
                return Err(ConnectorError::Io(format!(
                    "chmod 0500 failed for staged plugin {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Os::Windows => {
            let mut perms = std::fs::metadata(path)
                .map_err(|e| ConnectorError::Io(format!("stat staged plugin file: {e}")))?
                .permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(path, perms)
                .map_err(|e| ConnectorError::Io(format!("lock staged plugin permissions: {e}")))?;
            Ok(())
        }
    }
}

/// Verifies `exe_bytes` against `expected_fingerprint` and stages them into an immutable
/// content-addressed path under `state_dir/plugins/` (which inherits `state_dir`'s owner-private
/// confinement from the platform crate).
pub fn stage_verified_executable(
    state_dir: &Path,
    os: Os,
    exe_bytes: &[u8],
    expected_fingerprint: [u8; 32],
) -> Result<PathBuf, ConnectorError> {
    if exe_bytes.is_empty() {
        return Err(ConnectorError::InvalidManifest(
            "plugin executable bytes must not be empty".to_string(),
        ));
    }
    if !agentchat_crypto::proofs_match(&exe_fingerprint(exe_bytes), &expected_fingerprint) {
        return Err(ConnectorError::InvalidManifest(
            "plugin executable does not match the pinned fingerprint".to_string(),
        ));
    }
    let plugins_dir = state_dir.join("plugins");
    match std::fs::symlink_metadata(&plugins_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ConnectorError::InvalidManifest(
                    "plugin staging directory must be a regular directory".to_string(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&plugins_dir)
                .map_err(|err| ConnectorError::Io(format!("create plugin staging dir: {err}")))?;
        }
        Err(e) => {
            return Err(ConnectorError::Io(format!(
                "inspect plugin staging dir: {e}"
            )));
        }
    }
    let canonical_dir = std::fs::canonicalize(&plugins_dir)
        .map_err(|e| ConnectorError::Io(format!("resolve plugin staging dir: {e}")))?;
    let mut name = hex_encode(&expected_fingerprint);
    if os == Os::Windows {
        name.push_str(".exe");
    }
    let staged = canonical_dir.join(name);
    match std::fs::symlink_metadata(&staged) {
        Ok(_meta) => {
            verify_staged_executable(&staged, expected_fingerprint)?;
            set_staged_executable_perms(&staged, os)?;
            return Ok(staged);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ConnectorError::Io(format!(
                "inspect staged plugin path: {e}"
            )));
        }
    }
    let nonce = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = canonical_dir.join(format!(".stage-{}-{nonce}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), ConnectorError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| ConnectorError::Io(format!("create staged plugin temp file: {e}")))?;
        file.write_all(exe_bytes)
            .map_err(|e| ConnectorError::Io(format!("write staged plugin executable: {e}")))?;
        file.sync_all()
            .map_err(|e| ConnectorError::Io(format!("sync staged plugin executable: {e}")))?;
        drop(file);
        set_staged_executable_perms(&tmp, os)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(rename_err) = std::fs::rename(&tmp, &staged) {
        let _ = std::fs::remove_file(&tmp);
        // Another caller may have atomically staged the exact same content-addressed binary.
        if verify_staged_executable(&staged, expected_fingerprint).is_ok() {
            return Ok(staged);
        }
        return Err(ConnectorError::Io(format!(
            "finalize staged plugin executable: {rename_err}"
        )));
    }
    verify_staged_executable(&staged, expected_fingerprint)?;
    Ok(staged)
}

/// A `connector-rpc` plugin behind `Arc<dyn Connector>`.
pub struct ProcessPluginConnector {
    manifest: ConnectorManifest,
    ceiling: BTreeSet<Capability>,
    program: PathBuf,
    expected_fingerprint: Option<[u8; 32]>,
    args: Vec<String>,
    spawner: Arc<dyn SpawnPort>,
    timeout_ms: u64,
}

impl core::fmt::Debug for ProcessPluginConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcessPluginConnector")
            .field("id", &self.manifest.id)
            .field("program", &self.program)
            .finish()
    }
}

impl ProcessPluginConnector {
    /// Builds the plugin connector. The manifest must use `runtime.kind = "process"`.
    pub fn new(
        manifest: ConnectorManifest,
        ceiling: BTreeSet<Capability>,
        spawner: Arc<dyn SpawnPort>,
    ) -> Result<Self, ConnectorError> {
        validate_connector_id(&manifest.id)?;
        let Runtime::Process { command, args } = &manifest.runtime else {
            return Err(ConnectorError::InvalidManifest(
                "plugin manifest must declare runtime.kind = \"process\"".to_string(),
            ));
        };
        check_argv(args)?;
        let timeout_ms = manifest
            .params
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TIMEOUT_MS);
        Ok(Self {
            program: PathBuf::from(command),
            expected_fingerprint: None,
            args: args.clone(),
            manifest,
            ceiling,
            spawner,
            timeout_ms,
        })
    }

    /// Builds a plugin connector pinned to an immutable staged executable on disk (never
    /// resolved via `PATH`, re-verified before every spawn).
    pub fn with_verified_program(
        manifest: ConnectorManifest,
        ceiling: BTreeSet<Capability>,
        spawner: Arc<dyn SpawnPort>,
        program: PathBuf,
        expected_fingerprint: [u8; 32],
    ) -> Result<Self, ConnectorError> {
        validate_connector_id(&manifest.id)?;
        let Runtime::Process { args, .. } = &manifest.runtime else {
            return Err(ConnectorError::InvalidManifest(
                "plugin manifest must declare runtime.kind = \"process\"".to_string(),
            ));
        };
        check_argv(args)?;
        verify_staged_executable(&program, expected_fingerprint)?;
        let timeout_ms = manifest
            .params
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TIMEOUT_MS);
        Ok(Self {
            program,
            expected_fingerprint: Some(expected_fingerprint),
            args: args.clone(),
            manifest,
            ceiling,
            spawner,
            timeout_ms,
        })
    }

    /// Absolute path of the executable invoked by this plugin connector.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    fn env_allowlist(&self) -> Vec<String> {
        let mut names: Vec<String> = SAFE_ENV.iter().map(|s| (*s).to_string()).collect();
        if let Some(extra) = self
            .manifest
            .params
            .get("env_passthrough")
            .and_then(Value::as_array)
        {
            names.extend(extra.iter().filter_map(Value::as_str).map(str::to_string));
        }
        scrub_allowlist(&names)
    }

    async fn verify_before_spawn(&self) -> Result<(), ConnectorError> {
        let Some(expected) = self.expected_fingerprint else {
            return Ok(());
        };
        if !self.program.is_absolute() {
            return Err(ConnectorError::InvalidManifest(
                "staged plugin executable path must be absolute".to_string(),
            ));
        }
        let meta = tokio::fs::symlink_metadata(&self.program)
            .await
            .map_err(|e| {
                ConnectorError::InvalidManifest(format!("staged plugin executable missing: {e}"))
            })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(ConnectorError::InvalidManifest(
                "staged plugin executable must be a regular file, not a symlink".to_string(),
            ));
        }
        let bytes = tokio::fs::read(&self.program)
            .await
            .map_err(|e| ConnectorError::Io(format!("read staged plugin executable: {e}")))?;
        if !agentchat_crypto::proofs_match(&exe_fingerprint(&bytes), &expected) {
            return Err(ConnectorError::InvalidManifest(
                "staged plugin executable failed integrity verification".to_string(),
            ));
        }
        Ok(())
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value, ConnectorError> {
        self.verify_before_spawn().await?;
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "connector.initialize",
            "params": {
                "protocol": CONNECTOR_RPC_PROTOCOL,
                "manifest": serde_json::to_value(&self.manifest)
                    .map_err(|e| ConnectorError::Io(e.to_string()))?,
            },
        });
        let call = json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params });
        let mut stdin = Vec::new();
        for msg in [&init, &call] {
            stdin.extend_from_slice(msg.to_string().as_bytes());
            stdin.push(b'\n');
        }
        let request = SpawnRequest {
            program: self.program.clone(),
            args: self.args.clone(),
            cwd: None,
            env_allowlist: self.env_allowlist(),
            extra_env: vec![(
                "AGENTCHAT_CONNECTOR_RPC".to_string(),
                CONNECTOR_RPC_PROTOCOL.to_string(),
            )],
            stdin: Some(stdin),
            timeout_ms: self.timeout_ms,
            max_stdout_bytes: MAX_STDOUT_BYTES,
        };
        let out = self.spawner.run(request).await?;
        if out.timed_out {
            return Err(ConnectorError::Timeout);
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
                continue;
            };
            if msg.get("id").and_then(Value::as_u64) != Some(2) {
                continue;
            }
            if let Some(err) = msg.get("error") {
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("plugin error")
                    .to_string();
                return Err(ConnectorError::Unavailable(message));
            }
            return msg
                .get("result")
                .cloned()
                .ok_or_else(|| ConnectorError::Drift("response without result".to_string()));
        }
        Err(ConnectorError::Drift(format!(
            "plugin `{}` returned no response to `{method}` (exit {})",
            self.manifest.id, out.exit_code
        )))
    }

    fn parse<T: serde::de::DeserializeOwned>(
        value: Value,
        what: &str,
    ) -> Result<T, ConnectorError> {
        serde_json::from_value(value)
            .map_err(|e| ConnectorError::Drift(format!("plugin {what} shape: {e}")))
    }

    fn require(&self, cap: Capability) -> Result<(), ConnectorError> {
        let active_rung = self
            .manifest
            .rungs
            .iter()
            .any(|r| r.capabilities.contains(&cap));
        if self.capability_ceiling().contains(&cap) && active_rung {
            Ok(())
        } else {
            Err(ConnectorError::CeilingExceeded(format!(
                "plugin `{}` lacks active rung for {cap:?}",
                self.manifest.id
            )))
        }
    }
}

fn doorbell_params(session: &NativeSessionId, doorbell: &Doorbell) -> Value {
    json!({
        "session": session,
        "doorbell": {
            "kind": doorbell.kind,
            "from": doorbell.from,
            "thread_label": doorbell.thread_label,
            "ticket": doorbell.ticket,
            "text": doorbell.render(),
        },
    })
}

#[async_trait]
impl Connector for ProcessPluginConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        self.ceiling
            .intersection(&self.manifest.max_capabilities)
            .copied()
            .collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let v = self.rpc("probe", json!({})).await?;
        Self::parse(v, "probe")
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        self.require(Capability::Discover)?;
        let v = self.rpc("discover", json!({})).await?;
        let mut sessions: Vec<DetectedSession> = Self::parse(v, "discover")?;
        for s in &mut sessions {
            s.connector_id.clone_from(&self.manifest.id);
            s.role = self.manifest.role;
        }
        Ok(sessions)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        let v = self.rpc("state", json!({ "session": session })).await?;
        Self::parse(v, "state")
    }

    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require(Capability::WakeIdle)?;
        let mut params = doorbell_params(session, doorbell.get());
        params["mode"] = json!(options.mode);
        match self.rpc("ring", params).await {
            Ok(v) => Self::parse(v, "ring"),
            // The request was handed to the plugin; it may or may not have rung.
            Err(ConnectorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(e),
        }
    }

    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require(Capability::NoteNoWake)?;
        let n = note.get();
        let params = json!({
            "session": session,
            "note": {
                "kind": n.kind,
                "from": n.from,
                "topic": n.topic,
                "ticket": n.ticket,
                "text": n.render(),
            },
        });
        let v = self.rpc("note", params).await?;
        Self::parse(v, "note")
    }

    async fn context(
        &self,
        session: &NativeSessionId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        self.require(Capability::ReadContext)?;
        let v = self
            .rpc(
                "context",
                json!({ "session": session, "max_bytes": max_bytes }),
            )
            .await?;
        let mut ctx: SessionContext = Self::parse(v, "context")?;
        let mut used = 0usize;
        ctx.excerpts.retain(|e| {
            used = used.saturating_add(e.content.len());
            used <= max_bytes
        });
        Ok(ctx)
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        let v = self.rpc("integration_plan", json!({})).await?;
        Self::parse(v, "integration_plan")
    }

    async fn apply_integration(&self, plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        let params = serde_json::to_value(plan).map_err(|e| ConnectorError::Io(e.to_string()))?;
        self.rpc("apply_integration", params).await.map(|_| ())
    }
}
