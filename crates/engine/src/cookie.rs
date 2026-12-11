//! 32-byte local IPC cookie (`state_dir/ipc.cookie`), checked in constant time during the
//! `daemon.hello` handshake in addition to OS peer credentials (defense in depth, Law L9).
//!
//! The platform crate creates `state_dir` with owner-only (`0700`) permissions; the cookie file
//! inherits that confinement. Permission bits are deliberately not set here (no OS-specific code
//! in the portable engine, Law L1).

use core::fmt;
use std::path::Path;

use agentchat_crypto::proofs_match;
use agentchat_ports::Entropy;
use zeroize::Zeroizing;

use crate::DaemonError;
use crate::rng::{from_hex, to_hex};

/// Local IPC authentication cookie.
#[derive(Clone)]
pub struct IpcCookie(Zeroizing<[u8; 32]>);

impl fmt::Debug for IpcCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IpcCookie([REDACTED])")
    }
}

impl IpcCookie {
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn generate(entropy: &dyn Entropy) -> Self {
        let mut bytes = [0u8; 32];
        entropy.fill(&mut bytes);
        Self::from_bytes(bytes)
    }

    /// Hex form written to disk and presented by clients in `daemon.hello`.
    #[must_use]
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(to_hex(self.0.as_slice()))
    }

    /// Constant-time comparison against a client-presented hex cookie.
    #[must_use]
    pub fn verify(&self, presented: &str) -> bool {
        let Some(decoded) = from_hex(presented) else {
            return false;
        };
        let decoded = Zeroizing::new(decoded);
        decoded.len() == 32 && proofs_match(decoded.as_slice(), self.0.as_slice())
    }

    /// Reads an existing valid cookie from `path` without creating or modifying the file.
    #[must_use]
    pub fn read_existing(path: &Path) -> Option<Self> {
        let raw = std::fs::read(path).ok()?;
        let text = String::from_utf8_lossy(&raw);
        let trimmed = text.trim();
        if trimmed.len() == 64
            && let Some(bytes) = from_hex(trimmed)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Some(Self::from_bytes(arr));
        }
        if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
            return Some(Self::from_bytes(arr));
        }
        None
    }

    /// Generates a fresh 32-byte cookie, writes it using `write_fn`, and returns `(new, previous)`
    /// so the IPC server can honor the previous cookie during the startup grace window (Invariant U6).
    pub fn rotate_file_returning_previous_with<F>(
        path: &Path,
        entropy: &dyn Entropy,
        write_fn: F,
    ) -> Result<(Self, Option<Self>), DaemonError>
    where
        F: FnOnce(&Path, &[u8]) -> Result<(), String>,
    {
        let previous = Self::read_existing(path);
        let cookie = Self::generate(entropy);
        write_fn(path, cookie.to_hex().as_bytes())
            .map_err(|e| DaemonError::Ipc(format!("write ipc.cookie: {e}")))?;
        Ok((cookie, previous))
    }

    /// Generates a fresh 32-byte cookie, writes it to `path`, and returns `(new, previous)`.
    pub fn rotate_file_returning_previous(
        path: &Path,
        entropy: &dyn Entropy,
    ) -> Result<(Self, Option<Self>), DaemonError> {
        Self::rotate_file_returning_previous_with(path, entropy, |p, bytes| {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("create state dir: {e}"))?;
            }
            std::fs::write(p, bytes).map_err(|e| e.to_string())
        })
    }

    /// Generates a fresh 32-byte cookie and writes it using `write_fn` (for atomic `0600`
    /// persistence via the composition root's OS platform helper). Rotated on every daemon start.
    pub fn rotate_file_with<F>(
        path: &Path,
        entropy: &dyn Entropy,
        write_fn: F,
    ) -> Result<Self, DaemonError>
    where
        F: FnOnce(&Path, &[u8]) -> Result<(), String>,
    {
        Self::rotate_file_returning_previous_with(path, entropy, write_fn).map(|(c, _)| c)
    }

    /// Generates a fresh 32-byte cookie and writes it to `path` (rotated on every daemon start).
    pub fn rotate_file(path: &Path, entropy: &dyn Entropy) -> Result<Self, DaemonError> {
        Self::rotate_file_returning_previous(path, entropy).map(|(c, _)| c)
    }

    /// Reads an existing valid cookie or writes a fresh one (a corrupt cookie is replaced).
    pub fn ensure_file(path: &Path, entropy: &dyn Entropy) -> Result<Self, DaemonError> {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Some(bytes) = from_hex(&text)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Ok(Self::from_bytes(arr));
        }
        let cookie = Self::generate(entropy);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| DaemonError::Ipc(format!("create state dir: {e}")))?;
        }
        std::fs::write(path, cookie.to_hex().as_bytes())
            .map_err(|e| DaemonError::Ipc(format!("write ipc.cookie: {e}")))?;
        Ok(cookie)
    }
}

#[cfg(test)]
mod tests {
    use agentchat_testkit::SeededEntropy;

    use super::*;

    #[test]
    fn verify_accepts_only_exact_cookie() {
        let cookie = IpcCookie::generate(&SeededEntropy::new(9));
        let good = cookie.to_hex();
        assert!(cookie.verify(&good));
        let mut bad = good.to_string();
        bad.replace_range(0..2, if bad.starts_with("00") { "11" } else { "00" });
        assert!(!cookie.verify(&bad));
        assert!(!cookie.verify("not-hex"));
        assert!(!cookie.verify(&good[..10]));
        assert!(!format!("{cookie:?}").contains(good.as_str()));
    }

    #[test]
    fn ensure_file_is_stable() {
        let dir = std::env::temp_dir().join(format!("agentchat-cookie-{}", std::process::id()));
        let path = dir.join("state").join("ipc.cookie");
        let _ = std::fs::remove_dir_all(&dir);
        let entropy = SeededEntropy::new(3);
        let a = IpcCookie::ensure_file(&path, &entropy).unwrap();
        let b = IpcCookie::ensure_file(&path, &entropy).unwrap();
        assert!(b.verify(&a.to_hex()));
        std::fs::write(&path, "garbage").unwrap();
        let c = IpcCookie::ensure_file(&path, &entropy).unwrap();
        assert!(!c.verify(&a.to_hex()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
