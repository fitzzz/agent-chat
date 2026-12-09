//! HMAC-bound `ActionToken`s.
//!
//! `token = "v1." || rev || "." || hex(HMAC-SHA256(view_key, DOMAIN || rev || len(label) || label)[..16])`
//!
//! The label canonically names the target and intent (for example `decide|hd_…|decline`), so a
//! token minted for one card can never resolve to another card's decision, and a token minted at
//! an older revision never resolves after the state changes (stale-click rejection).

use agentchat_viewmodel::{ActionToken, ViewIntent};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const DOMAIN: &[u8] = b"agentchat/view-token/v1";
const TAG_BYTES: usize = 16;

/// Mints and verifies tokens for one presenter.
#[derive(Debug)]
pub(crate) struct TokenMint {
    key: Zeroizing<[u8; 32]>,
}

impl TokenMint {
    pub(crate) fn new(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    pub(crate) fn mint(&self, rev: u64, label: &str) -> ActionToken {
        let tag = self.tag(rev, label);
        ActionToken(format!("v1.{rev}.{}", hex::encode(tag)))
    }

    fn tag(&self, rev: u64, label: &str) -> [u8; TAG_BYTES] {
        let mut mac = match HmacSha256::new_from_slice(self.key.as_slice()) {
            Ok(m) => m,
            Err(_) => unreachable!("HMAC-SHA256 accepts keys of any length"),
        };
        mac.update(DOMAIN);
        mac.update(&rev.to_be_bytes());
        mac.update(&(label.len() as u64).to_be_bytes());
        mac.update(label.as_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; TAG_BYTES];
        out.copy_from_slice(&full[..TAG_BYTES]);
        out
    }
}

/// Parses the revision embedded in a token (`v1.<rev>.<hex>`).
pub(crate) fn token_rev(token: &ActionToken) -> Option<u64> {
    let mut parts = token.0.splitn(3, '.');
    if parts.next()? != "v1" {
        return None;
    }
    let rev = parts.next()?.parse().ok()?;
    let tag = parts.next()?;
    (tag.len() == TAG_BYTES * 2 && tag.bytes().all(|b| b.is_ascii_hexdigit())).then_some(rev)
}

/// The resolvable intents of one revision.
#[derive(Debug, Default)]
pub(crate) struct TokenTable {
    rev: u64,
    entries: Vec<(ActionToken, ViewIntent)>,
}

impl TokenTable {
    pub(crate) fn new(rev: u64, entries: Vec<(ActionToken, ViewIntent)>) -> Self {
        Self { rev, entries }
    }

    /// Constant-time lookup; tokens from any other revision are rejected before comparison.
    pub(crate) fn resolve(&self, token: &ActionToken) -> Option<ViewIntent> {
        if token_rev(token)? != self.rev {
            return None;
        }
        let needle = token.0.as_bytes();
        let mut found = None;
        for (candidate, intent) in &self.entries {
            let bytes = candidate.0.as_bytes();
            if bytes.len() == needle.len() && bool::from(bytes.ct_eq(needle)) {
                found = Some(intent.clone());
            }
        }
        found
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_deterministic_and_key_bound() {
        let a = TokenMint::new([1; 32]);
        let b = TokenMint::new([2; 32]);
        assert_eq!(a.mint(3, "x"), a.mint(3, "x"));
        assert_ne!(a.mint(3, "x"), a.mint(4, "x"));
        assert_ne!(a.mint(3, "x"), a.mint(3, "y"));
        assert_ne!(a.mint(3, "x"), b.mint(3, "x"));
        assert_eq!(token_rev(&a.mint(42, "x")), Some(42));
    }

    #[test]
    fn malformed_tokens_have_no_rev() {
        assert_eq!(token_rev(&ActionToken("v2.1.00".into())), None);
        assert_eq!(token_rev(&ActionToken("v1.x.00".into())), None);
        assert_eq!(token_rev(&ActionToken("v1.1.zz".into())), None);
    }
}
