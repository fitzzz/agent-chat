//! On-disk registry of the bots that share one managed container, and their optional webhooks.
//!
//! `<data_dir>/grokbot/bots.json` lists the bots and `<data_dir>/grokbot/webhooks/<slug>.json`
//! holds one bot's webhook (co-located beside `agentchat.db` so ephemeral `XDG_STATE_HOME`
//! restarts cannot wipe bot registrations). On first access, any existing legacy
//! `<state_dir>/grokbot/` files are migrated automatically without removing the legacy copies.
//! The daemon and the `agentchat` command line both write these files, so every change happens
//! under one lock file and replaces the target atomically with an owner-only file.

use core::fmt;
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use agentchat_platform_api::validate_bot_slug;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

/// Connector id of managed bots. No plugin or descriptor connector may claim it.
pub const BOT_CONNECTOR_ID: &str = "grokbot";
/// Bot used while nobody has named one.
pub const DEFAULT_BOT_SLUG: &str = "default";
/// Most bots one container may register.
pub const MAX_BOTS: usize = 64;

const BOTS_FILE_VERSION: u32 = 1;
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_WEBHOOK_URL_BYTES: usize = 2_048;
/// Shorter secrets could not be recognized in an outbound message
/// (`agentchat_scanner::MIN_SECRET_LEN`).
const MIN_WEBHOOK_SECRET_BYTES: usize = 12;
const MAX_WEBHOOK_SECRET_BYTES: usize = 1_024;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BotError {
    #[error("{0}")]
    Invalid(String),
    #[error("the bot list at {0} is damaged; fix or delete it")]
    Damaged(String),
    #[error("{0}")]
    Io(String),
}

#[derive(Serialize, Deserialize)]
struct BotsFile {
    version: u32,
    bots: Vec<BotEntry>,
}

#[derive(Serialize, Deserialize)]
struct BotEntry {
    slug: String,
}

/// One bot's wake-up webhook. All three values are secrets.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotWebhook {
    pub url: String,
    /// Sent as `Authorization: Bearer <value>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer: Option<String>,
    /// Signs the request body with HMAC-SHA256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_secret: Option<String>,
}

impl fmt::Debug for BotWebhook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BotWebhook")
            .field("url", &"[REDACTED]")
            .field("bearer", &self.bearer.is_some())
            .field("hmac_secret", &self.hmac_secret.is_some())
            .finish()
    }
}

impl BotWebhook {
    /// Checks the URL ([`validate_webhook_url`]) and that both secrets fit in an HTTP header.
    ///
    /// # Errors
    /// `Invalid` naming the first problem, never the value.
    pub fn validate(&self) -> Result<Url, BotError> {
        for (what, value) in [("bearer", &self.bearer), ("hmac_secret", &self.hmac_secret)] {
            if let Some(value) = value
                && (value.len() < MIN_WEBHOOK_SECRET_BYTES
                    || value.len() > MAX_WEBHOOK_SECRET_BYTES
                    || !value.bytes().all(|b| b.is_ascii_graphic()))
            {
                return Err(BotError::Invalid(format!(
                    "`{what}` must be {MIN_WEBHOOK_SECRET_BYTES} to {MAX_WEBHOOK_SECRET_BYTES} printable characters without spaces"
                )));
            }
        }
        validate_webhook_url(&self.url)
    }
}

/// Bots registered under one durable directory (with optional automatic migration from a legacy
/// `<state_dir>/grokbot` directory).
#[derive(Clone, Debug)]
pub struct BotRegistry {
    dir: PathBuf,
    legacy_dir: Option<PathBuf>,
}

impl BotRegistry {
    #[must_use]
    pub fn new(root_dir: &Path) -> Self {
        Self {
            dir: root_dir.join(BOT_CONNECTOR_ID),
            legacy_dir: None,
        }
    }

    /// Co-locates the Grokbot bot and webhook registry under `data_dir/grokbot` beside
    /// `agentchat.db`, automatically migrating any legacy `state_dir/grokbot` files on first use.
    #[must_use]
    pub fn for_grokbot(data_dir: &Path, legacy_state_dir: &Path) -> Self {
        let dir = data_dir.join(BOT_CONNECTOR_ID);
        let legacy = legacy_state_dir.join(BOT_CONNECTOR_ID);
        let legacy_dir = (legacy != dir).then_some(legacy);
        Self { dir, legacy_dir }
    }

    fn bots_path(&self) -> PathBuf {
        self.dir.join("bots.json")
    }

    fn webhooks_dir(&self) -> PathBuf {
        self.dir.join("webhooks")
    }

    fn webhook_path(&self, slug: &str) -> Result<PathBuf, BotError> {
        Ok(self.webhooks_dir().join(format!("{}.json", check(slug)?)))
    }

    /// Migrates `bots.json` and `webhooks/*.json` from `legacy_dir` into `self.dir` once if the
    /// new location does not yet have a `bots.json` file. Legacy files are preserved for rollback.
    ///
    /// # Errors
    /// Damaged legacy files or I/O failures.
    pub fn ensure_migrated(&self) -> Result<(), BotError> {
        let Some(legacy) = &self.legacy_dir else {
            return Ok(());
        };
        if self.bots_path().exists() {
            return Ok(());
        }
        let legacy_bots = legacy.join("bots.json");
        if !legacy_bots.exists() {
            return Ok(());
        }
        let _lock = self.lock()?;
        if self.bots_path().exists() {
            return Ok(());
        }
        let Some(raw) = read_regular(&legacy_bots)? else {
            return Ok(());
        };
        let damaged = || BotError::Damaged(legacy_bots.display().to_string());
        let file: BotsFile = serde_json::from_slice(&raw).map_err(|_| damaged())?;
        if file.version != BOTS_FILE_VERSION {
            return Err(damaged());
        }
        let slugs: BTreeSet<String> = file.bots.into_iter().map(|b| b.slug).collect();
        if slugs.len() > MAX_BOTS || slugs.iter().any(|s| validate_bot_slug(s).is_err()) {
            return Err(damaged());
        }
        for slug in &slugs {
            let src = legacy.join("webhooks").join(format!("{slug}.json"));
            let dst = self.webhook_path(slug)?;
            if !dst.exists()
                && let Some(hook_raw) = read_regular(&src)?
            {
                let hook: BotWebhook = serde_json::from_slice(&hook_raw)
                    .map_err(|_| BotError::Invalid(format!("the webhook for {slug} is damaged")))?;
                write_private(&dst, &hook)?;
            }
        }
        self.write_bots(slugs.into_iter().collect())?;
        Ok(())
    }

    /// Registered bot names, sorted. A missing file means none.
    ///
    /// # Errors
    /// `Damaged` when the file is not a valid list, `Io` when it cannot be read.
    pub fn list(&self) -> Result<Vec<String>, BotError> {
        self.ensure_migrated()?;
        self.list_without_migrate()
    }

    fn list_without_migrate(&self) -> Result<Vec<String>, BotError> {
        let path = self.bots_path();
        let Some(raw) = read_regular(&path)? else {
            return Ok(Vec::new());
        };
        let damaged = || BotError::Damaged(path.display().to_string());
        let file: BotsFile = serde_json::from_slice(&raw).map_err(|_| damaged())?;
        // A newer format may carry fields this build would silently drop on the next write.
        if file.version != BOTS_FILE_VERSION {
            return Err(damaged());
        }
        let slugs: BTreeSet<String> = file.bots.into_iter().map(|b| b.slug).collect();
        if slugs.len() > MAX_BOTS || slugs.iter().any(|s| validate_bot_slug(s).is_err()) {
            return Err(damaged());
        }
        Ok(slugs.into_iter().collect())
    }

    /// Registers `slug`. Returns `false` when it was already there.
    ///
    /// # Errors
    /// Invalid name, too many bots, or [`BotRegistry::list`] and write failures.
    pub fn add(&self, slug: &str) -> Result<bool, BotError> {
        check(slug)?;
        self.ensure_migrated()?;
        // The usual case is a known bot reconnecting; that needs neither the lock nor a write.
        if self.list_without_migrate()?.iter().any(|s| s == slug) {
            return Ok(false);
        }
        let _lock = self.lock()?;
        let mut slugs = self.list_without_migrate()?;
        if slugs.iter().any(|s| s == slug) {
            return Ok(false);
        }
        if slugs.len() >= MAX_BOTS {
            return Err(BotError::Invalid(format!(
                "at most {MAX_BOTS} bots can be registered here"
            )));
        }
        slugs.push(slug.to_string());
        self.write_bots(slugs)?;
        Ok(true)
    }

    /// Forgets `slug` and its webhook. Returns `false` when it was not registered.
    ///
    /// # Errors
    /// Invalid name, or [`BotRegistry::list`] and write failures.
    pub fn remove(&self, slug: &str) -> Result<bool, BotError> {
        let webhook = self.webhook_path(slug)?;
        self.ensure_migrated()?;
        let _lock = self.lock()?;
        let mut slugs = self.list_without_migrate()?;
        let before = slugs.len();
        slugs.retain(|s| s != slug);
        remove_if_present(&webhook)?;
        if slugs.len() == before {
            return Ok(false);
        }
        self.write_bots(slugs)?;
        Ok(true)
    }

    /// The webhook configured for `slug`, if any.
    ///
    /// # Errors
    /// Invalid name, unreadable or damaged file.
    pub fn webhook(&self, slug: &str) -> Result<Option<BotWebhook>, BotError> {
        let path = self.webhook_path(slug)?;
        self.ensure_migrated()?;
        read_regular(&path)?
            .map(|raw| {
                serde_json::from_slice(&raw)
                    .map_err(|_| BotError::Invalid(format!("the webhook for {slug} is damaged")))
            })
            .transpose()
    }

    /// Stores the webhook for a registered bot.
    ///
    /// # Errors
    /// Unknown bot, a webhook that fails [`BotWebhook::validate`], or a write failure.
    pub fn set_webhook(&self, slug: &str, webhook: &BotWebhook) -> Result<(), BotError> {
        webhook.validate()?;
        let path = self.webhook_path(slug)?;
        self.ensure_migrated()?;
        let _lock = self.lock()?;
        if !self.list_without_migrate()?.iter().any(|s| s == slug) {
            return Err(BotError::Invalid(format!("no bot named {slug}")));
        }
        write_private(&path, webhook)
    }

    /// Removes the webhook for `slug`. Returns `false` when there was none.
    ///
    /// # Errors
    /// Invalid name or a delete failure.
    pub fn clear_webhook(&self, slug: &str) -> Result<bool, BotError> {
        let path = self.webhook_path(slug)?;
        self.ensure_migrated()?;
        let _lock = self.lock()?;
        remove_if_present(&path)
    }

    fn write_bots(&self, mut slugs: Vec<String>) -> Result<(), BotError> {
        slugs.sort();
        write_private(
            &self.bots_path(),
            &BotsFile {
                version: BOTS_FILE_VERSION,
                bots: slugs.into_iter().map(|slug| BotEntry { slug }).collect(),
            },
        )
    }

    fn lock(&self) -> Result<File, BotError> {
        let path = self.dir.join("bots.lock");
        std::fs::create_dir_all(&self.dir).map_err(|e| io(&self.dir, &e))?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| io(&path, &e))?;
        file.lock().map_err(|e| io(&path, &e))?;
        Ok(file)
    }
}

fn check(slug: &str) -> Result<&str, BotError> {
    validate_bot_slug(slug).map_err(|why| BotError::Invalid(why.to_string()))
}

fn io(path: &Path, e: &std::io::Error) -> BotError {
    BotError::Io(format!("{}: {e}", path.display()))
}

fn read_regular(path: &Path) -> Result<Option<Vec<u8>>, BotError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(path, &e)),
    };
    if !meta.file_type().is_file() || meta.len() > MAX_FILE_BYTES {
        return Err(BotError::Damaged(path.display().to_string()));
    }
    let mut raw = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_FILE_BYTES).read_to_end(&mut raw))
        .map_err(|e| io(path, &e))?;
    Ok(Some(raw))
}

fn remove_if_present(path: &Path) -> Result<bool, BotError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io(path, &e)),
    }
}

/// `tempfile` creates its files owner-only (`0600` on Unix), and the rename keeps that mode.
fn write_private(path: &Path, value: &impl Serialize) -> Result<(), BotError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| io(dir, &e))?;
    let raw = serde_json::to_vec_pretty(value).map_err(|e| BotError::Io(e.to_string()))?;
    let mut file = tempfile::Builder::new()
        .prefix(".new-")
        .tempfile_in(dir)
        .map_err(|e| io(dir, &e))?;
    file.write_all(&raw)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|e| io(path, &e))?;
    file.persist(path).map_err(|e| io(path, &e.error))?;
    Ok(())
}

/// Accepts only `https://` URLs that name a public host: no credentials, no fragment, no local or
/// private address. Addresses behind a name are checked again when the name is resolved
/// ([`is_blocked_webhook_ip`]).
///
/// # Errors
/// `Invalid` explaining the rule that failed; the URL itself is a secret and is never repeated.
pub fn validate_webhook_url(raw: &str) -> Result<Url, BotError> {
    let refuse = |why: &str| Err(BotError::Invalid(format!("the webhook URL {why}")));
    if raw.len() > MAX_WEBHOOK_URL_BYTES {
        return refuse("is too long");
    }
    let Ok(url) = Url::parse(raw) else {
        return refuse("is not a valid URL");
    };
    if url.scheme() != "https" {
        return refuse("must start with https://");
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return refuse("must not contain a user name, password, or # fragment");
    }
    let public = match url.host() {
        Some(Host::Ipv4(ip)) => !is_blocked_webhook_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => !is_blocked_webhook_ip(IpAddr::V6(ip)),
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            name.contains('.')
                && ![".localhost", ".local", ".internal", ".home.arpa"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
        }
        None => false,
    };
    if !public {
        return refuse("must point to a public address");
    }
    Ok(url)
}

/// `true` for every address a webhook must never reach: loopback, private, link-local (including
/// cloud metadata), shared, reserved, multicast, and IPv6 forms that embed one of those.
#[must_use]
pub fn is_blocked_webhook_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => blocked_v6(v6),
    }
}

fn blocked_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || matches!(
            (a, b, c),
            (0, _, _) | (100, 64..=127, _) | (192, 0, 0) | (198, 18..=19, _) | (224..=255, _, _)
        )
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let embedded = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        blocked_v4(Ipv4Addr::new(a, b, c, d))
    };
    match s {
        // Unspecified, loopback, IPv4-compatible, IPv4-mapped, and IPv4-translated addresses.
        [0, 0, 0, 0, 0, 0 | 0xffff, ..] | [0, 0, 0, 0, 0xffff, 0, ..] => true,
        // NAT64 and 6to4 reach the IPv4 address they carry.
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] | [0x2002, hi, lo, ..] => embedded(hi, lo),
        // Only global unicast is public; documentation and Teredo ranges inside it are not.
        [0x2001, 0 | 0xdb8, ..] => true,
        [first, ..] => first & 0xe000 != 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> (tempfile::TempDir, BotRegistry) {
        let dir = tempfile::tempdir().unwrap();
        let reg = BotRegistry::new(dir.path());
        (dir, reg)
    }

    fn hook(url: &str) -> BotWebhook {
        BotWebhook {
            url: url.into(),
            bearer: None,
            hmac_secret: None,
        }
    }

    #[test]
    fn bots_are_added_once_listed_sorted_and_removed_with_their_webhook() {
        let (_dir, reg) = registry();
        assert_eq!(reg.list().unwrap(), Vec::<String>::new());
        assert!(reg.add("lead-reassignment").unwrap());
        assert!(reg.add("it-bot").unwrap());
        assert!(!reg.add("it-bot").unwrap());
        assert_eq!(reg.list().unwrap(), ["it-bot", "lead-reassignment"]);

        let webhook = hook("https://hooks.example.com/a");
        assert!(reg.set_webhook("nobody", &webhook).is_err());
        reg.set_webhook("it-bot", &webhook).unwrap();
        assert_eq!(reg.webhook("it-bot").unwrap(), Some(webhook));
        assert_eq!(reg.webhook("lead-reassignment").unwrap(), None);

        assert!(reg.remove("it-bot").unwrap());
        assert!(!reg.remove("it-bot").unwrap());
        assert_eq!(reg.webhook("it-bot").unwrap(), None);
        for bad in ["", "Up", "../x", "a/b", "-a", "a_b"] {
            assert!(reg.add(bad).is_err(), "{bad}");
            assert!(reg.webhook(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn concurrent_registration_loses_no_bot() {
        let (dir, _) = registry();
        std::thread::scope(|s| {
            for n in 0..16 {
                let reg = BotRegistry::new(dir.path());
                s.spawn(move || reg.add(&format!("bot-{n}")).unwrap());
            }
        });
        assert_eq!(BotRegistry::new(dir.path()).list().unwrap().len(), 16);
    }

    #[test]
    fn a_damaged_list_is_reported_and_never_overwritten() {
        let (dir, reg) = registry();
        reg.add("it-bot").unwrap();
        let path = dir.path().join("grokbot/bots.json");
        for raw in [
            "nope",
            "{}",
            r#"{"version":1,"bots":[{"slug":"../../etc"}]}"#,
            r#"{"version":1,"bots":["it-bot"]}"#,
            r#"{"version":2,"bots":[]}"#,
        ] {
            std::fs::write(&path, raw).unwrap();
            assert!(matches!(reg.list(), Err(BotError::Damaged(_))), "{raw}");
            assert!(reg.add("other").is_err(), "{raw}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
        }
    }

    #[test]
    fn legacy_state_dir_bots_and_webhooks_migrate_into_data_dir_and_survive_state_wipe() {
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        let state_dir = root.path().join("state");

        // Seed v0.149-style bots + webhooks under `<state_dir>/grokbot/`.
        let legacy = BotRegistry::new(&state_dir);
        legacy.add("it-bot").unwrap();
        legacy.add("lead-reassignment").unwrap();
        legacy
            .set_webhook(
                "it-bot",
                &BotWebhook {
                    url: "https://hooks.example.com/it".into(),
                    bearer: Some("bearer-secret-token-123".into()),
                    hmac_secret: Some("hmac-secret-token-456".into()),
                },
            )
            .unwrap();

        // Reading through `for_grokbot(data_dir, state_dir)` migrates everything into `data_dir`
        // while leaving `state_dir` intact for rollback safety.
        let reg = BotRegistry::for_grokbot(&data_dir, &state_dir);
        assert_eq!(
            reg.list().unwrap(),
            vec!["it-bot".to_string(), "lead-reassignment".to_string()]
        );
        let migrated_hook = reg.webhook("it-bot").unwrap().unwrap();
        assert_eq!(migrated_hook.url, "https://hooks.example.com/it");
        assert_eq!(
            migrated_hook.bearer.as_deref(),
            Some("bearer-secret-token-123")
        );
        assert!(state_dir.join("grokbot/bots.json").is_file());
        assert!(data_dir.join("grokbot/bots.json").is_file());
        assert!(data_dir.join("grokbot/webhooks/it-bot.json").is_file());

        // Wiping `state_dir` completely leaves bots and webhooks 100% intact in `data_dir`.
        std::fs::remove_dir_all(&state_dir).unwrap();
        let after_wipe = BotRegistry::for_grokbot(&data_dir, &state_dir);
        assert_eq!(
            after_wipe.list().unwrap(),
            vec!["it-bot".to_string(), "lead-reassignment".to_string()]
        );
        assert_eq!(
            after_wipe.webhook("it-bot").unwrap().unwrap().url,
            "https://hooks.example.com/it"
        );
    }

    #[test]
    fn the_number_of_bots_is_bounded() {
        let (_dir, reg) = registry();
        for n in 0..MAX_BOTS {
            reg.add(&format!("b{n}")).unwrap();
        }
        assert!(reg.add("one-more").is_err());
        assert_eq!(reg.list().unwrap().len(), MAX_BOTS);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_owner_only_and_symlinks_are_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, reg) = registry();
        reg.add("it-bot").unwrap();
        reg.set_webhook("it-bot", &hook("https://hooks.example.com/a"))
            .unwrap();
        let root = dir.path().join("grokbot");
        for file in ["bots.json", "webhooks/it-bot.json"] {
            let mode = std::fs::metadata(root.join(file))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{file}");
        }
        std::fs::remove_file(root.join("bots.json")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", root.join("bots.json")).unwrap();
        assert!(reg.list().is_err());
    }

    #[test]
    fn webhook_urls_must_be_public_https() {
        for good in [
            "https://hooks.example.com/t/abc?key=1",
            "https://hooks.example.com:8443/x",
            "https://1.1.1.1/x",
            "https://[2606:4700::1111]/x",
        ] {
            validate_webhook_url(good).unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in [
            "",
            "hooks.example.com",
            "http://hooks.example.com/",
            "file:///etc/passwd",
            "https://user:pw@hooks.example.com/",
            "https://hooks.example.com/#x",
            "https://localhost/",
            "https://foo.localhost./",
            "https://box/",
            "https://metadata.google.internal/",
            "https://printer.local/",
            "https://127.0.0.1/",
            "https://2130706433/",
            "https://0x7f.1/",
            "https://10.0.0.8/",
            "https://169.254.169.254/latest",
            "https://[::1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "{bad}");
        }
        let err = validate_webhook_url("http://hooks.example.com/SECRET").unwrap_err();
        assert!(!err.to_string().contains("SECRET"));
    }

    #[test]
    fn every_non_public_address_is_blocked() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.53",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::7f00:1",
            "::ffff:8.8.8.8",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(is_blocked_webhook_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "100.128.0.1",
            "2606:4700::1111",
            "64:ff9b::808:808",
        ] {
            assert!(!is_blocked_webhook_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn webhook_debug_and_secret_validation() {
        let mut webhook = hook("https://hooks.example.com/SECRET");
        webhook.bearer = Some("SECRET_123456".into());
        assert!(!format!("{webhook:?}").contains("SECRET"));
        webhook.validate().unwrap();
        for bad in [
            "",
            "short_11chr",
            "two words here",
            "line\nbreak and more",
            &"x".repeat(2_000),
        ] {
            webhook.bearer = Some(bad.to_string());
            assert!(webhook.validate().is_err(), "{bad:?}");
        }
    }
}
