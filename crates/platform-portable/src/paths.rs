//! Per-user application directories (`etcetera`), with an optional endpoint override for OSes
//! whose socket naming differs from `runtime_dir/daemon.sock`.

use std::path::{Component, Path, PathBuf};

use agentchat_brand::Brand;
use agentchat_platform_api::{AppPaths, PlatformError, RuntimeProfile, validate_profile_slug};
use etcetera::app_strategy::{AppStrategy as _, AppStrategyArgs, choose_app_strategy};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortablePaths {
    config: PathBuf,
    data: PathBuf,
    state: PathBuf,
    cache: PathBuf,
    runtime: PathBuf,
    socket_name: Option<String>,
    /// Unprofiled config directory: `host-profile.json` describes the machine, not one profile.
    host_config: PathBuf,
    instance_suffix: Option<String>,
}

/// Directory names that build tools, caches, or sandbox snapshots routinely wipe. Relocating
/// durable identity and state below one of them would silently lose it.
const VOLATILE_SEGMENTS: &[&str] = &[
    "dist", "build", "out", "coverage", "target", ".cache", ".next",
];

/// File in the config directory pinning the machine's [`RuntimeProfile`].
pub const HOST_PROFILE_FILE: &str = "host-profile.json";
const MAX_HOST_PROFILE_BYTES: u64 = 4_096;

/// Stable, non-cryptographic 32-bit FNV-1a digest naming a relocated instance's socket directory.
fn short_digest(raw: &str) -> String {
    let hash = raw.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    format!("{hash:08x}")
}

fn validate_home_override(raw: &str, product: &str) -> Result<PathBuf, PlatformError> {
    let path = Path::new(raw);
    let refuse = |why: &str| Err(PlatformError::PermissionDenied(format!("{why}: {raw}")));
    if !path.is_absolute() {
        return refuse("the Agent Chat home override must be an absolute path");
    }
    for part in path.components() {
        match part {
            Component::ParentDir => {
                return refuse("the Agent Chat home override must not contain `..`");
            }
            Component::Normal(name) => {
                let name = name.to_string_lossy().to_lowercase();
                if VOLATILE_SEGMENTS.contains(&name.as_str()) {
                    return refuse(
                        "the Agent Chat home override is inside a directory that gets cleaned up",
                    );
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
        }
    }
    // Always end in the product directory so the read/write fences keep recognizing it.
    Ok(if path.file_name().is_some_and(|n| n == product) {
        path.components().collect()
    } else {
        path.components().collect::<PathBuf>().join(product)
    })
}

impl PortablePaths {
    /// Native per-user directories for `brand` (XDG on Linux and macOS via
    /// `etcetera::choose_app_strategy`, and Windows Known Folders on Windows), honoring the
    /// optional `<PREFIX>HOME` and `<PREFIX>PROFILE` overrides. Platforms without a runtime
    /// directory use `state_dir/run`.
    ///
    /// # Errors
    /// Fails when the home directory cannot be determined or an override is invalid.
    pub fn for_brand(brand: &Brand) -> Result<Self, PlatformError> {
        let var = |name: &str| {
            std::env::var(brand.env_var(name))
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self::with_overrides(brand, var("HOME").as_deref(), var("PROFILE").as_deref())
    }

    /// [`PortablePaths::for_brand`] with explicit overrides: `home` relocates every directory
    /// under one root, `profile` namespaces a separate device enrollment. With neither, the
    /// native layout is returned unchanged.
    ///
    /// # Errors
    /// Fails when the home directory cannot be determined, `home` is not an absolute durable
    /// path, or `profile` is not a valid slug.
    pub fn with_overrides(
        brand: &Brand,
        home: Option<&str>,
        profile: Option<&str>,
    ) -> Result<Self, PlatformError> {
        let (mut paths, digest) = match home {
            Some(raw) => {
                let root = validate_home_override(raw, brand.product_name)?;
                let digest = short_digest(&root.to_string_lossy());
                (Self::rooted(&root), Some(digest))
            }
            None => (Self::native(brand)?, None),
        };
        let profile = profile
            .map(validate_profile_slug)
            .transpose()
            .map_err(|why| PlatformError::PermissionDenied(why.to_string()))?;
        if let Some(slug) = profile {
            if VOLATILE_SEGMENTS.contains(&slug) {
                return Err(PlatformError::PermissionDenied(format!(
                    "the Agent Chat profile is named like a directory that gets cleaned up: {slug}"
                )));
            }
            for dir in [
                &mut paths.config,
                &mut paths.data,
                &mut paths.state,
                &mut paths.cache,
                &mut paths.runtime,
            ] {
                *dir = dir.join("profiles").join(slug);
            }
        }
        // Profile names never contain `.`, so no profile can spell a relocated instance's suffix.
        paths.instance_suffix = match (profile, digest) {
            (None, None) => None,
            (Some(slug), None) => Some(format!("-p-{slug}")),
            (None, Some(digest)) => Some(format!(".h-{digest}")),
            (Some(slug), Some(digest)) => Some(format!("-p-{slug}.h-{digest}")),
        };
        Ok(paths)
    }

    fn native(brand: &Brand) -> Result<Self, PlatformError> {
        let (tld, author) = brand
            .reverse_dns
            .split_once('.')
            .unwrap_or(("dev", brand.slug));
        let strategy = choose_app_strategy(AppStrategyArgs {
            top_level_domain: tld.to_string(),
            author: author.to_string(),
            app_name: brand.product_name.to_string(),
        })
        .map_err(|e| PlatformError::NotFound(format!("home directory: {e}")))?;
        let data = strategy.data_dir();
        let state = strategy.state_dir().unwrap_or_else(|| data.join("state"));
        let runtime = strategy.runtime_dir().unwrap_or_else(|| state.join("run"));
        Ok(Self {
            host_config: strategy.config_dir(),
            instance_suffix: None,
            config: strategy.config_dir(),
            data,
            cache: strategy.cache_dir(),
            state,
            runtime,
            socket_name: None,
        })
    }

    /// Every directory under one root (tests, portable installs, `serve-fixtures`).
    #[must_use]
    pub fn rooted(root: &Path) -> Self {
        Self {
            host_config: root.join("config"),
            instance_suffix: None,
            config: root.join("config"),
            data: root.join("data"),
            state: root.join("state"),
            cache: root.join("cache"),
            runtime: root.join("run"),
            socket_name: None,
        }
    }

    /// Replaces the runtime directory (for example a per-user `0700` directory on Unix).
    #[must_use]
    pub fn with_runtime_dir(mut self, runtime: PathBuf) -> Self {
        self.runtime = runtime;
        self
    }

    /// Replaces the cache directory (for example when the native one is not durable).
    #[must_use]
    pub fn with_cache_dir(mut self, cache: PathBuf) -> Self {
        self.cache = cache;
        self
    }

    /// Suffix keeping a relocated or profiled instance's socket apart from the default daemon's
    /// (`None` for the native layout).
    #[must_use]
    pub fn instance_suffix(&self) -> Option<&str> {
        self.instance_suffix.as_deref()
    }

    /// Location of the machine-wide [`HOST_PROFILE_FILE`] (shared by every profile).
    #[must_use]
    pub fn host_profile_path(&self) -> PathBuf {
        self.host_config.join(HOST_PROFILE_FILE)
    }

    /// The runtime profile pinned in [`HOST_PROFILE_FILE`], or `None` when the file is absent,
    /// oversized, not a regular file, or unrecognized. A pin is only a hint: the platform
    /// detector still vetoes it on ordinary machines.
    #[must_use]
    pub fn read_host_profile_pin(&self) -> Option<RuntimeProfile> {
        host_profile_pin_at(&self.host_profile_path())
    }

    /// Replaces the daemon endpoint name (macOS short socket path, Windows pipe name).
    #[must_use]
    pub fn with_socket_name(mut self, name: impl Into<String>) -> Self {
        self.socket_name = Some(name.into());
        self
    }
}

/// [`PortablePaths::read_host_profile_pin`] for a caller that only kept the file's path.
#[must_use]
pub fn host_profile_pin_at(path: &Path) -> Option<RuntimeProfile> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_HOST_PROFILE_BYTES {
        return None;
    }
    parse_host_profile_pin(&std::fs::read_to_string(path).ok()?)
}

/// Reads the `"runtime_profile"` member of the small flat JSON object the installer writes.
/// Anything else (nesting, a repeated key, trailing text, an unknown value) is `None`.
fn parse_host_profile_pin(raw: &str) -> Option<RuntimeProfile> {
    let mut members: Vec<(&str, Option<&str>)> = Vec::new();
    let mut rest = raw.trim().strip_prefix('{')?.trim_start();
    if !rest.starts_with('}') {
        loop {
            let (key, after) = plain_json_string(rest)?;
            let (value, after) = json_scalar(after.trim_start().strip_prefix(':')?.trim_start())?;
            if members.iter().any(|(seen, _)| *seen == key) {
                return None;
            }
            members.push((key, value));
            rest = after.trim_start();
            match rest.strip_prefix(',') {
                Some(next) => rest = next.trim_start(),
                None => break,
            }
        }
    }
    if rest != "}" {
        return None;
    }
    let (_, value) = members.iter().find(|(key, _)| *key == "runtime_profile")?;
    match (*value)? {
        "grokbot" => Some(RuntimeProfile::Grokbot),
        "standard" => Some(RuntimeProfile::Standard),
        _ => None,
    }
}

/// A JSON string without escapes, and the text after it.
fn plain_json_string(raw: &str) -> Option<(&str, &str)> {
    let (text, rest) = raw.strip_prefix('"')?.split_once('"')?;
    (!text.contains(|c: char| c == '\\' || c.is_control())).then_some((text, rest))
}

/// A JSON string (returned), or an integer, boolean, or `null` (skipped), and the text after it.
fn json_scalar(raw: &str) -> Option<(Option<&str>, &str)> {
    if raw.starts_with('"') {
        return plain_json_string(raw).map(|(text, rest)| (Some(text), rest));
    }
    let end = raw
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(raw.len());
    let (word, rest) = raw.split_at(end);
    let integer = !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_digit())
        && (word == "0" || !word.starts_with('0'));
    (integer || matches!(word, "true" | "false" | "null")).then_some((None, rest))
}

impl AppPaths for PortablePaths {
    fn config_dir(&self) -> PathBuf {
        self.config.clone()
    }
    fn data_dir(&self) -> PathBuf {
        self.data.clone()
    }
    fn state_dir(&self) -> PathBuf {
        self.state.clone()
    }
    fn cache_dir(&self) -> PathBuf {
        self.cache.clone()
    }
    fn runtime_dir(&self) -> PathBuf {
        self.runtime.clone()
    }
    fn daemon_socket_name(&self) -> String {
        self.socket_name.clone().unwrap_or_else(|| {
            self.runtime
                .join("daemon.sock")
                .to_string_lossy()
                .into_owned()
        })
    }
}

/// File in `state_dir` where `agentchatd` records the endpoint it listens on, so OS-agnostic
/// clients (`agentchat`, `agentchat-mcp`) never compute OS-specific socket or pipe names.
pub const ENDPOINT_FILE: &str = "daemon.endpoint";

/// The daemon endpoint a client should dial: an explicit override, else the endpoint recorded by
/// the running daemon, else the platform default.
#[must_use]
pub fn discover_endpoint(paths: &dyn AppPaths, explicit: Option<&str>) -> String {
    if let Some(e) = explicit.map(str::trim).filter(|e| !e.is_empty()) {
        return e.to_string();
    }
    std::fs::read_to_string(paths.state_dir().join(ENDPOINT_FILE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('\n'))
        .unwrap_or_else(|| paths.daemon_socket_name())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    const WORKSPACE: &str = "C:/workspace";
    #[cfg(not(windows))]
    const WORKSPACE: &str = "/workspace";

    #[test]
    fn endpoint_discovery_order() {
        let dir = tempfile::tempdir().unwrap();
        let p = PortablePaths::rooted(dir.path());
        assert_eq!(discover_endpoint(&p, None), p.daemon_socket_name());
        std::fs::create_dir_all(p.state_dir()).unwrap();
        std::fs::write(p.state_dir().join(ENDPOINT_FILE), "/run/x/daemon.sock\n").unwrap();
        assert_eq!(discover_endpoint(&p, None), "/run/x/daemon.sock");
        assert_eq!(discover_endpoint(&p, Some("custom")), "custom");
        assert_eq!(discover_endpoint(&p, Some("  ")), "/run/x/daemon.sock");
    }

    #[test]
    fn rooted_layout_and_override() {
        let p = PortablePaths::rooted(Path::new("/r"));
        assert_eq!(p.state_dir(), PathBuf::from("/r/state"));
        assert!(p.daemon_socket_name().ends_with("daemon.sock"));
        let p = p.with_socket_name("pipe-name");
        assert_eq!(p.daemon_socket_name(), "pipe-name");
    }

    #[test]
    fn home_override_relocates_everything_under_the_product_directory() {
        let brand = &Brand::CURRENT;
        let root = Path::new(WORKSPACE).join("agent-chat");
        for raw in ["", "/agent-chat", "/agent-chat/"].map(|end| format!("{WORKSPACE}{end}")) {
            let p = PortablePaths::with_overrides(brand, Some(&raw), None).unwrap();
            assert_eq!(p.state_dir(), root.join("state"));
            assert_eq!(
                p.host_profile_path(),
                root.join("config").join("host-profile.json")
            );
            let suffix = p.instance_suffix().unwrap();
            assert!(suffix.starts_with(".h-") && suffix.len() == 11, "{suffix}");
        }
        assert!(PortablePaths::with_overrides(brand, Some("relative/dir"), None).is_err());
        for bad in [
            "/../etc",
            "/dist/x",
            "/Target",
            "/.cache/agent-chat",
            "/.next",
        ] {
            assert!(
                PortablePaths::with_overrides(brand, Some(&format!("{WORKSPACE}{bad}")), None)
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn profile_override_namespaces_state_but_shares_the_host_profile() {
        let brand = &Brand::CURRENT;
        let base = PortablePaths::with_overrides(brand, None, None).unwrap();
        let p = PortablePaths::with_overrides(brand, None, Some("it_bot-1")).unwrap();
        assert_eq!(base.instance_suffix(), None);
        assert_eq!(p.instance_suffix(), Some("-p-it_bot-1"));
        assert_eq!(p.state_dir(), base.state_dir().join("profiles/it_bot-1"));
        assert_eq!(p.config_dir(), base.config_dir().join("profiles/it_bot-1"));
        assert_eq!(p.host_profile_path(), base.host_profile_path());
        let long = "a".repeat(33);
        for bad in [
            "", "-x", "Upper", "a/b", "..", "a.h-b", "build", "target", "dist", "out", "coverage",
            &long,
        ] {
            assert!(
                PortablePaths::with_overrides(brand, None, Some(bad)).is_err(),
                "{bad}"
            );
        }
        let suffix = |home: Option<&str>, profile: &str| {
            PortablePaths::with_overrides(brand, home, Some(profile))
                .unwrap()
                .instance_suffix()
                .unwrap()
                .to_string()
        };
        let both = suffix(Some(WORKSPACE), "a");
        let digest = both.strip_prefix("-p-a.h-").unwrap();
        for look_alike in [format!("a-{digest}"), format!("a-h-{digest}")] {
            assert_ne!(suffix(None, &look_alike), both);
        }
    }

    #[test]
    fn host_profile_pin_is_strict_and_optional() {
        let dir = tempfile::tempdir().unwrap();
        let p = PortablePaths::rooted(dir.path());
        assert_eq!(p.read_host_profile_pin(), None);
        std::fs::create_dir_all(p.config_dir()).unwrap();
        for (raw, want) in [
            (
                "{\n  \"version\": 1,\n  \"runtime_profile\": \"grokbot\"\n}\n",
                Some(RuntimeProfile::Grokbot),
            ),
            (
                "{\"runtime_profile\":\"standard\"}",
                Some(RuntimeProfile::Standard),
            ),
            ("{\"runtime_profile\":\"other\"}", None),
            ("{\"runtime_profile\":true}", None),
            (
                "{\"runtime_profile\":\"standard\",\"runtime_profile\":\"grokbot\"}",
                None,
            ),
            ("{\"note\":\"grokbot\"}", None),
            ("{\"nested\":{\"runtime_profile\":\"grokbot\"}}", None),
            ("{\"x\":1,\"runtime_profile\":{\"y\":\"grokbot\"}}", None),
            ("{\"runtime_profile\":\"grokbot\" junk}", None),
            ("{\"runtime_profile\":\"grokbot\"} junk", None),
            ("{\"runtime_profile\":\"grokbot\"}}", None),
            ("{\"runtime_profile\":\"grokbot\",}", None),
            ("{\"x\" \"runtime_profile\":\"grokbot\"}", None),
            ("{\"x\":\"\\\",\"runtime_profile\":\"grokbot\"}", None),
            ("{}", None),
            ("grokbot", None),
            ("", None),
        ] {
            std::fs::write(p.host_profile_path(), raw).unwrap();
            assert_eq!(p.read_host_profile_pin(), want, "{raw}");
        }
        std::fs::write(
            p.host_profile_path(),
            format!("{{\"runtime_profile\":\"grokbot\"{}}}", " ".repeat(5_000)),
        )
        .unwrap();
        assert_eq!(p.read_host_profile_pin(), None, "oversized pin");
    }

    #[test]
    fn brand_paths_resolve() {
        let p = PortablePaths::for_brand(&Brand::CURRENT).unwrap();
        assert!(p.config_dir().to_string_lossy().contains("agent-chat"));
    }
}
