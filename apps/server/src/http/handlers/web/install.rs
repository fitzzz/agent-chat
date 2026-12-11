//! `GET /install/manifest`, `GET /install/unix`, `GET /install.sh`, and `GET /install.ps1` with this server's URL pre-filled.

use agentchat_brand::Brand;
use laravel::prelude::*;
use serde::Serialize;

use crate::config::ServerSettings;
use crate::http::support::server_url;

const INSTALL_SH: &str = include_str!("../../../../resources/install/install.sh");
const INSTALL_PS1: &str = include_str!("../../../../resources/install/install.ps1");

/// Wire-identical discovery payload for `GET /install/manifest` (`contract_version = 1`).
#[derive(Debug, Serialize)]
pub struct InstallManifest {
    pub contract_version: u32,
    pub server_url: String,
    pub releases_url: Option<String>,
}

/// Only URL-safe characters may be substituted into the scripts (no quotes, no `$`, no spaces).
fn is_script_safe(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@%+=,".contains(&b))
}

/// Fills the installer template, refusing values that could break out of the script's quoting.
///
/// # Errors
///
/// `500` when `APP_URL` or `AGENTCHAT_RELEASES_URL` contains characters unsafe in a script.
pub fn render(template: &str, server: &str, releases: &str) -> laravel::Result<String> {
    if !is_script_safe(server) || !is_script_safe(releases) {
        return Err(laravel::abort_with(
            500,
            "APP_URL / AGENTCHAT_RELEASES_URL contain unsafe characters",
        ));
    }
    let brand = Brand::CURRENT;
    Ok(template
        .replace("__SERVER_URL__", server)
        .replace("__RELEASES_URL__", releases.trim_end_matches('/'))
        .replace("__CLI_BIN__", brand.bin_cli)
        .replace("__SLUG__", brand.slug)
        .replace("__ENV_SERVER__", &brand.env_var("SERVER")))
}

fn releases_url() -> String {
    laravel::config()
        .section::<ServerSettings>()
        .releases_url
        .clone()
        .unwrap_or_default()
}

/// `GET /install/manifest`
///
/// Returns the server's canonical base URL and optional release CDN base URL for
/// `agentchat update` without executing a remote shell script.
///
/// # Errors
///
/// `500` when `APP_URL` or `AGENTCHAT_RELEASES_URL` contains unsafe characters.
pub async fn manifest() -> laravel::Result<Response> {
    let body = build_manifest(&server_url(), &releases_url())?;
    let json =
        serde_json::to_string(&body).map_err(|_| laravel::abort_with(500, "encode error"))?;
    Ok(json.with_headers([
        ("content-type", "application/json; charset=utf-8"),
        ("cache-control", "no-cache"),
        ("x-content-type-options", "nosniff"),
    ]))
}

/// Builds the manifest payload after validating `server` and `releases`.
///
/// # Errors
///
/// `500` when `APP_URL` or `AGENTCHAT_RELEASES_URL` contains unsafe characters.
pub fn build_manifest(server: &str, releases: &str) -> laravel::Result<InstallManifest> {
    if !is_script_safe(server) || !is_script_safe(releases) {
        return Err(laravel::abort_with(
            500,
            "APP_URL / AGENTCHAT_RELEASES_URL contain unsafe characters",
        ));
    }
    let trimmed = releases.trim().trim_end_matches('/');
    Ok(InstallManifest {
        contract_version: 1,
        server_url: server.trim().trim_end_matches('/').to_string(),
        releases_url: (!trimmed.is_empty()).then(|| trimmed.to_string()),
    })
}

/// `GET /install.sh`
pub async fn shell_script() -> laravel::Result<Response> {
    Ok(
        render(INSTALL_SH, &server_url(), &releases_url())?.with_headers([
            ("content-type", "text/x-shellscript; charset=utf-8"),
            ("cache-control", "no-cache"),
            ("x-content-type-options", "nosniff"),
        ]),
    )
}

/// `GET /install.ps1`
pub async fn powershell_script() -> laravel::Result<Response> {
    Ok(
        render(INSTALL_PS1, &server_url(), &releases_url())?.with_headers([
            ("content-type", "text/plain; charset=utf-8"),
            ("cache-control", "no-cache"),
            ("x-content-type-options", "nosniff"),
        ]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_are_filled_and_injection_is_refused() {
        let script = render(INSTALL_SH, "https://chat.example.com", "").unwrap();
        assert!(script.contains("SERVER=\"https://chat.example.com\""));
        assert!(!script.contains("__"));
        let ps1 = render(
            INSTALL_PS1,
            "https://chat.example.com",
            "https://dl.example.com/",
        )
        .unwrap();
        assert!(ps1.contains("$env:AGENTCHAT_SERVER"));
        assert!(ps1.contains("'https://dl.example.com'"));
        assert!(!ps1.contains("__"));
        assert!(render(INSTALL_SH, "https://x\"; rm -rf ~; \"", "").is_err());
        assert!(render(INSTALL_SH, "https://x$(id)", "").is_err());
        // Verify hardened shell and PowerShell parity checks.
        assert!(script.contains("tar -tzf"));
        assert!(script.contains("install.json"));
        assert!(script.contains("update \"\\$@\""));
        assert!(!script.contains('\u{2014}') && !script.contains('\u{2013}'));
        assert!(ps1.contains("SHA256SUMS"));
        assert!(ps1.contains("Get-FileHash"));
        assert!(ps1.contains("if ($Releases) {"));
        assert!(!ps1.contains("\nif (-not (Get-Command $Cli"));
        assert!(!ps1.contains('\u{2014}') && !ps1.contains('\u{2013}'));
    }

    #[test]
    fn manifest_trims_slashes_and_rejects_unsafe_values() {
        let with_releases =
            build_manifest("https://chat.example.com/", "https://dl.example.com/").unwrap();
        assert_eq!(with_releases.contract_version, 1);
        assert_eq!(with_releases.server_url, "https://chat.example.com");
        assert_eq!(
            with_releases.releases_url.as_deref(),
            Some("https://dl.example.com")
        );

        let without_releases = build_manifest("https://chat.example.com", "").unwrap();
        assert_eq!(without_releases.releases_url, None);

        assert!(build_manifest("https://chat.example.com", "https://bad$(id)").is_err());
        assert!(build_manifest("https://chat.example.com\n", "").is_err());
    }
}
