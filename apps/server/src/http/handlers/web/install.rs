//! `GET /install/unix`, `GET /install.sh`, and `GET /install.ps1` with this server's URL pre-filled.

use agentchat_brand::Brand;
use laravel::prelude::*;

use crate::config::ServerSettings;
use crate::http::support::server_url;

const INSTALL_SH: &str = include_str!("../../../../resources/install/install.sh");
const INSTALL_PS1: &str = include_str!("../../../../resources/install/install.ps1");

/// Only URL-safe characters may be substituted into the scripts (no quotes, no `$`, no spaces).
fn is_script_safe(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@%+=,".contains(&b))
}

/// Whether `url` is a secure HTTPS URL or an explicit loopback HTTP URL (for local tests).
fn is_secure_or_loopback_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("https://") {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        return authority == "127.0.0.1"
            || authority.starts_with("127.0.0.1:")
            || authority == "localhost"
            || authority.starts_with("localhost:")
            || authority == "[::1]"
            || authority.starts_with("[::1]:");
    }
    false
}

/// Fills the installer template with all working-brand tokens, refusing values that could break
/// out of the script's quoting or pull releases over non-loopback cleartext HTTP.
///
/// # Errors
///
/// `500` when `APP_URL` or `AGENTCHAT_RELEASES_URL` contains characters unsafe in a script or an
/// insecure remote release URL.
pub fn render(template: &str, server: &str, releases: &str) -> laravel::Result<String> {
    if !is_script_safe(server) || !is_script_safe(releases) {
        return Err(laravel::abort_with(
            500,
            "APP_URL / AGENTCHAT_RELEASES_URL contain unsafe characters",
        ));
    }
    if !is_secure_or_loopback_url(releases) {
        return Err(laravel::abort_with(
            500,
            "AGENTCHAT_RELEASES_URL must use https://",
        ));
    }
    let brand = Brand::CURRENT;
    let installer_bin = format!("{}-install", brand.slug);
    let updater_bin = format!("{}-update", brand.slug);
    Ok(template
        .replace("__SERVER_URL__", server)
        .replace("__RELEASES_URL__", releases.trim_end_matches('/'))
        .replace("__DISPLAY_NAME__", brand.display_name)
        .replace("__CLI_BIN__", brand.bin_cli)
        .replace("__DAEMON_BIN__", brand.bin_daemon)
        .replace("__MCP_BIN__", brand.bin_mcp)
        .replace("__TRAY_BIN__", brand.bin_tray)
        .replace("__INSTALLER_BIN__", &installer_bin)
        .replace("__UPDATER_BIN__", &updater_bin)
        .replace("__URL_SCHEME__", brand.url_scheme)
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
        assert!(
            render(
                INSTALL_SH,
                "https://chat.example.com",
                "http://evil.example/releases"
            )
            .is_err()
        );
        assert!(
            render(
                INSTALL_SH,
                "https://chat.example.com",
                "http://127.0.0.1:9999/releases"
            )
            .is_ok()
        );
    }
}
