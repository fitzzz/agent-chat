use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrandConfig {
    product_name: String,
    display_name: String,
    slug: String,
    url_scheme: String,
    reverse_dns: String,
    env_prefix: String,
    default_server_url: String,
    bins: BrandBins,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BrandBins {
    daemon: String,
    tray: String,
    cli: String,
    mcp: String,
}

fn require_nonempty(field: &str, value: &str) -> Result<(), Box<dyn Error>> {
    if value.trim().is_empty() {
        return Err(format!("brand.toml `{field}` must not be empty").into());
    }
    Ok(())
}

fn require_token(
    field: &str,
    value: &str,
    extra_ok: impl Fn(char) -> bool,
) -> Result<(), Box<dyn Error>> {
    require_nonempty(field, value)?;
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || extra_ok(c))
    {
        return Err(format!("brand.toml `{field}` contains invalid characters: `{value}`").into());
    }
    Ok(())
}

fn validate(cfg: &BrandConfig) -> Result<(), Box<dyn Error>> {
    require_nonempty("product_name", &cfg.product_name)?;
    require_nonempty("display_name", &cfg.display_name)?;
    require_token("slug", &cfg.slug, |c| c == '-' || c == '_')?;
    require_token("url_scheme", &cfg.url_scheme, |c| {
        matches!(c, '+' | '-' | '.')
    })?;
    if !cfg
        .url_scheme
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        return Err("brand.toml `url_scheme` must start with an ASCII letter".into());
    }
    require_token("reverse_dns", &cfg.reverse_dns, |c| c == '.' || c == '-')?;
    require_token("env_prefix", &cfg.env_prefix, |c| c == '_')?;
    if !cfg.env_prefix.ends_with('_') {
        return Err("brand.toml `env_prefix` must end with `_`".into());
    }
    if !(cfg.default_server_url.starts_with("https://")
        || cfg.default_server_url.starts_with("http://"))
        || cfg.default_server_url.contains(char::is_whitespace)
    {
        return Err(format!(
            "brand.toml `default_server_url` must be an http(s) URL without whitespace: `{}`",
            cfg.default_server_url
        )
        .into());
    }
    for (field, bin) in [
        ("bins.daemon", &cfg.bins.daemon),
        ("bins.tray", &cfg.bins.tray),
        ("bins.cli", &cfg.bins.cli),
        ("bins.mcp", &cfg.bins.mcp),
    ] {
        require_token(field, bin, |c| c == '-' || c == '_')?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let brand_path = manifest_dir.join("../../brand.toml");
    println!("cargo::rerun-if-changed={}", brand_path.display());

    let version_path = manifest_dir.join("../../apps/installer/version.txt");
    println!("cargo::rerun-if-changed={}", version_path.display());
    let raw_version = fs::read_to_string(&version_path)?;
    // Enforce exact single-line `0.NNN` release version grammar (optional single trailing newline).
    let normalized = raw_version.strip_suffix('\n').unwrap_or(&raw_version);
    let normalized = normalized.strip_suffix('\r').unwrap_or(normalized);
    let is_valid_release = normalized
        .strip_prefix("0.")
        .is_some_and(|minor| minor.len() == 3 && minor.bytes().all(|b| b.is_ascii_digit()));
    if !is_valid_release {
        return Err(format!(
            "invalid release version {:?} in {} (expected single-line 0.NNN)",
            raw_version,
            version_path.display()
        )
        .into());
    }
    let release_version = normalized.to_string();

    let raw = fs::read_to_string(&brand_path)?;
    let cfg: BrandConfig = toml::from_str(&raw)?;
    validate(&cfg)?;

    let generated = format!(
        "Brand {{\n\
            product_name: {:?},\n\
            display_name: {:?},\n\
            slug: {:?},\n\
            url_scheme: {:?},\n\
            reverse_dns: {:?},\n\
            env_prefix: {:?},\n\
            default_server_url: {:?},\n\
            bin_daemon: {:?},\n\
            bin_tray: {:?},\n\
            bin_cli: {:?},\n\
            bin_mcp: {:?},\n\
        }}\n",
        cfg.product_name,
        cfg.display_name,
        cfg.slug,
        cfg.url_scheme,
        cfg.reverse_dns,
        cfg.env_prefix,
        cfg.default_server_url,
        cfg.bins.daemon,
        cfg.bins.tray,
        cfg.bins.cli,
        cfg.bins.mcp,
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out_dir.join("brand_generated.rs"), generated)?;
    fs::write(
        out_dir.join("version_generated.rs"),
        format!(
            "/// Single-source release version compiled from `apps/installer/version.txt`.\npub const RELEASE_VERSION: &str = {release_version:?};\n"
        ),
    )?;
    Ok(())
}
