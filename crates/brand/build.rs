use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let brand_path = manifest_dir.join("../../brand.toml");
    println!("cargo::rerun-if-changed={}", brand_path.display());

    let version_path = manifest_dir.join("../../apps/installer/version.txt");
    println!("cargo::rerun-if-changed={}", version_path.display());
    let release_version = fs::read_to_string(&version_path)?.trim().to_string();
    if release_version.is_empty()
        || !release_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(format!(
            "invalid release version {:?} in {}",
            release_version,
            version_path.display()
        )
        .into());
    }

    let raw = fs::read_to_string(&brand_path)?;

    let mut section = String::new();
    let mut values = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_string();
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            let key = key.trim();
            let val = val.trim().trim_matches('"').to_string();
            let full_key = if section.is_empty() {
                key.to_string()
            } else {
                format!("{section}.{key}")
            };
            values.insert(full_key, val);
        }
    }

    let get = |k: &str| -> Result<String, Box<dyn Error>> {
        values
            .get(k)
            .cloned()
            .ok_or_else(|| format!("missing required key `{k}` in brand.toml").into())
    };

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
        get("product_name")?,
        get("display_name")?,
        get("slug")?,
        get("url_scheme")?,
        get("reverse_dns")?,
        get("env_prefix")?,
        get("default_server_url")?,
        get("bins.daemon")?,
        get("bins.tray")?,
        get("bins.cli")?,
        get("bins.mcp")?,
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
