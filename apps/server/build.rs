use std::process::Command;

fn git_lastmod_date() -> Option<String> {
    let output = Command::new("git")
        .args(["log", "-1", "--format=%cs"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let date = String::from_utf8(output.stdout).ok()?;
    let trimmed = date.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        return Some(trimmed.to_owned());
    }
    None
}

fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
    println!("cargo::rerun-if-changed=resources/home");
    println!("cargo::rerun-if-changed=src/seo");
    println!("cargo::rerun-if-changed=src/routes");
    let lastmod = git_lastmod_date().unwrap_or_else(|| "2026-12-28".to_owned());
    println!("cargo::rustc-env=AGENTCHAT_SEO_LASTMOD={lastmod}");
}
