use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;

fn scan_dir(dir: &Path, counts: &mut BTreeMap<String, usize>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | ".herdr" | "target" | "node_modules" | "xtask"
        ) {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_symlink() {
            continue;
        }
        if path.is_dir() {
            scan_dir(&path, counts)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = fs::read_to_string(&path)?;
            for wp in ["WP-1", "WP-2", "WP-3", "WP-4", "WP-5", "WP-6"] {
                let needle = format!("NotImplemented(\"{wp}\")");
                let hits = text.matches(&needle).count();
                if hits > 0 {
                    *counts.entry(wp.to_string()).or_default() += hits;
                }
            }
        }
    }
    Ok(())
}

pub fn run(root: &Path, wp_filter: Option<&str>) -> Result<()> {
    let mut counts = BTreeMap::new();
    for top in ["crates", "connectors", "apps"] {
        scan_dir(&root.join(top), &mut counts)?;
    }
    if let Some(wp) = wp_filter {
        let n = counts.get(wp).copied().unwrap_or(0);
        println!("{wp}: {n} NotImplemented stub(s)");
    } else {
        for wp in ["WP-1", "WP-2", "WP-3", "WP-4", "WP-5", "WP-6"] {
            let n = counts.get(wp).copied().unwrap_or(0);
            println!("{wp}: {n} NotImplemented stub(s)");
        }
    }
    Ok(())
}
