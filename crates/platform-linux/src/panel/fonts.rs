//! Bundled Inter Variable for the native panel, loaded with zero `unsafe`.
//!
//! The TTF (decompressed from `crates/shell/assets/InterVariable.woff2`) is written once to the
//! cache directory and registered with Pango through the safe
//! `pango::prelude::FontMapExt::add_font_file` (Pango >= 1.56), so the panel renders Inter even
//! when it is not installed system-wide.

use std::path::{Path, PathBuf};

use agentchat_platform_api::PlatformError;

/// Inter Variable (SIL Open Font License 1.1).
pub const INTER_TTF: &[u8] = include_bytes!("../../assets/InterVariable.ttf");

/// File name inside the cache directory.
pub const FONT_FILE: &str = "InterVariable.ttf";

/// Writes the bundled font under `cache_dir` unless an identical copy is already there.
///
/// # Errors
/// I/O failures creating the directory or writing the file.
pub fn ensure_font_file(cache_dir: &Path) -> Result<PathBuf, PlatformError> {
    let path = cache_dir.join(FONT_FILE);
    let current = std::fs::read(&path).ok();
    if current.as_deref() != Some(INTER_TTF) {
        crate::files::write_private_file(&path, INTER_TTF)?;
    }
    Ok(path)
}

/// Registers `path` with the font map GTK renders through.
///
/// # Errors
/// GTK has no Pango font map, or Pango rejected the file.
pub fn register(path: &Path) -> Result<(), PlatformError> {
    use gtk4::prelude::WidgetExt as _;
    use pango::prelude::FontMapExt as _;

    let probe = gtk4::Label::new(None);
    let map = probe
        .pango_context()
        .font_map()
        .ok_or_else(|| PlatformError::Unsupported("no Pango font map".into()))?;
    map.add_font_file(path)
        .map_err(|e| PlatformError::Io(format!("register Inter: {e}")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail loudly")]

    use super::*;

    #[test]
    fn font_is_a_truetype_inter_variable() {
        // sfnt version 1.0 and the family name in the `name` table.
        assert_eq!(&INTER_TTF[..4], &[0, 1, 0, 0]);
        let needle = b"InterVariable";
        assert!(INTER_TTF.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn font_is_written_once_and_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let path = ensure_font_file(&cache).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), INTER_TTF);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(ensure_font_file(&cache).unwrap(), path);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
        std::fs::write(&path, b"corrupt").unwrap();
        ensure_font_file(&cache).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), INTER_TTF);
    }
}
