//! Tray icons: monochrome symbolic SVGs (themeable through `IconThemePath`) plus procedurally
//! drawn ARGB32 fallback pixmaps (22 px and 44 px for HiDPI) for all six states, so hosts that
//! ignore theme paths never show a missing icon. `Active` (an agent is answering a live peer turn)
//! fills the bubble's center with a calm solid dot.

use std::path::Path;

use agentchat_brand::Brand;
use agentchat_platform_api::{PlatformError, TrayIcon};

/// Every tray state, in a stable order.
pub const ALL_ICONS: [TrayIcon; 6] = [
    TrayIcon::Idle,
    TrayIcon::Active,
    TrayIcon::NeedsYou,
    TrayIcon::Paused,
    TrayIcon::Offline,
    TrayIcon::Problem,
];

/// Pixmap sizes shipped for each state.
pub const PIXMAP_SIZES: [i32; 2] = [22, 44];

const INK: u32 = 0xFFED_EDED;

#[must_use]
pub fn state_slug(icon: TrayIcon) -> &'static str {
    match icon {
        TrayIcon::Idle => "idle",
        TrayIcon::Active => "active",
        TrayIcon::NeedsYou => "needs-you",
        TrayIcon::Paused => "paused",
        TrayIcon::Offline => "offline",
        TrayIcon::Problem => "problem",
    }
}

/// Freedesktop icon name, e.g. `agentchat-needs-you-symbolic`.
#[must_use]
pub fn icon_name(brand: &Brand, icon: TrayIcon) -> String {
    format!("{}-{}-symbolic", brand.slug, state_slug(icon))
}

/// The committed SVG source for `icon` (`assets/icons/`).
#[must_use]
pub fn svg(icon: TrayIcon) -> &'static str {
    match icon {
        TrayIcon::Idle => include_str!("../../../assets/icons/agentchat-idle-symbolic.svg"),
        TrayIcon::Active => include_str!("../../../assets/icons/agentchat-active-symbolic.svg"),
        TrayIcon::NeedsYou => {
            include_str!("../../../assets/icons/agentchat-needs-you-symbolic.svg")
        }
        TrayIcon::Paused => include_str!("../../../assets/icons/agentchat-paused-symbolic.svg"),
        TrayIcon::Offline => include_str!("../../../assets/icons/agentchat-offline-symbolic.svg"),
        TrayIcon::Problem => include_str!("../../../assets/icons/agentchat-problem-symbolic.svg"),
    }
}

/// Writes the SVGs as a minimal icon theme under `dir` (flat and `hicolor/scalable/status`).
///
/// # Errors
/// I/O failures.
pub fn install_icon_theme(brand: &Brand, dir: &Path) -> Result<(), PlatformError> {
    let status = dir.join("hicolor/scalable/status");
    std::fs::create_dir_all(&status).map_err(|e| PlatformError::Io(e.to_string()))?;
    for icon in ALL_ICONS {
        let name = format!("{}.svg", icon_name(brand, icon));
        for target in [dir.join(&name), status.join(&name)] {
            std::fs::write(&target, svg(icon)).map_err(|e| PlatformError::Io(e.to_string()))?;
        }
    }
    let index = "[Icon Theme]\nName=hicolor\nDirectories=scalable/status\n\n\
                 [scalable/status]\nSize=16\nMinSize=8\nMaxSize=512\nType=Scalable\n";
    std::fs::write(dir.join("hicolor/index.theme"), index)
        .map_err(|e| PlatformError::Io(e.to_string()))
}

/// ARGB32 pixels (network byte order, row-major) of `icon` at `size`×`size`.
#[must_use]
pub fn pixmap(icon: TrayIcon, size: i32) -> Vec<u8> {
    let n = usize::try_from(size.max(1)).unwrap_or(1);
    let s = f64::from(size.max(1));
    let mut px = vec![0u32; n * n];
    let mut plot = |x: usize, y: usize| {
        if let Some(p) = px.get_mut(y * n + x) {
            *p = INK;
        }
    };
    let (cx, cy) = (s * 0.5, s * 0.45);
    let (r_out, r_in) = (s * 0.40, s * 0.30);
    for y in 0..n {
        for x in 0..n {
            let fx = f64::from(u32::try_from(x).unwrap_or(0)) + 0.5;
            let fy = f64::from(u32::try_from(y).unwrap_or(0)) + 0.5;
            let d = ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt();
            // Speech-bubble ring with a tail at the lower left.
            let ring = d <= r_out && d >= r_in;
            let tail = fy > cy + r_in * 0.6
                && fy < cy + r_out + s * 0.12
                && fx > cx - r_out * 0.75
                && fx < cx - r_out * 0.75 + (cy + r_out + s * 0.12 - fy) * 0.9;
            let inside = d < r_in;
            let glyph = match icon {
                TrayIcon::Idle => false,
                TrayIcon::Active => d <= r_in * 0.62,
                TrayIcon::NeedsYou => {
                    let (bx, by) = (s * 0.80, s * 0.20);
                    ((fx - bx).powi(2) + (fy - by).powi(2)).sqrt() <= s * 0.17
                }
                TrayIcon::Paused => {
                    inside
                        && (fy - cy).abs() <= r_in * 0.55
                        && ((fx - (cx - r_in * 0.35)).abs() <= s * 0.05
                            || (fx - (cx + r_in * 0.35)).abs() <= s * 0.05)
                }
                TrayIcon::Offline => ((fx - fy) - (cx - cy)).abs() <= s * 0.06 && d <= r_out * 1.15,
                TrayIcon::Problem => {
                    inside
                        && (fx - cx).abs() <= s * 0.05
                        && ((fy > cy - r_in * 0.6 && fy < cy + r_in * 0.15)
                            || (fy - (cy + r_in * 0.45)).abs() <= s * 0.05)
                }
            };
            if ring || tail || glyph {
                plot(x, y);
            }
        }
    }
    px.iter().flat_map(|p| p.to_be_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_state_has_distinct_named_svg_and_pixmaps() {
        let mut seen = Vec::new();
        for icon in ALL_ICONS {
            let s = svg(icon);
            assert!(s.starts_with("<svg") && s.contains("viewBox=\"0 0 16 16\""));
            assert!(!s.contains("<script"));
            for size in PIXMAP_SIZES {
                let data = pixmap(icon, size);
                assert_eq!(data.len(), (size * size * 4) as usize);
                assert!(data.chunks(4).any(|p| p[0] == 0xFF), "{icon:?} is blank");
            }
            let p = pixmap(icon, 22);
            assert!(
                !seen.contains(&p),
                "{icon:?} pixmap duplicates another state"
            );
            seen.push(p);
        }
        assert_eq!(
            icon_name(&Brand::CURRENT, TrayIcon::NeedsYou),
            "agentchat-needs-you-symbolic"
        );
        assert_eq!(
            icon_name(&Brand::CURRENT, TrayIcon::Active),
            "agentchat-active-symbolic"
        );
        assert!(svg(TrayIcon::Active).contains("<circle cx=\"8\""));
    }

    #[test]
    fn installs_theme() {
        let dir = tempfile::tempdir().unwrap();
        install_icon_theme(&Brand::CURRENT, dir.path()).unwrap();
        assert!(dir.path().join("agentchat-idle-symbolic.svg").exists());
        assert!(dir.path().join("agentchat-active-symbolic.svg").exists());
        assert!(
            dir.path()
                .join("hicolor/scalable/status/agentchat-problem-symbolic.svg")
                .exists()
        );
    }
}
