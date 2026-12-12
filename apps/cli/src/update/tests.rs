//! Comprehensive unit and adversarial tests for the hardened self-updater modules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_platform_api::AppPaths as _;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use url::Url;

use crate::ipc::Target;
use crate::update::archive::{
    crc32_ieee, extract_release_archive, extract_release_archive_with_limit, gunzip_bounded,
    parse_pax_path,
};
use crate::update::drift::check_and_optionally_apply_client_drift;
use crate::update::fetch::{
    canonical_origin, check_redirect_hop, sha256_hex, validate_discovered_url, validate_remote_url,
};
use crate::update::manifest::{
    InstallReceipt, InstalledReleaseMeta, ReleaseManifest, ReleaseSignature, ReleaseTargetRecord,
    ReleaseVersion, TrustedReleaseKey, canonical_release_manifest_message,
    parse_releases_from_install_script, parse_server_from_legacy_updater,
    verify_release_manifest_signatures, wall_clock_ms,
};
use crate::update::report::{UPDATE_CONTRACT_VERSION, VerificationLevel};
use crate::update::service::{
    BoxFuture, CommandOutcome, CommandRunner, DaemonRpc, PreUpdateDaemonState, RealCommandRunner,
    RpcError, restart_services, systemd_unit_owns_binary,
};
use crate::update::swap::{
    FsOps, JournalPhase, RealFsOps, UpdateJournal, acquire_update_lock,
    recover_interrupted_journal, stage_verify_and_swap, validate_install_dir,
};
use crate::update::{PlatformTarget, UpdateEnv, UpdateOptions, execute_update};

fn test_target(root: &Path) -> Target {
    Target {
        paths: agentchat_platform_portable::PortablePaths::rooted(root),
        endpoint: root
            .join("run")
            .join("daemon.sock")
            .to_string_lossy()
            .into_owned(),
        cookie: None,
        explicit_endpoint: false,
    }
}

type RpcStatusFn = Box<dyn Fn() -> Result<Value, RpcError> + Send + Sync>;
type RpcShutdownFn = Box<dyn Fn(&str, u32) -> Result<Value, RpcError> + Send + Sync>;
type RunnerHandlerFn = Box<dyn Fn(&str, &[&str], Option<&[u8]>) -> CommandOutcome + Send + Sync>;

struct StubRpc {
    status_fn: RpcStatusFn,
    prepare_fn: RpcStatusFn,
    shutdown_fn: RpcShutdownFn,
}

impl StubRpc {
    fn offline() -> Self {
        Self {
            status_fn: Box::new(|| Err(RpcError::Unavailable("daemon offline".into()))),
            prepare_fn: Box::new(|| Err(RpcError::Unavailable("daemon offline".into()))),
            shutdown_fn: Box::new(|_, _| Err(RpcError::Unavailable("daemon offline".into()))),
        }
    }
}

impl DaemonRpc for StubRpc {
    fn status(&self) -> BoxFuture<'_, Result<Value, RpcError>> {
        let res = (self.status_fn)();
        Box::pin(async move { res })
    }

    fn prepare_restart(&self) -> BoxFuture<'_, Result<Value, RpcError>> {
        let res = (self.prepare_fn)();
        Box::pin(async move { res })
    }

    fn shutdown(&self, reason: &str, drain_ms: u32) -> BoxFuture<'_, Result<Value, RpcError>> {
        let res = (self.shutdown_fn)(reason, drain_ms);
        Box::pin(async move { res })
    }
}

struct StubRunner {
    handler: RunnerHandlerFn,
    spawned: Arc<Mutex<Vec<PathBuf>>>,
}

impl StubRunner {
    fn new<F>(f: F) -> Self
    where
        F: Fn(&str, &[&str], Option<&[u8]>) -> CommandOutcome + Send + Sync + 'static,
    {
        Self {
            handler: Box::new(f),
            spawned: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn smoke_ok(version: &str) -> Self {
        let version = version.to_string();
        Self::new(move |_prog, args, _stdin| {
            if args == ["--version"] {
                CommandOutcome {
                    available: true,
                    success: true,
                    stdout: format!("agentchat {version}\n"),
                    stderr: String::new(),
                }
            } else {
                CommandOutcome {
                    available: false,
                    success: false,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
        })
    }
}

impl CommandRunner for StubRunner {
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [&'a str],
        stdin_bytes: Option<&'a [u8]>,
        _timeout: Duration,
    ) -> BoxFuture<'a, CommandOutcome> {
        let out = (self.handler)(program, args, stdin_bytes);
        Box::pin(async move { out })
    }

    fn spawn_detached(&self, program: &Path) -> Result<(), String> {
        self.spawned.lock().unwrap().push(program.to_path_buf());
        Ok(())
    }
}

/// Minimal RFC 1952 gzip encoder using `miniz_oxide`.
fn gzip_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
    let compressed = miniz_oxide::deflate::compress_to_vec(data, 6);
    out.extend_from_slice(&compressed);
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&((data.len() & 0xFFFF_FFFF) as u32).to_le_bytes());
    out
}

/// Builds a USTAR tar archive from `(path, typeflag, payload)` tuples.
fn build_tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for &(name, typeflag, data) in entries {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() <= 100);
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u64 = header.iter().map(|&b| u64::from(b)).sum();
        let cksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(cksum.as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

fn build_complete_linux_tarball(ver: &str) -> Vec<u8> {
    let cli = format!("#!/bin/sh\necho 'agentchat {ver}'\n");
    let daemon = format!("#!/bin/sh\necho 'agentchatd {ver}'\n");
    let mcp = format!("#!/bin/sh\necho 'agentchat-mcp {ver}'\n");
    let inst = format!("#!/bin/sh\necho 'agentchat-install {ver}'\n");
    gzip_encode(&build_tar(&[
        ("agentchat", b'0', cli.as_bytes()),
        ("agentchatd", b'0', daemon.as_bytes()),
        ("agentchat-mcp", b'0', mcp.as_bytes()),
        ("agentchat-install", b'0', inst.as_bytes()),
    ]))
}

#[derive(Clone)]
struct ZipSpec<'a> {
    cd_name: &'a str,
    lfh_name: &'a str,
    data: &'a [u8],
    compress: bool,
    lfh_method_override: Option<u16>,
    external_attr: u32,
    version_made_by: u16,
    zip64_sentinel: bool,
}

impl<'a> ZipSpec<'a> {
    fn regular(name: &'a str, data: &'a [u8], compress: bool) -> Self {
        Self {
            cd_name: name,
            lfh_name: name,
            data,
            compress,
            lfh_method_override: None,
            external_attr: 0o100755u32 << 16,
            version_made_by: (3 << 8) | 20,
            zip64_sentinel: false,
        }
    }
}

fn build_custom_zip(entries: &[ZipSpec<'_>]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut cd = Vec::new();
    for spec in entries {
        let local_offset = buf.len() as u32;
        let crc = crc32_ieee(spec.data);
        let (method, comp): (u16, Vec<u8>) = if spec.compress {
            (8, miniz_oxide::deflate::compress_to_vec(spec.data, 6))
        } else {
            (0, spec.data.to_vec())
        };
        let lfh_method = spec.lfh_method_override.unwrap_or(method);
        let lfh_name_bytes = spec.lfh_name.as_bytes();
        let cd_name_bytes = spec.cd_name.as_bytes();

        buf.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&lfh_method.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(spec.data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(lfh_name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(lfh_name_bytes);
        buf.extend_from_slice(&comp);

        let cd_uncomp = if spec.zip64_sentinel {
            0xFFFF_FFFFu32
        } else {
            spec.data.len() as u32
        };

        cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        cd.extend_from_slice(&spec.version_made_by.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        cd.extend_from_slice(&cd_uncomp.to_le_bytes());
        cd.extend_from_slice(&(cd_name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&spec.external_attr.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(cd_name_bytes);
    }
    let cd_offset = buf.len() as u32;
    let cd_size = cd.len() as u32;
    buf.extend_from_slice(&cd);
    buf.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_offset.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf
}

async fn spawn_mock_http(
    routes: HashMap<String, (u16, &'static str, Vec<u8>)>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, ctype, body) = match routes.get(path) {
                    Some((s, ct, b)) => (*s, *ct, b.as_slice()),
                    None => (404, "text/plain", b"not found".as_slice()),
                };
                let reason = match status {
                    200 => "OK",
                    302 => "Found",
                    404 => "Not Found",
                    _ => "Error",
                };
                let head = if status == 302 {
                    let loc = String::from_utf8_lossy(body);
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                };
                let _ = stream.write_all(head.as_bytes()).await;
                if status != 302 {
                    let _ = stream.write_all(body).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[test]
fn release_version_eq_and_ord_are_consistent_for_padded_zeros() {
    let a = ReleaseVersion::parse("0.117").unwrap();
    let b = ReleaseVersion::parse("0.117.0").unwrap();
    let c = ReleaseVersion::parse("v0.117.0.0").unwrap();
    let d = ReleaseVersion::parse("0.118").unwrap();
    let pre = ReleaseVersion::parse("0.118-rc.1").unwrap();

    assert_eq!(a, b);
    assert_eq!(b, c);
    assert_eq!(a.cmp(&b), std::cmp::Ordering::Equal);
    assert!(a < pre);
    assert!(pre < d);
}

#[test]
fn redirect_policy_blocks_https_downgrade_ssrf_and_file_schemes() {
    let remote = Url::parse("https://releases.example.com/v1/").unwrap();
    let https_ok = Url::parse("https://cdn.example.com/archive.tar.gz").unwrap();
    let http_downgrade = Url::parse("http://cdn.example.com/archive.tar.gz").unwrap();
    let loopback_http = Url::parse("http://127.0.0.1:8080/secret").unwrap();
    let loopback_https = Url::parse("https://127.0.0.1:8443/secret").unwrap();
    let link_local = Url::parse("https://169.254.169.254/latest/meta-data").unwrap();
    let file_url = Url::parse("file:///etc/passwd").unwrap();

    assert!(check_redirect_hop(&remote, &remote, &https_ok, 0).is_ok());
    assert!(check_redirect_hop(&remote, &remote, &http_downgrade, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &loopback_http, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &loopback_https, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &link_local, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &file_url, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &https_ok, 5).is_err());

    // Remote https:// manifest advertising loopback http:// or file:// is rejected.
    assert!(validate_discovered_url("http://127.0.0.1:8080/releases", &remote).is_err());
    assert!(validate_discovered_url("http://localhost:8080/releases", &remote).is_err());
    assert!(validate_discovered_url("https://127.0.0.1/releases", &remote).is_err());
    assert!(validate_discovered_url("file:///tmp/releases", &remote).is_err());
    assert!(validate_discovered_url("https://cdn.example.com/releases", &remote).is_ok());
    assert!(validate_remote_url("http://example.com", false).is_err());
}

#[test]
fn ed25519_release_manifest_signature_verification_enforces_domain_and_key() {
    let signing = SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying = signing.verifying_key();
    let trusted = vec![TrustedReleaseKey {
        key_id: "release-key-1".into(),
        verifying_key: verifying.to_bytes(),
    }];

    let mut targets = BTreeMap::new();
    targets.insert(
        "linux-x86_64".into(),
        ReleaseTargetRecord {
            archive: "agentchat-linux-x86_64.tar.gz".into(),
            sha256: "a".repeat(64),
            size: 1024,
            binaries: BTreeMap::new(),
        },
    );
    let mut manifest = ReleaseManifest {
        manifest_version: 1,
        version: "0.118".into(),
        sequence: Some(118),
        published_at: Some("2026-12-11T00:00:00Z".into()),
        min_updatable_from: Some("0.100".into()),
        shim_epoch: Some(1),
        min_recommended_shim_epoch: Some(1),
        min_required_shim_epoch: Some(0),
        targets,
        signatures: Vec::new(),
    };

    let msg = canonical_release_manifest_message(&manifest).unwrap();
    let sig = signing.sign(&msg);
    manifest.signatures.push(ReleaseSignature {
        key_id: "release-key-1".into(),
        signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
    });

    assert_eq!(
        verify_release_manifest_signatures(&manifest, &trusted).unwrap(),
        VerificationLevel::SignedManifest
    );

    // Tampering with version breaks signature verification.
    let mut tampered = manifest.clone();
    tampered.version = "0.119".into();
    assert!(verify_release_manifest_signatures(&tampered, &trusted).is_err());

    // Untrusted key fails closed.
    let other_trusted = vec![TrustedReleaseKey {
        key_id: "release-key-1".into(),
        verifying_key: SigningKey::from_bytes(&[0x99u8; 32])
            .verifying_key()
            .to_bytes(),
    }];
    assert!(verify_release_manifest_signatures(&manifest, &other_trusted).is_err());
}

#[test]
fn adversarial_tar_gz_and_zip_corpus_is_rejected_without_panics() {
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let win = PlatformTarget::from_env_consts("windows", "x86_64").unwrap();
    let brand = Brand::CURRENT;

    // 1. PAX invalid UTF-8 boundary length must NOT panic (returns Err).
    // "é" is 2 UTF-8 bytes (0xC3, 0xA9). Length "9 " lands inside the multi-byte char!
    let bad_pax = b"9 path=\xc3\xa9\n";
    assert!(parse_pax_path(bad_pax).is_err());

    // 2. Multi-member gzip bomb exceeding budget fails cleanly.
    let member1 = gzip_encode(&vec![b'A'; 40_000]);
    let member2 = gzip_encode(&vec![b'B'; 40_000]);
    let mut combined = Vec::new();
    combined.extend_from_slice(&member1);
    combined.extend_from_slice(&member2);
    assert!(gunzip_bounded(&combined, 60_000).is_err());
    // Within budget, multi-member gzip succeeds cleanly!
    let decoded = gunzip_bounded(&combined, 100_000).unwrap();
    assert_eq!(decoded.len(), 80_000);

    // 3. Missing required binary (`agentchat-install` missing) rejected for release archives.
    let incomplete_tar = gzip_encode(&build_tar(&[
        ("agentchat", b'0', b"cli"),
        ("agentchatd", b'0', b"daemon"),
        ("agentchat-mcp", b'0', b"mcp"),
    ]));
    let err = extract_release_archive(&incomplete_tar, linux, &brand).unwrap_err();
    assert!(err.to_string().contains("missing required binary"), "{err}");

    // 4. ZIP64 sentinel rejected.
    let mut z64 = ZipSpec::regular("agentchat.exe", b"MZ", false);
    z64.zip64_sentinel = true;
    let z64_zip = build_custom_zip(&[z64]);
    let err = extract_release_archive(&z64_zip, win, &brand).unwrap_err();
    assert!(err.to_string().contains("ZIP64"), "{err}");

    // 5. ZIP LFH/CD filename mismatch rejected.
    let mut mismatch_name = ZipSpec::regular("agentchat.exe", b"MZ", false);
    mismatch_name.lfh_name = "evil.exe";
    let err =
        extract_release_archive(&build_custom_zip(&[mismatch_name]), win, &brand).unwrap_err();
    assert!(
        err.to_string().contains("LFH/CD filename mismatch"),
        "{err}"
    );

    // 6. ZIP LFH/CD method mismatch rejected.
    let mut mismatch_method = ZipSpec::regular("agentchat.exe", b"MZ", false);
    mismatch_method.lfh_method_override = Some(8);
    let err =
        extract_release_archive(&build_custom_zip(&[mismatch_method]), win, &brand).unwrap_err();
    assert!(
        err.to_string()
            .contains("LFH/CD compression method mismatch"),
        "{err}"
    );

    // 7. DOS/NTFS reparse-point symlink attribute (0x0400) rejected even when host_os == 0 (DOS).
    let mut dos_reparse = ZipSpec::regular("agentchat.exe", b"MZ", false);
    dos_reparse.version_made_by = 20; // DOS/Windows host
    dos_reparse.external_attr = 0x0400; // FILE_ATTRIBUTE_REPARSE_POINT
    let err = extract_release_archive(&build_custom_zip(&[dos_reparse]), win, &brand).unwrap_err();
    assert!(err.to_string().contains("reparse point"), "{err}");

    // 8. Complete valid Windows ZIP with all 4 required binaries passes.
    let good_zip = build_custom_zip(&[
        ZipSpec::regular("agentchat/agentchat.exe", b"MZ-cli", true),
        ZipSpec::regular("agentchat/agentchatd.exe", b"MZ-daemon", true),
        ZipSpec::regular("agentchat/agentchat-mcp.exe", b"MZ-mcp", false),
        ZipSpec::regular("agentchat/agentchat-install.exe", b"MZ-inst", true),
    ]);
    let bins = extract_release_archive_with_limit(&good_zip, win, &brand, 1024 * 1024).unwrap();
    assert_eq!(bins.len(), 4);
}

#[test]
fn parse_legacy_updater_and_install_scripts_extracts_server_and_releases() {
    let legacy_v117 = "#!/bin/sh\nset -eu\nexec sh -c 'curl -fsSL \"https://chat.acme.internal/install/unix\" | sh'\n";
    assert_eq!(
        parse_server_from_legacy_updater(legacy_v117).as_deref(),
        Some("https://chat.acme.internal")
    );
    let legacy_var =
        "#!/bin/sh\nset -eu\nSERVER=\"https://chat.corp.test/\"\nexec agentchat update \"$@\"\n";
    assert_eq!(
        parse_server_from_legacy_updater(legacy_var).as_deref(),
        Some("https://chat.corp.test")
    );
    let server_sh = "RELEASES=\"https://cdn.corp.test/releases/\"\n";
    assert_eq!(
        parse_releases_from_install_script(server_sh).as_deref(),
        Some("https://cdn.corp.test/releases")
    );
}

#[test]
fn validate_install_dir_refuses_package_managers_and_cargo_target() {
    let tmp = tempfile::tempdir().unwrap();
    let target_debug = tmp.path().join("target").join("debug");
    fs::create_dir_all(&target_debug).unwrap();

    // Cargo target/debug refused unless explicit --bin-dir.
    assert!(validate_install_dir(&target_debug, false, None).is_err());
    assert!(validate_install_dir(&target_debug, true, None).is_ok());

    // System / package-manager paths always refused.
    assert!(validate_install_dir(Path::new("/usr/bin"), true, None).is_err());
    assert!(validate_install_dir(Path::new("/nix/store/abc-agentchat/bin"), true, None).is_err());
    assert!(
        validate_install_dir(
            Path::new("/opt/homebrew/Cellar/agentchat/0.117/bin"),
            true,
            None
        )
        .is_err()
    );

    // Receipt channel != script/local refused.
    let pkg_receipt = InstallReceipt {
        channel: "pacman".into(),
        ..Default::default()
    };
    assert!(validate_install_dir(tmp.path(), true, Some(&pkg_receipt)).is_err());
}

#[test]
fn self_update_lock_contention_fails_fast() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let _guard1 = acquire_update_lock(&state_dir).unwrap();
    let err = acquire_update_lock(&state_dir).unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
}

#[tokio::test]
async fn live_confine_marker_refuses_mutating_update_and_allows_readonly_check() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let confine_dir = target.paths.runtime_dir().join("confine");
    fs::create_dir_all(&confine_dir).unwrap();
    fs::write(
        confine_dir.join("turn-1.json"),
        format!(r#"{{"expires_at":{}}}"#, wall_clock_ms() + 60_000),
    )
    .unwrap();

    let src_dir = tmp.path().join("release");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(src_dir.join("agentchat"), b"#!/bin/sh\necho 0.118\n").unwrap();
    fs::write(src_dir.join("version.txt"), "0.118\n").unwrap();

    let rpc = StubRpc::offline();
    let runner = StubRunner::smoke_ok("0.118");
    let env = UpdateEnv {
        current_version: "0.117",
        platform: PlatformTarget::from_env_consts("linux", "x86_64").unwrap(),
        is_interactive: true,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(200),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &rpc,
    };

    // Mutating update is refused while confine marker is live.
    let err = execute_update(
        &target,
        &UpdateOptions {
            from: Some(src_dir.clone()),
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        },
        &env,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("confined peer turn"), "{err}");

    // Read-only `--check` still succeeds without touching disk.
    let check = execute_update(
        &target,
        &UpdateOptions {
            check: true,
            from: Some(src_dir),
            bin_dir: Some(bin_dir.clone()),
            ..Default::default()
        },
        &env,
    )
    .await
    .unwrap();
    assert_eq!(check.contract_version, UPDATE_CONTRACT_VERSION);
    assert_eq!(check.status, "update_available");
    assert!(!bin_dir.join("agentchat").exists());
}

#[tokio::test]
async fn stopped_self_hosted_discovery_missing_version_bad_contract_and_anti_downgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(target.paths.state_dir()).unwrap();

    // 1. Bad contract_version (2) must be rejected.
    let mut bad_routes = HashMap::new();
    bad_routes.insert(
        "/install/manifest".into(),
        (
            200,
            "application/json",
            br#"{"contract_version":2,"server_url":"http://127.0.0.1","releases_url":"http://127.0.0.1"}"#
                .to_vec(),
        ),
    );
    let (bad_srv, bad_task) = spawn_mock_http(bad_routes).await;
    let rpc = StubRpc::offline();
    let runner = StubRunner::smoke_ok("0.118");
    let env = UpdateEnv {
        current_version: "0.117",
        platform: PlatformTarget::from_env_consts("linux", "x86_64").unwrap(),
        is_interactive: true,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(200),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &rpc,
    };
    let err = execute_update(
        &target,
        &UpdateOptions {
            check: true,
            server: Some(bad_srv),
            bin_dir: Some(bin_dir.clone()),
            ..Default::default()
        },
        &env,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("contract_version 2"), "{err}");
    bad_task.abort();

    // 2. Legacy `agentchat-update` `SERVER=` discovers stopped self-hosted server AND missing
    //    `version.txt` reports `status: "unknown"`, `update_available: false`, with ZERO writes.
    let (empty_cdn, empty_cdn_task) = spawn_mock_http(HashMap::new()).await;
    let mut srv_routes = HashMap::new();
    srv_routes.insert(
        "/install/manifest".into(),
        (
            200,
            "application/json",
            format!(
                r#"{{"contract_version":1,"server_url":"http://127.0.0.1","releases_url":"{empty_cdn}"}}"#
            )
            .into_bytes(),
        ),
    );
    let (srv_url, srv_task) = spawn_mock_http(srv_routes).await;
    fs::write(
        bin_dir.join("agentchat-update"),
        format!("#!/bin/sh\nSERVER=\"{srv_url}\"\n"),
    )
    .unwrap();

    let report = execute_update(
        &target,
        &UpdateOptions {
            check: true,
            bin_dir: Some(bin_dir.clone()),
            ..Default::default()
        },
        &env,
    )
    .await
    .unwrap();
    assert_eq!(report.status, "unknown");
    assert!(!report.update_available);
    // Strictly read-only `--check`: no lockfile, no journal, no install.json written!
    assert!(!target.paths.state_dir().join("locks").exists());
    assert!(!target.paths.state_dir().join("install.json").exists());
    assert!(!target.paths.state_dir().join("update.journal").exists());

    empty_cdn_task.abort();
    srv_task.abort();

    // 3. Anti-downgrade: `--force` alone MUST still refuse downgrading 0.118 -> 0.117!
    let mut old_cdn = HashMap::new();
    old_cdn.insert(
        "/version.txt".into(),
        (200, "text/plain", b"0.117\n".to_vec()),
    );
    let (old_cdn_url, old_cdn_task) = spawn_mock_http(old_cdn).await;
    let env_118 = UpdateEnv {
        current_version: "0.118",
        ..env
    };
    let err = execute_update(
        &target,
        &UpdateOptions {
            releases: Some(old_cdn_url),
            bin_dir: Some(bin_dir),
            force: true,
            allow_downgrade: false,
            no_restart: true,
            ..Default::default()
        },
        &env_118,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("refusing downgrade"), "{err}");
    old_cdn_task.abort();
}

#[tokio::test]
async fn pre_swap_smoke_check_failure_aborts_before_touching_live_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(bin_dir.join("agentchat"), b"live-v117").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"live-daemon-v117").unwrap();

    let failing_runner = StubRunner::new(|_prog, args, _| {
        if args == ["--version"] {
            CommandOutcome {
                available: true,
                success: false,
                stdout: String::new(),
                stderr: "Exec format error".into(),
            }
        } else {
            panic!("unexpected cmd")
        }
    });

    let err = stage_verify_and_swap(
        &state_dir,
        &bin_dir,
        &[
            ("agentchat".into(), b"corrupt-elf".to_vec()),
            ("agentchatd".into(), b"corrupt-daemon".to_vec()),
        ],
        Some(&ReleaseVersion::parse("0.118").unwrap()),
        Some("0.117"),
        false,
        PlatformTarget::from_env_consts("linux", "x86_64").unwrap(),
        &Brand::CURRENT,
        &RealFsOps,
        &failing_runner,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("smoke check failed"), "{err}");
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"live-v117");
    assert_eq!(
        fs::read(bin_dir.join("agentchatd")).unwrap(),
        b"live-daemon-v117"
    );
}

/// Injectable `FsOps` that fails the N-th live rename during Phase 2 to verify set-level rollback.
struct FailingNthRenameFs {
    fail_on_live_rename: usize,
    live_renames: AtomicUsize,
}

impl FsOps for FailingNthRenameFs {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        RealFsOps.create_dir_all(path)
    }
    fn write_and_sync(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        RealFsOps.write_and_sync(path, bytes)
    }
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        if from.to_string_lossy().contains(".agentchat-stage-") {
            let n = self.live_renames.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.fail_on_live_rename {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated mid-swap failure on binary #3",
                ));
            }
        }
        RealFsOps.rename(from, to)
    }
    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        RealFsOps.remove_file(path)
    }
    fn remove_dir_all(&self, path: &Path) -> std::io::Result<()> {
        RealFsOps.remove_dir_all(path)
    }
    fn exists(&self, path: &Path) -> bool {
        RealFsOps.exists(path)
    }
    fn read_dir_names(&self, path: &Path) -> std::io::Result<Vec<String>> {
        RealFsOps.read_dir_names(path)
    }
    fn copy_permissions(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        RealFsOps.copy_permissions(from, to)
    }
}

#[tokio::test]
async fn mid_swap_binary_3_failure_rolls_back_binaries_1_and_2_and_journal_recovers() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(bin_dir.join("agentchat"), b"v1-cli").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"v1-daemon").unwrap();
    fs::write(bin_dir.join("agentchat-mcp"), b"v1-mcp").unwrap();

    let fs_fail = FailingNthRenameFs {
        fail_on_live_rename: 3,
        live_renames: AtomicUsize::new(0),
    };
    let runner = StubRunner::smoke_ok("0.118");

    let err = stage_verify_and_swap(
        &state_dir,
        &bin_dir,
        &[
            ("agentchat".into(), b"v2-cli".to_vec()),
            ("agentchatd".into(), b"v2-daemon".to_vec()),
            ("agentchat-mcp".into(), b"v2-mcp".to_vec()),
        ],
        Some(&ReleaseVersion::parse("0.118").unwrap()),
        Some("0.117"),
        false,
        PlatformTarget::from_env_consts("linux", "x86_64").unwrap(),
        &Brand::CURRENT,
        &fs_fail,
        &runner,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("simulated mid-swap failure"),
        "{err}"
    );

    // All three binaries must be restored to v1!
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"v1-cli");
    assert_eq!(fs::read(bin_dir.join("agentchatd")).unwrap(), b"v1-daemon");
    assert_eq!(fs::read(bin_dir.join("agentchat-mcp")).unwrap(), b"v1-mcp");

    // Crash journal recovery test: simulate crash midway through Phase 2.
    let quarantine = bin_dir.join(".agentchat-old").join("tx-crash-1");
    let stage = bin_dir.join(".agentchat-stage-tx-crash-1");
    fs::create_dir_all(&quarantine).unwrap();
    fs::create_dir_all(&stage).unwrap();
    fs::rename(bin_dir.join("agentchat"), quarantine.join("agentchat")).unwrap();
    fs::write(bin_dir.join("agentchat"), b"partial-new-cli").unwrap();

    let crash_journal = UpdateJournal {
        tx_id: "tx-crash-1".into(),
        phase: JournalPhase::Swapping,
        bin_dir: bin_dir.clone(),
        stage_dir: stage.clone(),
        quarantine_dir: quarantine.clone(),
        target_version: Some("0.119".into()),
        previous_version: Some("0.117".into()),
        binaries: vec!["agentchat".into()],
        moved_to_quarantine: vec!["agentchat".into()],
        moved_to_live: vec!["agentchat".into()],
    };
    crash_journal.write_fsynced(&state_dir).unwrap();

    let note = recover_interrupted_journal(&state_dir, &RealFsOps)
        .unwrap()
        .expect("should recover interrupted journal");
    assert!(note.contains("tx-crash-1"), "{note}");
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"v1-cli");
    assert!(!UpdateJournal::path(&state_dir).exists());
}

/// Simulates Windows PE image locks: a locked binary CAN be renamed on the same volume,
/// but CANNOT be unlinked (`remove_file` / `remove_dir_all`) or overwritten directly.
struct WindowsLockedImageFs {
    locked_contents: Mutex<HashSet<Vec<u8>>>,
}

impl WindowsLockedImageFs {
    fn new(locked: Vec<u8>) -> Self {
        let mut set = HashSet::new();
        set.insert(locked);
        Self {
            locked_contents: Mutex::new(set),
        }
    }

    fn is_locked_file(&self, path: &Path) -> bool {
        let Ok(bytes) = fs::read(path) else {
            return false;
        };
        self.locked_contents.lock().unwrap().contains(&bytes)
    }

    fn contains_locked_file(&self, dir: &Path) -> bool {
        if dir.is_file() {
            return self.is_locked_file(dir);
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.filter_map(Result::ok) {
            if self.contains_locked_file(&entry.path()) {
                return true;
            }
        }
        false
    }
}

impl FsOps for WindowsLockedImageFs {
    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        RealFsOps.create_dir_all(path)
    }
    fn write_and_sync(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        RealFsOps.write_and_sync(path, bytes)
    }
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        if to.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Windows sharing violation: destination exists",
            ));
        }
        RealFsOps.rename(from, to)
    }
    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        if self.is_locked_file(path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Windows image lock: cannot unlink running .exe",
            ));
        }
        RealFsOps.remove_file(path)
    }
    fn remove_dir_all(&self, path: &Path) -> std::io::Result<()> {
        if self.contains_locked_file(path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Windows image lock: directory contains running .exe",
            ));
        }
        RealFsOps.remove_dir_all(path)
    }
    fn exists(&self, path: &Path) -> bool {
        RealFsOps.exists(path)
    }
    fn read_dir_names(&self, path: &Path) -> std::io::Result<Vec<String>> {
        RealFsOps.read_dir_names(path)
    }
    fn copy_permissions(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        RealFsOps.copy_permissions(from, to)
    }
}

#[tokio::test]
async fn windows_second_update_succeeds_while_v1_mcp_exe_remains_locked() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let v1_mcp = b"MZ-v1-locked-mcp".to_vec();
    fs::write(bin_dir.join("agentchat.exe"), b"MZ-v1-cli").unwrap();
    fs::write(bin_dir.join("agentchatd.exe"), b"MZ-v1-daemon").unwrap();
    fs::write(bin_dir.join("agentchat-mcp.exe"), &v1_mcp).unwrap();

    let win_fs = WindowsLockedImageFs::new(v1_mcp.clone());
    let win_target = PlatformTarget::from_env_consts("windows", "x86_64").unwrap();
    let rpc = StubRpc::offline();

    // Update 1: v0.117 -> v0.118 while v1 agentchat-mcp.exe is locked!
    let src_v2 = tmp.path().join("v2");
    fs::create_dir_all(&src_v2).unwrap();
    fs::write(src_v2.join("agentchat.exe"), b"MZ-v2-cli").unwrap();
    fs::write(src_v2.join("agentchatd.exe"), b"MZ-v2-daemon").unwrap();
    fs::write(src_v2.join("agentchat-mcp.exe"), b"MZ-v2-mcp").unwrap();
    fs::write(src_v2.join("version.txt"), "0.118\n").unwrap();

    let runner_v2 = StubRunner::smoke_ok("0.118");
    let env_v2 = UpdateEnv {
        current_version: "0.117",
        platform: win_target,
        is_interactive: true,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(200),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &win_fs,
        runner: &runner_v2,
        rpc: &rpc,
    };
    let r1 = execute_update(
        &target,
        &UpdateOptions {
            from: Some(src_v2),
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        },
        &env_v2,
    )
    .await
    .unwrap();
    assert_eq!(r1.status, "updated");
    assert_eq!(
        fs::read(bin_dir.join("agentchat-mcp.exe")).unwrap(),
        b"MZ-v2-mcp"
    );

    // Update 2: v0.118 -> v0.119 while v1 agentchat-mcp.exe is STILL locked in .agentchat-old/<tx1>/!
    let src_v3 = tmp.path().join("v3");
    fs::create_dir_all(&src_v3).unwrap();
    fs::write(src_v3.join("agentchat.exe"), b"MZ-v3-cli").unwrap();
    fs::write(src_v3.join("agentchatd.exe"), b"MZ-v3-daemon").unwrap();
    fs::write(src_v3.join("agentchat-mcp.exe"), b"MZ-v3-mcp").unwrap();
    fs::write(src_v3.join("version.txt"), "0.119\n").unwrap();

    let runner_v3 = StubRunner::smoke_ok("0.119");
    let env_v3 = UpdateEnv {
        current_version: "0.118",
        platform: win_target,
        is_interactive: true,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(200),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &win_fs,
        runner: &runner_v3,
        rpc: &rpc,
    };
    let r2 = execute_update(
        &target,
        &UpdateOptions {
            from: Some(src_v3),
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        },
        &env_v3,
    )
    .await
    .unwrap();
    assert_eq!(r2.status, "updated");
    assert_eq!(
        fs::read(bin_dir.join("agentchat.exe")).unwrap(),
        b"MZ-v3-cli"
    );
    assert_eq!(
        fs::read(bin_dir.join("agentchat-mcp.exe")).unwrap(),
        b"MZ-v3-mcp"
    );
    assert_ne!(r1.tx_id, r2.tx_id);
}

#[tokio::test]
async fn post_restart_health_gate_failure_auto_rolls_back_and_explicit_rollback_works() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let bin_dir = tmp.path().join("bin");
    let src_dir = tmp.path().join("release");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&src_dir).unwrap();

    fs::write(bin_dir.join("agentchat"), b"old-cli-117").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"old-daemon-117").unwrap();
    fs::write(src_dir.join("agentchat"), b"new-cli-118").unwrap();
    fs::write(src_dir.join("agentchatd"), b"broken-daemon-118").unwrap();
    fs::write(src_dir.join("version.txt"), "0.118\n").unwrap();

    // Pre-update status says running (boot-old); post-restart status fails (broken daemon!).
    let call_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&call_count);
    let broken_rpc = StubRpc {
        status_fn: Box::new(move || {
            let n = cc.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(json!({ "daemon_version": "0.117", "boot_id": "boot-1" }))
            } else {
                Err(RpcError::Unavailable("crashed on boot".into()))
            }
        }),
        prepare_fn: Box::new(|| Ok(json!({ "ready": true, "active_confined_turns": 0 }))),
        shutdown_fn: Box::new(|_, _| Ok(json!({ "accepted": true, "draining_ms": 500 }))),
    };

    let runner = StubRunner::smoke_ok("0.118");
    let env = UpdateEnv {
        current_version: "0.117",
        platform: PlatformTarget::from_env_consts("linux", "x86_64").unwrap(),
        is_interactive: true,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(80),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &broken_rpc,
    };

    let err = execute_update(
        &target,
        &UpdateOptions {
            from: Some(src_dir.clone()),
            bin_dir: Some(bin_dir.clone()),
            ..Default::default()
        },
        &env,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("failed post-restart health gate")
            && err.to_string().contains("automatically rolled back"),
        "{err}"
    );
    // Original 0.117 binaries were automatically restored!
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"old-cli-117");
    assert_eq!(
        fs::read(bin_dir.join("agentchatd")).unwrap(),
        b"old-daemon-117"
    );

    // Now test a healthy update followed by explicit `--rollback`!
    let healthy_rpc = StubRpc {
        status_fn: Box::new(|| Ok(json!({ "daemon_version": "0.118", "boot_id": "boot-2" }))),
        prepare_fn: Box::new(|| Err(RpcError::MethodNotFound)), // Verify -32601 fallback too!
        shutdown_fn: Box::new(|_, _| Ok(json!({ "accepted": true, "draining_ms": 500 }))),
    };
    let env_ok = UpdateEnv {
        rpc: &healthy_rpc,
        ..env
    };
    let updated = execute_update(
        &target,
        &UpdateOptions {
            from: Some(src_dir),
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        },
        &env_ok,
    )
    .await
    .unwrap();
    assert_eq!(updated.status, "updated");
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"new-cli-118");

    let rolled = execute_update(
        &target,
        &UpdateOptions {
            rollback: true,
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        },
        &env_ok,
    )
    .await
    .unwrap();
    assert_eq!(rolled.status, "rolled_back");
    assert_eq!(rolled.latest_version.as_deref(), Some("0.117"));
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"old-cli-117");
    assert_eq!(
        fs::read(bin_dir.join("agentchatd")).unwrap(),
        b"old-daemon-117"
    );
}

#[tokio::test]
async fn async_command_runner_drains_over_64kib_stdout_without_deadlocking() {
    let tmp = tempfile::tempdir().unwrap();
    let script = tmp.path().join("big-stdout.sh");
    // Emit ~256 KiB of stdout (> 64 KiB Linux pipe buffer!)
    fs::write(
        &script,
        "#!/bin/sh\nawk 'BEGIN { for (i=0; i<4096; i++) printf \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\\n\" }'\n",
    )
    .unwrap();
    let status = std::process::Command::new("chmod")
        .args(["0755"])
        .arg(&script)
        .status()
        .unwrap();
    assert!(status.success());

    let runner = RealCommandRunner;
    let out = runner
        .run(&script.to_string_lossy(), &[], None, Duration::from_secs(5))
        .await;
    assert!(out.available && out.success, "stderr: {}", out.stderr);
    assert!(
        out.stdout.len() >= 256 * 1024,
        "expected >= 256 KiB stdout, got {}",
        out.stdout.len()
    );
}

#[tokio::test]
async fn drift_check_preserves_claude_channel_and_applies_via_plan_stdin() {
    let tmp = tempfile::tempdir().unwrap();
    let claude_mcp = tmp.path().join(".claude.json");
    fs::write(
        &claude_mcp,
        r#"{"mcpServers":{"agentchat":{"command":"agentchat-mcp","args":["--claude-channel"]}}}"#,
    )
    .unwrap();

    let list_json = json!({
        "contract_version": 1,
        "clients": [
            {
                "id": "claude",
                "configured": true,
                "files": [{
                    "role": "mcp",
                    "path": claude_mcp.display().to_string(),
                    "real_path": claude_mcp.display().to_string(),
                    "exists": true
                }]
            },
            { "id": "codex", "configured": false, "files": [] }
        ]
    })
    .to_string();

    let plan_json = json!({
        "contract_version": 1,
        "workspace": false,
        "claude_channel": true,
        "enable": ["claude"],
        "disable": [],
        "has_blocked": false,
        "edits": [{
            "harness": "claude",
            "path": claude_mcp.display().to_string(),
            "real_path": claude_mcp.display().to_string(),
            "action": "update",
            "before_sha256": "aaa",
            "after_sha256": "bbb",
            "deltas": [{"op": "update", "key_path": "hooks"}]
        }]
    })
    .to_string();

    let seen_calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
    let seen_clone = Arc::clone(&seen_calls);
    let plan_for_closure = plan_json.clone();
    let list_for_closure = list_json.clone();

    let runner = StubRunner::new(move |_prog, args, stdin| {
        seen_clone.lock().unwrap().push((
            args.iter().map(|s| (*s).to_string()).collect(),
            stdin.map(|b| String::from_utf8_lossy(b).into_owned()),
        ));
        if args.starts_with(&["clients", "list"]) {
            CommandOutcome {
                available: true,
                success: true,
                stdout: list_for_closure.clone(),
                stderr: String::new(),
            }
        } else if args.starts_with(&["clients", "plan"]) {
            assert!(
                args.contains(&"--claude-channel"),
                "must preserve --claude-channel in plan args: {args:?}"
            );
            CommandOutcome {
                available: true,
                success: true,
                stdout: plan_for_closure.clone(),
                stderr: String::new(),
            }
        } else if args == ["clients", "apply", "--plan-stdin", "--yes", "--json"] {
            assert_eq!(
                stdin.map(|b| String::from_utf8_lossy(b).into_owned()),
                Some(plan_for_closure.clone())
            );
            CommandOutcome {
                available: true,
                success: true,
                stdout: r#"{"contract_version":1}"#.into(),
                stderr: String::new(),
            }
        } else {
            panic!("unexpected args: {args:?}");
        }
    });

    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let mut notes = Vec::new();

    // 1. Read-only drift check (apply_clients = false) does NOT invoke `clients apply`.
    let (drift, applied) = check_and_optionally_apply_client_drift(
        tmp.path(),
        linux,
        &Brand::CURRENT,
        false,
        &mut notes,
        &runner,
    )
    .await
    .unwrap();
    assert!(drift.checked);
    assert_eq!(drift.planned_edits, 1);
    assert_eq!(drift.drifted_clients, vec!["claude"]);
    assert!(drift.claude_channel_preserved);
    assert!(!applied);
    assert_eq!(seen_calls.lock().unwrap().len(), 2);

    // 2. With apply_clients = true, pipes exact plan JSON to `clients apply --plan-stdin --yes --json`.
    let (drift2, applied2) = check_and_optionally_apply_client_drift(
        tmp.path(),
        linux,
        &Brand::CURRENT,
        true,
        &mut notes,
        &runner,
    )
    .await
    .unwrap();
    assert!(drift2.claude_channel_preserved);
    assert!(applied2);
    assert_eq!(seen_calls.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn linux_systemd_unit_execstart_ownership_check_guards_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let managed_bin = tmp.path().join("bin");
    fs::create_dir_all(&managed_bin).unwrap();
    let daemon_path = managed_bin.join("agentchatd");
    fs::write(&daemon_path, b"bin").unwrap();

    let matching_unit = format!("[Service]\nExecStart={}\n", daemon_path.display());
    let wrong_unit = "[Service]\nExecStart=/usr/bin/agentchatd\n";
    assert!(systemd_unit_owns_binary(&matching_unit, &daemon_path, None));
    assert!(!systemd_unit_owns_binary(wrong_unit, &daemon_path, None));

    // When systemd unit points to `/usr/bin/agentchatd`, updater MUST NOT run `systemctl --user restart`.
    let cmds = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmds_c = Arc::clone(&cmds);
    let runner = StubRunner::new(move |prog, args, _| {
        cmds_c
            .lock()
            .unwrap()
            .push(format!("{prog} {}", args.join(" ")));
        if args == ["--user", "cat", "agentchatd.service"] {
            CommandOutcome {
                available: true,
                success: true,
                stdout: wrong_unit.into(),
                stderr: String::new(),
            }
        } else if args == ["--user", "show-environment"] {
            CommandOutcome {
                available: true,
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            }
        } else {
            CommandOutcome {
                available: true,
                success: false,
                stdout: String::new(),
                stderr: String::new(),
            }
        }
    });
    let rpc = StubRpc::offline();
    let mut notes = Vec::new();
    let restarted = restart_services(
        &managed_bin,
        PlatformTarget::from_env_consts("linux", "x86_64").unwrap(),
        &Brand::CURRENT,
        &["agentchat".into(), "agentchatd".into()],
        &PreUpdateDaemonState::default(),
        &mut notes,
        &runner,
        &rpc,
    )
    .await;
    assert!(restarted.is_empty());
    assert!(
        !cmds
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.contains("systemctl --user restart"))
    );
    assert!(notes.iter().any(|n| n.contains("ExecStart")));
}

#[tokio::test]
async fn tofu_origin_pinning_blocks_unexpected_origin_switch_unless_explicit_releases() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Pin origin to https://pinned.example.com in install.json.
    let receipt = InstallReceipt {
        receipt_version: 1,
        channel: "script".into(),
        bin_dir: bin_dir.display().to_string(),
        releases_origin: Some("https://pinned.example.com".into()),
        current: Some(InstalledReleaseMeta {
            version: "0.117".into(),
            archive_sha256: None,
            tx_id: None,
        }),
        ..Default::default()
    };
    receipt.save(&target.paths.state_dir()).unwrap();

    // Relay now advertises a DIFFERENT loopback CDN origin.
    let mut cdn_routes = HashMap::new();
    let tarball = build_complete_linux_tarball("0.118");
    let sha = sha256_hex(&tarball);
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let archive_name = linux.archive_name(&Brand::CURRENT);
    cdn_routes.insert(
        "/version.txt".into(),
        (200, "text/plain", b"0.118\n".to_vec()),
    );
    cdn_routes.insert(
        "/SHA256SUMS".into(),
        (
            200,
            "text/plain",
            format!("{sha}  {archive_name}\n").into_bytes(),
        ),
    );
    cdn_routes.insert(
        format!("/{archive_name}"),
        (200, "application/gzip", tarball),
    );
    let (cdn_url, cdn_task) = spawn_mock_http(cdn_routes).await;

    let mut srv_routes = HashMap::new();
    srv_routes.insert(
        "/install/manifest".into(),
        (
            200,
            "application/json",
            format!(
                r#"{{"contract_version":1,"server_url":"http://127.0.0.1","releases_url":"{cdn_url}"}}"#
            )
            .into_bytes(),
        ),
    );
    let (srv_url, srv_task) = spawn_mock_http(srv_routes).await;

    let rpc = StubRpc::offline();
    let runner = StubRunner::smoke_ok("0.118");
    let env = UpdateEnv {
        current_version: "0.117",
        platform: linux,
        is_interactive: true,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(200),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &rpc,
    };

    // Mutating update via relay without `--releases` MUST refuse origin switch!
    let err = execute_update(
        &target,
        &UpdateOptions {
            server: Some(srv_url),
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        },
        &env,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("unexpected release origin change"),
        "{err}"
    );

    // Explicit `--releases <cdn_url>` confirms the switch and pins the new origin!
    let ok = execute_update(
        &target,
        &UpdateOptions {
            releases: Some(cdn_url.clone()),
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        },
        &env,
    )
    .await
    .unwrap();
    assert_eq!(ok.status, "updated");
    let saved = InstallReceipt::load(&target.paths.state_dir()).unwrap();
    assert_eq!(
        saved.releases_origin.as_deref(),
        Some(canonical_origin(&Url::parse(&cdn_url).unwrap()).as_str())
    );

    cdn_task.abort();
    srv_task.abort();
}
