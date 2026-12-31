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
use crate::update::drift::resolve_client_drift;
use crate::update::fetch::{
    canonical_origin, check_redirect_hop, join_same_origin_release_url, sha256_hex,
    validate_archive_filename, validate_discovered_url, validate_remote_url,
};
use crate::update::manifest::{
    InstallReceipt, InstalledReleaseMeta, PreviousInstallMeta, ReleaseManifest, ReleaseSignature,
    ReleaseTargetRecord, ReleaseVersion, TrustedReleaseKey, canonical_release_manifest_message,
    lookup_sha256sum, parse_releases_from_install_script, parse_server_from_legacy_updater,
    verify_release_manifest_signatures, verify_release_manifest_signatures_raw, wall_clock_ms,
};
use crate::update::progress::UpdateProgress;
use crate::update::report::{UPDATE_CONTRACT_VERSION, VerificationLevel};
use crate::update::service::{
    BoxFuture, CommandOutcome, CommandRunner, DaemonRestartOutcome, DaemonRpc,
    PreUpdateDaemonState, RealCommandRunner, RpcError, ServiceRestartResult,
    effective_systemd_exec_starts, launchd_print_owns_binary, restart_services,
    restart_unmanaged_daemon_with_grace, systemd_unit_owns_binary,
};
use crate::update::swap::{
    FsOps, JournalKind, JournalPhase, RealFsOps, UpdateJournal, acquire_update_lock,
    apply_explicit_rollback, gc_old_quarantines, parse_smoke_version, recover_interrupted_journal,
    rollback_journaled_binaries, stage_verify_and_swap, validate_install_dir,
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
        Self::new(move |prog, args, _stdin| {
            if args == ["--version"] {
                let stem = Path::new(prog)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("agentchat");
                CommandOutcome {
                    available: true,
                    success: true,
                    stdout: format!("{stem} {version}\n"),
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
    let same_origin_https =
        Url::parse("https://releases.example.com/assets/archive.tar.gz").unwrap();
    let cross_origin_https = Url::parse("https://cdn.example.com/archive.tar.gz").unwrap();
    let github_origin =
        Url::parse("https://github.com/org/agent-chat/releases/download/v0.121/a.tar.gz").unwrap();
    let github_cdn = Url::parse(
        "https://objects.githubusercontent.com/github-production-release-asset/a.tar.gz",
    )
    .unwrap();
    let http_downgrade = Url::parse("http://releases.example.com/archive.tar.gz").unwrap();
    let loopback_http = Url::parse("http://127.0.0.1:8080/secret").unwrap();
    let loopback_https = Url::parse("https://127.0.0.1:8443/secret").unwrap();
    let link_local = Url::parse("https://169.254.169.254/latest/meta-data").unwrap();
    let file_url = Url::parse("file:///etc/passwd").unwrap();

    assert!(check_redirect_hop(&remote, &remote, &same_origin_https, 0).is_ok());
    // Arbitrary cross-origin redirects are blocked (`astra-02`, `fable-05`, `carbon-10`).
    assert!(check_redirect_hop(&remote, &remote, &cross_origin_https, 0).is_err());
    // GitHub release asset CDN redirects are explicitly allowed for github.com origins.
    assert!(check_redirect_hop(&github_origin, &github_origin, &github_cdn, 0).is_ok());
    assert!(check_redirect_hop(&remote, &remote, &http_downgrade, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &loopback_http, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &loopback_https, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &link_local, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &file_url, 0).is_err());
    assert!(check_redirect_hop(&remote, &remote, &same_origin_https, 5).is_err());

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
    let bin_dir = tmp.path().join("bin");
    let _guard1 = acquire_update_lock(&state_dir, &bin_dir).unwrap();
    let err = acquire_update_lock(&state_dir, &bin_dir).unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
    assert!(!bin_dir.exists(), "taking the lock creates no directory");
}

#[test]
fn profiles_that_share_a_binary_directory_update_one_at_a_time() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let (one, two) = (tmp.path().join("one"), tmp.path().join("two"));
    let first = acquire_update_lock(&one, &bin_dir).unwrap();
    let err = acquire_update_lock(&two, &bin_dir).unwrap_err();
    assert!(err.to_string().contains("already running"), "{err}");
    drop(first);
    acquire_update_lock(&two, &bin_dir).unwrap();
}

#[tokio::test]
async fn an_update_adds_the_tray_only_where_a_desktop_can_show_it() {
    let bins = [
        "agentchat",
        "agentchatd",
        "agentchat-mcp",
        "agentchat-tray",
        "agentchat-install",
    ];
    let entries: Vec<_> = bins.iter().map(|b| (*b, b'0', b.as_bytes())).collect();
    let archive = gzip_encode(&build_tar(&entries));
    let name = "agentchat-linux-x86_64.tar.gz";
    let sums = format!("{}  {name}\n", sha256_hex(&archive));
    let (url, server) = spawn_mock_http(HashMap::from([
        (
            "/version.txt".to_string(),
            (200, "text/plain", b"0.118\n".to_vec()),
        ),
        (
            "/SHA256SUMS".to_string(),
            (200, "text/plain", sums.into_bytes()),
        ),
        (format!("/{name}"), (200, "application/gzip", archive)),
    ]))
    .await;
    // Supervisor in the receipt, host profile, tray already there, `--from` a folder: tray after?
    for (supervisor, pinned, had_tray, from, want) in [
        ("on_demand", false, false, false, false),
        ("on_demand", false, false, true, false),
        ("on_demand", false, true, false, true),
        ("systemd-user", true, false, false, false),
        ("systemd-user", false, false, false, true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let target = test_target(tmp.path());
        let (state_dir, bin_dir) = (target.paths.state_dir(), tmp.path().join("bin"));
        let source = tmp.path().join("release");
        for dir in [&state_dir, &bin_dir, &source, &target.paths.config_dir()] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(bin_dir.join("agentchat"), b"old").unwrap();
        if had_tray {
            fs::write(bin_dir.join("agentchat-tray"), b"old").unwrap();
        }
        for bin in bins {
            fs::write(source.join(bin), bin).unwrap();
        }
        fs::write(source.join("version.txt"), "0.118\n").unwrap();
        let receipt = json!({ "bin_dir": bin_dir, "supervisor": supervisor });
        fs::write(InstallReceipt::path(&state_dir), receipt.to_string()).unwrap();
        if pinned {
            fs::write(
                target.paths.host_profile_path(),
                r#"{"runtime_profile":"grokbot"}"#,
            )
            .unwrap();
        }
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
            rpc: &StubRpc::offline(),
        };
        let opts = UpdateOptions {
            from: from.then_some(source),
            releases: (!from).then(|| url.clone()),
            bin_dir: Some(bin_dir.clone()),
            no_restart: true,
            ..Default::default()
        };
        execute_update(&target, &opts, &env).await.unwrap();
        assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"agentchat");
        assert_eq!(
            fs::read(bin_dir.join("agentchat-tray")).ok(),
            want.then(|| b"agentchat-tray".to_vec()),
            "{supervisor} pinned={pinned} had_tray={had_tray} from={from}"
        );
    }
    server.abort();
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
        Some(&ReleaseVersion::parse("0.117").unwrap()),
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
        Some(&ReleaseVersion::parse("0.117").unwrap()),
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
        kind: JournalKind::Update,
        phase: JournalPhase::Swapping,
        bin_dir: bin_dir.clone(),
        stage_dir: stage.clone(),
        quarantine_dir: quarantine.clone(),
        target_version: Some("0.119".into()),
        previous_version: Some("0.117".into()),
        binaries: vec!["agentchat".into()],
        pre_existing: vec!["agentchat".into()],
        pre_hashes: BTreeMap::new(),
        new_hashes: BTreeMap::new(),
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

    // Pre-update status says running (boot-old); v0.118 crashes on boot (spawn 1);
    // once auto-rollback restores v0.117 and restarts (spawn 2), daemon boots healthy (`astra-61`).
    let runner = StubRunner::smoke_ok("0.118");
    let spawned_ref = Arc::clone(&runner.spawned);
    let call_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&call_count);
    let broken_rpc = StubRpc {
        status_fn: Box::new(move || {
            let n = cc.fetch_add(1, Ordering::SeqCst);
            let spawns = spawned_ref.lock().unwrap().len();
            if n == 0 {
                Ok(json!({ "daemon_version": "0.117", "boot_id": "boot-1" }))
            } else if spawns >= 2 {
                Ok(json!({ "daemon_version": "0.117", "boot_id": "boot-restored" }))
            } else {
                Err(RpcError::Unavailable("crashed on boot".into()))
            }
        }),
        prepare_fn: Box::new(|| Ok(json!({ "ready": true, "active_confined_turns": 0 }))),
        shutdown_fn: Box::new(|_, _| Ok(json!({ "accepted": true, "draining_ms": 500 }))),
    };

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
    // Because `--no-restart` was passed while the daemon was running, status honestly reports
    // `restart_pending` instead of claiming the running daemon is already updated (`fable-07`).
    assert_eq!(updated.status, "restart_pending");
    assert_eq!(updated.restart_pending, vec!["agentchatd".to_string()]);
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
    assert_eq!(rolled.status, "restart_pending");
    assert_eq!(rolled.restart_pending, vec!["agentchatd".to_string()]);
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
        // Use the REAL canonical MCP server key `agent-chat` written by `clients.rs` (`fable-01`, `astra-16`).
        r#"{"mcpServers":{"agent-chat":{"command":"agentchat-mcp","args":["--claude-channel"]}}}"#,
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
    let (drift, applied, pending) = resolve_client_drift(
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
    assert!(pending.is_some());
    assert_eq!(seen_calls.lock().unwrap().len(), 2);

    // 2. With apply_clients = true, pipes exact plan JSON to `clients apply --plan-stdin --yes --json`.
    let (drift2, applied2, pending2) = resolve_client_drift(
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
    assert!(pending2.is_none());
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
        &PreUpdateDaemonState {
            running: true,
            ..Default::default()
        },
        &mut notes,
        &runner,
        &rpc,
    )
    .await;
    assert!(restarted.restarted.is_empty());
    assert_eq!(restarted.restart_pending, vec!["agentchatd".to_string()]);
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
            sequence: None,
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

#[test]
fn archive_filename_and_same_origin_url_join_block_ssrf_and_traversal() {
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let win = PlatformTarget::from_env_consts("windows", "x86_64").unwrap();
    let base = Url::parse("https://releases.example.com/agentchat/v0.121/").unwrap();

    assert!(validate_archive_filename("agentchat-linux-amd64.tar.gz", linux).is_ok());
    assert!(validate_archive_filename("agentchat-windows-amd64.zip", win).is_ok());
    for bad in [
        "http://127.0.0.1:8080/x.tar.gz",
        "file:///etc/hostname",
        "//evil.example/x.tar.gz",
        "../../other/x.tar.gz",
        "sub/agentchat-linux-amd64.tar.gz",
        "agentchat-linux-amd64.tar.gz?token=1",
        "agentchat-linux-amd64.tar.gz#frag",
        "agentchat-linux-amd64.zip",
    ] {
        assert!(
            validate_archive_filename(bad, linux).is_err(),
            "expected archive filename `{bad}` to be rejected"
        );
    }

    assert_eq!(
        join_same_origin_release_url(&base, "agentchat-linux-amd64.tar.gz")
            .unwrap()
            .as_str(),
        "https://releases.example.com/agentchat/v0.121/agentchat-linux-amd64.tar.gz"
    );
    for evil in [
        "http://127.0.0.1:8080/x.tar.gz",
        "https://evil.example/x.tar.gz",
        "//evil.example/x.tar.gz",
        "file:///etc/passwd",
        "../../secret.tar.gz",
    ] {
        assert!(
            join_same_origin_release_url(&base, evil).is_err(),
            "expected same-origin join for `{evil}` to fail"
        );
    }
}

#[test]
fn zip_data_descriptor_entries_verify_valid_and_reject_corrupt_or_truncated() {
    fn build_dd_zip(
        payload: &[u8],
        include_sig: bool,
        dd_crc: u32,
        dd_comp: u32,
        dd_uncomp: u32,
        truncate_dd: bool,
    ) -> Vec<u8> {
        let real_crc = crc32_ieee(payload);
        let compressed = miniz_oxide::deflate::compress_to_vec(payload, 6);

        let mut out = Vec::new();
        let mut cd = Vec::new();

        // Entry 1 & 2: agentchatd.exe + agentchat-mcp.exe (valid DD entries so required-set check passes)
        for (name, bin_payload) in [
            (&b"agentchatd.exe"[..], &b"MZ-valid-windows-daemon"[..]),
            (&b"agentchat-mcp.exe"[..], &b"MZ-valid-windows-mcp"[..]),
            (
                &b"agentchat-install.exe"[..],
                &b"MZ-valid-windows-install"[..],
            ),
        ] {
            let bin_crc = crc32_ieee(bin_payload);
            let bin_comp = miniz_oxide::deflate::compress_to_vec(bin_payload, 6);
            let lfh_offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0008u16.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(&bin_comp);
            if include_sig {
                out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
            }
            out.extend_from_slice(&bin_crc.to_le_bytes());
            out.extend_from_slice(&(bin_comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(bin_payload.len() as u32).to_le_bytes());

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0008u16.to_le_bytes());
            cd.extend_from_slice(&8u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&bin_crc.to_le_bytes());
            cd.extend_from_slice(&(bin_comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(bin_payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(name);
        }

        // Entry 3: agentchat.exe (under test for DD corruption/truncation)
        {
            let name = b"agentchat.exe";
            let lfh_offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0008u16.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(&compressed);
            if !truncate_dd {
                if include_sig {
                    out.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
                }
                out.extend_from_slice(&dd_crc.to_le_bytes());
                out.extend_from_slice(&dd_comp.to_le_bytes());
                out.extend_from_slice(&dd_uncomp.to_le_bytes());
            }

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0x0008u16.to_le_bytes());
            cd.extend_from_slice(&8u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&real_crc.to_le_bytes());
            cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&lfh_offset.to_le_bytes());
            cd.extend_from_slice(name);
        }

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&cd);
        let cd_size = (out.len() as u32) - cd_offset;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    let win = PlatformTarget::from_env_consts("windows", "x86_64").unwrap();
    let payload = b"MZ-valid-windows-binary";
    let crc = crc32_ieee(payload);
    let comp_len = miniz_oxide::deflate::compress_to_vec(payload, 6).len() as u32;
    let uncomp_len = payload.len() as u32;

    // Valid with optional 0x08074b50 signature AND valid without signature.
    let with_sig = build_dd_zip(payload, true, crc, comp_len, uncomp_len, false);
    let extracted = extract_release_archive(&with_sig, win, &Brand::CURRENT).unwrap();
    assert_eq!(
        extracted
            .iter()
            .find(|(n, _)| n == "agentchat.exe")
            .unwrap()
            .1,
        payload
    );

    let without_sig = build_dd_zip(payload, false, crc, comp_len, uncomp_len, false);
    let extracted2 = extract_release_archive(&without_sig, win, &Brand::CURRENT).unwrap();
    assert_eq!(
        extracted2
            .iter()
            .find(|(n, _)| n == "agentchat.exe")
            .unwrap()
            .1,
        payload
    );

    // Mismatched DD CRC rejected (`astra-18`).
    let bad_crc = build_dd_zip(
        payload,
        true,
        crc ^ 0xdead_beef,
        comp_len,
        uncomp_len,
        false,
    );
    assert!(extract_release_archive(&bad_crc, win, &Brand::CURRENT).is_err());

    // Missing/truncated DD colliding into Central Directory rejected (`astra-18`).
    let truncated = build_dd_zip(payload, true, crc, comp_len, uncomp_len, true);
    assert!(extract_release_archive(&truncated, win, &Brand::CURRENT).is_err());
}

#[test]
fn quarantine_gc_refuses_untagged_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_dir = tmp.path().join("bin");
    let old_root = bin_dir.join(".agentchat-old");
    fs::create_dir_all(&old_root).unwrap();

    // 1. Owned tagged quarantine directory SHOULD be collected when not kept.
    let owned = old_root.join("tx-owned-1");
    fs::create_dir_all(&owned).unwrap();
    fs::write(owned.join(".agentchat-tx"), b"tx-owned-1\n").unwrap();
    fs::write(owned.join("agentchat"), b"old-bin").unwrap();

    // 2. Untagged directory MUST NOT be deleted (`astra-05`).
    let untagged = old_root.join("tx-not-ours");
    fs::create_dir_all(&untagged).unwrap();
    fs::write(untagged.join("sentinel.txt"), b"keep").unwrap();

    gc_old_quarantines(&bin_dir, &[], &RealFsOps);

    assert!(!owned.exists(), "owned tagged quarantine should be GC'd");
    assert!(
        untagged.join("sentinel.txt").is_file(),
        "untagged directory must not be deleted"
    );
}

#[test]
fn rollback_journaled_binaries_is_idempotent_across_repeated_invocations() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_dir = tmp.path().join("bin");
    let stage_dir = bin_dir.join(".agentchat-stage-tx-idem");
    let quarantine_dir = bin_dir.join(".agentchat-old").join("tx-idem");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&stage_dir).unwrap();
    fs::create_dir_all(&quarantine_dir).unwrap();

    let v1_bytes = b"v1-original-cli";
    let v2_bytes = b"v2-new-cli";
    let added_bytes = b"v2-added-tray";
    fs::write(quarantine_dir.join("agentchat"), v1_bytes).unwrap();
    fs::write(bin_dir.join("agentchat"), v2_bytes).unwrap();
    fs::write(bin_dir.join("agentchat-tray"), added_bytes).unwrap();

    let mut pre_hashes = BTreeMap::new();
    pre_hashes.insert("agentchat".into(), sha256_hex(v1_bytes));
    let mut new_hashes = BTreeMap::new();
    new_hashes.insert("agentchat".into(), sha256_hex(v2_bytes));
    new_hashes.insert("agentchat-tray".into(), sha256_hex(added_bytes));

    let journal = UpdateJournal {
        tx_id: "tx-idem".into(),
        kind: JournalKind::Update,
        phase: JournalPhase::RollingBack,
        bin_dir: bin_dir.clone(),
        stage_dir,
        quarantine_dir,
        target_version: Some("0.121".into()),
        previous_version: Some("0.120".into()),
        binaries: vec!["agentchat".into(), "agentchat-tray".into()],
        pre_existing: vec!["agentchat".into()],
        pre_hashes,
        new_hashes,
        moved_to_quarantine: vec!["agentchat".into()],
        moved_to_live: vec!["agentchat".into(), "agentchat-tray".into()],
    };

    // First rollback restores v1 agentchat and removes newly-added agentchat-tray.
    rollback_journaled_binaries(&journal, &RealFsOps).unwrap();
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), v1_bytes);
    assert!(!bin_dir.join("agentchat-tray").exists());

    // Second rollback on the exact same journal MUST NOT delete the already-restored v1 binary (`astra-08`)!
    rollback_journaled_binaries(&journal, &RealFsOps).unwrap();
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), v1_bytes);
}

#[test]
fn raw_release_manifest_signature_preserves_unknown_additive_fields() {
    let signing = SigningKey::from_bytes(&[0x55u8; 32]);
    let verifying = signing.verifying_key();
    let trusted = vec![TrustedReleaseKey {
        key_id: "release-key-future".into(),
        verifying_key: verifying.to_bytes(),
    }];

    // Simulate a future v0.125 release.json with an unknown top-level additive field (`future_rollout_pct`)
    // and unsorted key order.
    let unsigned_json = r#"{
        "version": "0.125",
        "manifest_version": 1,
        "future_rollout_pct": 100,
        "targets": {
            "linux-amd64": {
                "size": 123,
                "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                "archive": "agentchat-linux-amd64.tar.gz",
                "future_target_note": "extra"
            }
        }
    }"#;
    let canonical = agentchat_server_contract::canonical_release_manifest_signing_bytes(
        unsigned_json.as_bytes(),
    )
    .unwrap();
    let sig = signing.sign(&canonical);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    let mut signed_val: Value = serde_json::from_str(unsigned_json).unwrap();
    signed_val["signatures"] = json!([{
        "key_id": "release-key-future",
        "alg": "ed25519",
        "signature_b64": sig_b64
    }]);
    let signed_raw = serde_json::to_vec(&signed_val).unwrap();
    let parsed: ReleaseManifest = serde_json::from_slice(&signed_raw).unwrap();

    // Raw verification succeeds even though `ReleaseManifest` does not know `future_rollout_pct` (`fable-16`, `astra-48`).
    assert_eq!(
        verify_release_manifest_signatures_raw(&signed_raw, &parsed, &trusted).unwrap(),
        VerificationLevel::SignedManifest
    );

    // Tampering with the unknown additive field MUST break signature verification!
    signed_val["future_rollout_pct"] = json!(10);
    let tampered_raw = serde_json::to_vec(&signed_val).unwrap();
    assert!(verify_release_manifest_signatures_raw(&tampered_raw, &parsed, &trusted).is_err());
}

#[test]
fn systemd_dropin_execstart_reset_and_launchd_exact_binary_matching() {
    let target = Path::new("/home/u/.local/bin/agentchatd");
    // Drop-in resets ExecStart= and replaces it with another binary -> MUST return false (`astra-14`).
    let overridden = "\
ExecStart=/home/u/.local/bin/agentchatd
ExecStart=
ExecStart=/usr/local/bin/agentchatd
";
    assert!(!systemd_unit_owns_binary(
        overridden,
        target,
        Some("/home/u")
    ));

    // Drop-in resets ExecStart= and sets OUR binary -> MUST return true.
    let restored = "\
ExecStart=/usr/local/bin/agentchatd
ExecStart=
ExecStart=-/home/u/.local/bin/agentchatd --flag
";
    assert!(systemd_unit_owns_binary(restored, target, Some("/home/u")));

    // launchd print output must match exact program path, not substring (`astra-14`).
    let launchd_other = "\tprogram = /home/u/.local/bin/agentchatd-staging\n";
    let launchd_exact = "\tprogram = /home/u/.local/bin/agentchatd\n";
    assert!(!launchd_print_owns_binary(launchd_other, target));
    assert!(launchd_print_owns_binary(launchd_exact, target));
}

#[test]
fn parse_smoke_version_rejects_prefix_truncation_and_wrong_binary_name() {
    assert_eq!(
        parse_smoke_version("agentchatd 0.120\n", "agentchatd").unwrap(),
        ReleaseVersion::parse("0.120").unwrap()
    );
    // `0.12` MUST NOT match `0.120` (`fable-22`).
    let parsed_12 = parse_smoke_version("agentchatd 0.12\n", "agentchatd").unwrap();
    assert_ne!(parsed_12, ReleaseVersion::parse("0.120").unwrap());
    // Wrong binary name rejected (`astra-15`).
    assert!(parse_smoke_version("agentchat 0.120\n", "agentchatd").is_err());
    // Trailing garbage rejected.
    assert!(parse_smoke_version("agentchatd 0.120 extra\n", "agentchatd").is_err());
}

#[test]
fn install_receipt_load_strict_fails_closed_on_corrupt_json_and_strips_bom() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path();

    // Missing receipt returns Ok(None).
    assert!(InstallReceipt::load_strict(state_dir).unwrap().is_none());

    // Corrupt JSON fails closed (`astra-03`).
    fs::write(InstallReceipt::path(state_dir), b"{not valid json").unwrap();
    assert!(InstallReceipt::load_strict(state_dir).is_err());

    // UTF-8 BOM-prefixed receipt parses cleanly (`fable-12`).
    let bom_json = "\u{feff}{\"receipt_version\":1,\"channel\":\"script\",\"bin_dir\":\"/tmp/bin\",\"releases_origin\":\"https://agentchat.dev\"}";
    fs::write(InstallReceipt::path(state_dir), bom_json).unwrap();
    let parsed = InstallReceipt::load_strict(state_dir).unwrap().unwrap();
    assert_eq!(parsed.channel, "script");
    assert_eq!(
        parsed.releases_origin.as_deref(),
        Some("https://agentchat.dev")
    );
}

#[test]
fn rehearsal_custom_bin_dir_isolates_state_dir_from_live_receipt() {
    let tmp = tempfile::tempdir().unwrap();
    let live_state = tmp.path().join("live-state");
    let live_bin = tmp.path().join("live-bin");
    let rehearsal_bin = tmp.path().join("rehearsal-bin");
    fs::create_dir_all(&live_state).unwrap();
    fs::create_dir_all(&live_bin).unwrap();
    fs::create_dir_all(&rehearsal_bin).unwrap();

    let live_receipt = InstallReceipt {
        bin_dir: live_bin.to_string_lossy().into_owned(),
        ..Default::default()
    };
    live_receipt.save(&live_state).unwrap();

    let (eff, isolated) =
        super::resolve_effective_state_dir(&live_state, &rehearsal_bin, true).unwrap();
    assert!(
        isolated,
        "different explicit --bin-dir must isolate state dir"
    );
    assert_eq!(eff, rehearsal_bin.join(".agentchat-state"));

    let (same_eff, same_isolated) =
        super::resolve_effective_state_dir(&live_state, &live_bin, true).unwrap();
    assert!(!same_isolated);
    assert_eq!(same_eff, live_state);
}

fn fake_sqlite_bytes_with_user_version(user_version: u32, payload_tag: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 100 + payload_tag.len()];
    bytes[..16].copy_from_slice(b"SQLite format 3\0");
    bytes[60..64].copy_from_slice(&user_version.to_be_bytes());
    bytes[100..].copy_from_slice(payload_tag);
    bytes
}

#[test]
fn restore_pre_migration_db_replaces_db_cleans_wal_and_preserves_failed_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let migrated_v10 = fake_sqlite_bytes_with_user_version(10, b"migrated-v10-db");
    let clean_v9 = fake_sqlite_bytes_with_user_version(9, b"clean-v9-snapshot");
    fs::write(data_dir.join("agentchat.db"), &migrated_v10).unwrap();
    fs::write(data_dir.join("agentchat.db-wal"), b"v10-wal").unwrap();
    fs::write(data_dir.join("agentchat.db-shm"), b"v10-shm").unwrap();
    fs::write(data_dir.join("store.db.pre-v9.bak"), &clean_v9).unwrap();
    fs::write(
        data_dir.join("store.snapshot.json"),
        r#"{"snapshot_file":"store.db.pre-v9.bak","from_version":9,"to_version":10,"created_by_release":"0.130"}"#,
    )
    .unwrap();

    let mut notes = Vec::new();
    let restored =
        super::restore_pre_migration_db_if_needed(data_dir, Some("0.130"), &mut notes).unwrap();
    assert!(restored);
    assert_eq!(fs::read(data_dir.join("agentchat.db")).unwrap(), clean_v9);
    assert!(!data_dir.join("agentchat.db-wal").exists());
    assert!(!data_dir.join("agentchat.db-shm").exists());
    assert_eq!(
        fs::read(data_dir.join("agentchat.db.failed-v10")).unwrap(),
        migrated_v10
    );
    assert!(!data_dir.join("store.snapshot.json").exists());
    assert!(!notes.is_empty());
}

#[tokio::test]
async fn historical_010_binaries_allowed_only_on_verified_legacy_downgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(bin_dir.join("agentchat"), b"v121-cli").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"v121-daemon").unwrap();

    let runner_010 = StubRunner::smoke_ok("0.1.0");
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let payload = vec![
        ("agentchat".into(), b"v117-cli".to_vec()),
        ("agentchatd".into(), b"v117-daemon".to_vec()),
    ];

    // 1. Rejected on upgrade or without `--allow-downgrade` (`astra-59`).
    let err_upgrade = stage_verify_and_swap(
        &state_dir,
        &bin_dir,
        &payload,
        Some(&ReleaseVersion::parse("0.122").unwrap()),
        Some(&ReleaseVersion::parse("0.121").unwrap()),
        false,
        linux,
        &Brand::CURRENT,
        &RealFsOps,
        &runner_010,
    )
    .await
    .unwrap_err();
    assert!(
        err_upgrade.to_string().contains("version mismatch"),
        "{err_upgrade}"
    );

    // 2. Rejected when target >= 0.121 even with `--allow-downgrade` (`0.121+` MUST print exact version).
    let err_modern = stage_verify_and_swap(
        &state_dir,
        &bin_dir,
        &payload,
        Some(&ReleaseVersion::parse("0.121").unwrap()),
        Some(&ReleaseVersion::parse("0.122").unwrap()),
        true,
        linux,
        &Brand::CURRENT,
        &RealFsOps,
        &runner_010,
    )
    .await
    .unwrap_err();
    assert!(
        err_modern.to_string().contains("version mismatch"),
        "{err_modern}"
    );

    // 3. Accepted ONLY when explicitly downgrading to an identified historical `< 0.121` release,
    //    and records observed version as `0.117` (not `0.1.0`)!
    let swapped = stage_verify_and_swap(
        &state_dir,
        &bin_dir,
        &payload,
        Some(&ReleaseVersion::parse("0.117").unwrap()),
        Some(&ReleaseVersion::parse("0.121").unwrap()),
        true,
        linux,
        &Brand::CURRENT,
        &RealFsOps,
        &runner_010,
    )
    .await
    .unwrap();
    assert_eq!(
        swapped.observed_version,
        Some(ReleaseVersion::parse("0.117").unwrap())
    );
}

#[tokio::test]
async fn client_drift_derives_plain_english_change_reasons_without_raw_json() {
    let tmp = tempfile::tempdir().unwrap();
    let list_json = json!({
        "contract_version": 1,
        "clients": [
            { "id": "agy", "configured": true, "files": [] },
            { "id": "claude", "configured": true, "files": [] },
            { "id": "opencode", "configured": true, "files": [] }
        ]
    })
    .to_string();
    let plan_json = json!({
        "contract_version": 1,
        "has_blocked": false,
        "edits": [
            {
                "harness": "agy",
                "action": "update",
                "before_sha256": "a1",
                "after_sha256": "a2",
                "deltas": [{
                    "op": "update",
                    "key_path": "agentchat",
                    "before": {
                        "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/old/agentchat", "timeout": 20 }] }],
                        "Stop": [{ "type": "command", "command": "/old/agentchat" }]
                    },
                    "after": {
                        "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/opt/bin/agentchat", "timeout": 35 }] }],
                        "Stop": [{ "type": "command", "command": "/opt/bin/agentchat", "timeout": 35 }]
                    }
                }]
            },
            {
                "harness": "claude",
                "action": "update",
                "before_sha256": "c1",
                "after_sha256": "c2",
                "deltas": [{
                    "op": "update",
                    "key_path": "hooks.PreToolUse",
                    "before": { "type": "command", "command": "/opt/bin/agentchat" },
                    "after": { "type": "command", "command": "/opt/bin/agentchat", "timeout": 35 }
                }]
            },
            {
                "harness": "opencode",
                "action": "update",
                "before_sha256": "o1",
                "after_sha256": "o2",
                "deltas": [{
                    "op": "update",
                    "key_path": "mcp.servers.agent-chat",
                    "before": { "type": "local", "command": ["/opt/bin/agentchat-mcp"], "enabled": true, "timeout": 5000 },
                    "after": { "type": "local", "command": ["/opt/bin/agentchat-mcp"], "enabled": true, "timeout": 60000 }
                }]
            }
        ]
    })
    .to_string();

    let runner = StubRunner::new(move |_prog, args, _stdin| {
        if args.starts_with(&["clients", "list"]) {
            CommandOutcome {
                available: true,
                success: true,
                stdout: list_json.clone(),
                stderr: String::new(),
            }
        } else if args.starts_with(&["clients", "plan"]) {
            CommandOutcome {
                available: true,
                success: true,
                stdout: plan_json.clone(),
                stderr: String::new(),
            }
        } else {
            panic!("unexpected args: {args:?}");
        }
    });

    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let mut notes = Vec::new();
    let (drift, applied, _) = resolve_client_drift(
        tmp.path(),
        linux,
        &Brand::CURRENT,
        false,
        &mut notes,
        &runner,
    )
    .await
    .unwrap();

    assert!(!applied);
    assert_eq!(drift.planned_edits, 3);
    assert_eq!(
        drift.change_reasons,
        vec![
            "Raise Agent Chat hook timeout to 35s so harnesses don't cut off 30s approval waits",
            "Update Agent Chat command path in harness configs",
            "Raise OpenCode MCP timeout to 60s so 25s asks don't time out",
        ]
    );
    for reason in &drift.change_reasons {
        assert!(!reason.contains('{') && !reason.contains("/old/"));
    }
}

#[test]
fn interactive_client_prompt_gating_and_answer_parsing_are_fail_closed() {
    let mut report = super::report::UpdateReport::new(
        "updated",
        "0.128",
        Some("0.129".into()),
        "https://releases.example",
        "/home/u/.local/bin",
    );
    report.config_drift.planned_edits = 2;
    let base_opts = UpdateOptions::default();

    // Prompts ONLY when stdin + stdout + stderr are TTY and no non-interactive flags are set.
    assert!(super::should_prompt_apply_clients(
        &base_opts, &report, true, true, true
    ));
    assert!(!super::should_prompt_apply_clients(
        &base_opts, &report, false, true, true
    ));
    assert!(!super::should_prompt_apply_clients(
        &base_opts, &report, true, false, true
    ));
    assert!(!super::should_prompt_apply_clients(
        &base_opts, &report, true, true, false
    ));
    assert!(!super::should_prompt_apply_clients(
        &UpdateOptions {
            json: true,
            ..Default::default()
        },
        &report,
        true,
        true,
        true
    ));
    assert!(!super::should_prompt_apply_clients(
        &UpdateOptions {
            check: true,
            ..Default::default()
        },
        &report,
        true,
        true,
        true
    ));
    assert!(!super::should_prompt_apply_clients(
        &UpdateOptions {
            yes: true,
            ..Default::default()
        },
        &report,
        true,
        true,
        true
    ));
    assert!(!super::should_prompt_apply_clients(
        &UpdateOptions {
            apply_clients: true,
            ..Default::default()
        },
        &report,
        true,
        true,
        true
    ));
    report.config_drift.planned_edits = 0;
    assert!(!super::should_prompt_apply_clients(
        &base_opts, &report, true, true, true
    ));

    // `[Y/n]` answer parser: Enter/y/yes accept; n/no/EOF/garbage decline.
    assert!(super::parse_yes_default_answer(1, "\n"));
    assert!(super::parse_yes_default_answer(2, "\r\n"));
    assert!(super::parse_yes_default_answer(2, "y\n"));
    assert!(super::parse_yes_default_answer(2, "Y\n"));
    assert!(super::parse_yes_default_answer(4, "YES\n"));
    assert!(!super::parse_yes_default_answer(2, "n\n"));
    assert!(!super::parse_yes_default_answer(3, "No\n"));
    assert!(!super::parse_yes_default_answer(0, ""));
    assert!(!super::parse_yes_default_answer(6, "maybe\n"));
}

#[tokio::test]
async fn inline_client_prompt_applies_on_enter_and_skips_on_decline() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();

    let list_json = json!({
        "contract_version": 1,
        "clients": [
            { "id": "claude", "configured": true, "files": [] }
        ]
    })
    .to_string();
    let plan_json = json!({
        "contract_version": 1,
        "has_blocked": false,
        "edits": [{
            "harness": "claude",
            "action": "update",
            "before_sha256": "aaa",
            "after_sha256": "bbb",
            "deltas": [{
                "op": "update",
                "key_path": "hooks.PreToolUse",
                "before": { "type": "command", "command": "/opt/bin/agentchat", "timeout": 20 },
                "after": { "type": "command", "command": "/opt/bin/agentchat", "timeout": 35 }
            }]
        }]
    })
    .to_string();

    let apply_count = Arc::new(AtomicUsize::new(0));
    let apply_count_c = Arc::clone(&apply_count);
    let expected_plan = plan_json.clone();
    let runner = StubRunner::new(move |_prog, args, stdin| {
        if args.starts_with(&["clients", "list"]) {
            CommandOutcome {
                available: true,
                success: true,
                stdout: list_json.clone(),
                stderr: String::new(),
            }
        } else if args.starts_with(&["clients", "plan"]) {
            CommandOutcome {
                available: true,
                success: true,
                stdout: plan_json.clone(),
                stderr: String::new(),
            }
        } else if args == ["clients", "apply", "--plan-stdin", "--yes", "--json"] {
            assert_eq!(
                stdin.map(|b| String::from_utf8_lossy(b).into_owned()),
                Some(expected_plan.clone())
            );
            apply_count_c.fetch_add(1, Ordering::SeqCst);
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

    let mut notes = Vec::new();
    let (drift, applied, pending) = super::drift::resolve_client_drift(
        tmp.path(),
        linux,
        &Brand::CURRENT,
        false,
        &mut notes,
        &runner,
    )
    .await
    .unwrap();
    assert!(!applied);
    let pending = pending.expect("writable drift must yield PendingClientPlan");

    // 1. Declining (`n`) keeps `clients_applied = false`, prints reason once + `→ Next step`.
    let mut declined_report = super::report::UpdateReport::new(
        "up_to_date",
        "0.129",
        Some("0.129".into()),
        "https://releases.example",
        "/home/u/.local/bin",
    );
    declined_report.config_drift = drift.clone();
    let mut decline_out = Vec::new();
    super::handle_interactive_client_prompt(
        &target,
        linux,
        &Brand::CURRENT,
        &mut declined_report,
        &pending,
        false,
        &runner,
        &mut std::io::Cursor::new(b"n\n"),
        &mut decline_out,
    )
    .await
    .unwrap();
    let decline_text = String::from_utf8(decline_out).unwrap();
    assert!(!declined_report.clients_applied);
    assert_eq!(apply_count.load(Ordering::SeqCst), 0);
    assert_eq!(decline_text.matches("! Clients").count(), 1);
    assert!(decline_text.contains(
        "Raise Agent Chat hook timeout to 35s so harnesses don't cut off 30s approval waits"
    ));
    assert!(decline_text.contains("Apply these harness config updates now? [Y/n] "));
    assert!(decline_text.contains("→ Next step  agentchat update --apply-clients"));

    // 2. Pressing Enter (`\n`) applies the cached plan and renders `✓ Clients`.
    let mut accepted_report = super::report::UpdateReport::new(
        "up_to_date",
        "0.129",
        Some("0.129".into()),
        "https://releases.example",
        "/home/u/.local/bin",
    );
    accepted_report.config_drift = drift;
    let mut accept_out = Vec::new();
    super::handle_interactive_client_prompt(
        &target,
        linux,
        &Brand::CURRENT,
        &mut accepted_report,
        &pending,
        false,
        &runner,
        &mut std::io::Cursor::new(b"\n"),
        &mut accept_out,
    )
    .await
    .unwrap();
    let accept_text = String::from_utf8(accept_out).unwrap();
    assert!(accepted_report.clients_applied);
    assert_eq!(apply_count.load(Ordering::SeqCst), 1);
    assert!(accept_text.contains("✓ Clients    Applied planned harness config updates"));
    assert!(!accept_text.contains("→ Next step"));
}

#[test]
fn t12_stale_snapshot_and_mismatched_user_version_are_skipped_and_retired() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let live_v11 = fake_sqlite_bytes_with_user_version(11, b"live-v11-data");
    let old_v9 = fake_sqlite_bytes_with_user_version(9, b"old-v9-snap");
    fs::write(data_dir.join("agentchat.db"), &live_v11).unwrap();
    fs::write(data_dir.join("store.db.pre-v9.bak"), &old_v9).unwrap();

    // 1. Stale `created_by_release` ("0.121") skipped when rolling back from "0.130".
    fs::write(
        data_dir.join("store.snapshot.json"),
        r#"{"snapshot_file":"store.db.pre-v9.bak","from_version":9,"to_version":11,"created_by_release":"0.121"}"#,
    )
    .unwrap();
    let mut notes = Vec::new();
    let restored =
        super::restore_pre_migration_db_if_needed(data_dir, Some("0.130"), &mut notes).unwrap();
    assert!(!restored);
    assert_eq!(fs::read(data_dir.join("agentchat.db")).unwrap(), live_v11);
    assert!(data_dir.join("store.snapshot.json").exists());

    // 2. Missing `created_by_release` skipped for safety.
    fs::write(
        data_dir.join("store.snapshot.json"),
        r#"{"snapshot_file":"store.db.pre-v9.bak","from_version":9,"to_version":11}"#,
    )
    .unwrap();
    let restored_missing =
        super::restore_pre_migration_db_if_needed(data_dir, Some("0.130"), &mut notes).unwrap();
    assert!(!restored_missing);
    assert_eq!(fs::read(data_dir.join("agentchat.db")).unwrap(), live_v11);

    // 3. Matching `created_by_release` but mismatched SQLite header `user_version` (10 != 11) skipped.
    fs::write(
        data_dir.join("store.snapshot.json"),
        r#"{"snapshot_file":"store.db.pre-v9.bak","from_version":9,"to_version":10,"created_by_release":"0.130"}"#,
    )
    .unwrap();
    let restored_mismatch =
        super::restore_pre_migration_db_if_needed(data_dir, Some("0.130"), &mut notes).unwrap();
    assert!(!restored_mismatch);
    assert_eq!(fs::read(data_dir.join("agentchat.db")).unwrap(), live_v11);

    // 4. Subsequent clean release commit retires stale `store.snapshot.json`, but preserves matching release.
    super::retire_stale_pre_migration_snapshot(data_dir, "0.130");
    assert!(data_dir.join("store.snapshot.json").exists());
    super::retire_stale_pre_migration_snapshot(data_dir, "0.131");
    assert!(!data_dir.join("store.snapshot.json").exists());
}

#[test]
fn t12_snapshot_restore_leaves_live_db_intact_if_staging_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let live_v10 = fake_sqlite_bytes_with_user_version(10, b"live-v10-db");
    fs::write(data_dir.join("agentchat.db"), &live_v10).unwrap();
    fs::write(data_dir.join("agentchat.db-wal"), b"live-wal").unwrap();
    // Create a directory at the staged restore temp path so staging fails BEFORE moving live DB.
    fs::create_dir_all(data_dir.join(format!(".agentchat.db.restore-{}", std::process::id())))
        .unwrap();
    fs::write(
        data_dir.join("store.db.pre-v9.bak"),
        fake_sqlite_bytes_with_user_version(9, b"snap-v9"),
    )
    .unwrap();
    fs::write(
        data_dir.join("store.snapshot.json"),
        r#"{"snapshot_file":"store.db.pre-v9.bak","from_version":9,"to_version":10,"created_by_release":"0.130"}"#,
    )
    .unwrap();

    let mut notes = Vec::new();
    let err =
        super::restore_pre_migration_db_if_needed(data_dir, Some("0.130"), &mut notes).unwrap_err();
    assert!(err.to_string().contains("create"), "{err}");
    // Live DB and WAL must still be completely untouched!
    assert_eq!(fs::read(data_dir.join("agentchat.db")).unwrap(), live_v10);
    assert_eq!(
        fs::read(data_dir.join("agentchat.db-wal")).unwrap(),
        b"live-wal"
    );
    assert!(data_dir.join("store.snapshot.json").exists());
}

#[tokio::test]
async fn t12_rollback_no_restart_never_touches_live_sqlite_db() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let state_dir = target.paths.state_dir();
    let data_dir = target.paths.data_dir();
    let bin_dir = tmp.path().join("bin");
    let prev_dir = bin_dir.join(".agentchat-old").join("tx-prev");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&prev_dir).unwrap();

    fs::write(bin_dir.join("agentchat"), b"v130-cli").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"v130-daemon").unwrap();
    fs::write(prev_dir.join("agentchat"), b"v129-cli").unwrap();
    fs::write(prev_dir.join("agentchatd"), b"v129-daemon").unwrap();

    let live_v10 = fake_sqlite_bytes_with_user_version(10, b"live-v10-db");
    fs::write(data_dir.join("agentchat.db"), &live_v10).unwrap();
    fs::write(
        data_dir.join("store.db.pre-v9.bak"),
        fake_sqlite_bytes_with_user_version(9, b"snap-v9"),
    )
    .unwrap();
    fs::write(
        data_dir.join("store.snapshot.json"),
        r#"{"snapshot_file":"store.db.pre-v9.bak","from_version":9,"to_version":10,"created_by_release":"0.130"}"#,
    )
    .unwrap();

    let receipt = InstallReceipt {
        bin_dir: bin_dir.to_string_lossy().into_owned(),
        current: Some(InstalledReleaseMeta {
            version: "0.130".into(),
            tx_id: Some("tx-cur".into()),
            archive_sha256: None,
            sequence: Some(2),
        }),
        previous: Some(PreviousInstallMeta {
            version: "0.129".into(),
            tx_id: "tx-prev".into(),
            quarantine_dir: prev_dir.to_string_lossy().into_owned(),
            binaries: vec!["agentchat".into(), "agentchatd".into()],
        }),
        binaries: vec!["agentchat".into(), "agentchatd".into()],
        ..Default::default()
    };
    receipt.save(&state_dir).unwrap();

    let runner = StubRunner::smoke_ok("0.129");
    let rpc = StubRpc::offline();
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let env = UpdateEnv {
        current_version: "0.130",
        platform: linux,
        is_interactive: false,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(100),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &rpc,
    };
    let opts = UpdateOptions {
        rollback: true,
        no_restart: true,
        bin_dir: Some(bin_dir.clone()),
        ..Default::default()
    };
    let cur_ver = ReleaseVersion::parse("0.130").unwrap();
    let silent = UpdateProgress::silent();
    let report = super::execute_rollback(
        &target,
        &state_dir,
        &bin_dir,
        true,
        false,
        &opts,
        &cur_ver,
        &Brand::CURRENT,
        &env,
        &silent,
    )
    .await
    .unwrap();
    assert_eq!(report.status, "rolled_back");
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"v129-cli");
    // `--no-restart` MUST NOT mutate `agentchat.db` while an existing daemon may still hold it open!
    assert_eq!(fs::read(data_dir.join("agentchat.db")).unwrap(), live_v10);
    assert!(data_dir.join("store.snapshot.json").exists());
}

#[test]
fn t13_resolve_effective_state_dir_respects_matching_receipt_even_with_ipc_cookie() {
    let tmp = tempfile::tempdir().unwrap();
    let live_state = tmp.path().join("live-state");
    let live_bin = tmp.path().join("custom-install-bin");
    let other_bin = tmp.path().join("other-rehearsal-bin");
    fs::create_dir_all(&live_state).unwrap();
    fs::create_dir_all(&live_bin).unwrap();
    fs::create_dir_all(&other_bin).unwrap();
    // Presence of `ipc.cookie` must NOT trigger isolation when the receipt matches `--bin-dir`!
    fs::write(live_state.join("ipc.cookie"), b"live-cookie").unwrap();

    let live_receipt = InstallReceipt {
        bin_dir: live_bin.to_string_lossy().into_owned(),
        ..Default::default()
    };
    live_receipt.save(&live_state).unwrap();

    // Even when `bin_dir` is NOT `current_exe().parent()`, matching receipt means live state!
    let (eff, isolated) = super::resolve_effective_state_dir(&live_state, &live_bin, true).unwrap();
    assert!(!isolated);
    assert_eq!(eff, live_state);

    // A genuinely different `--bin-dir` still isolates cleanly.
    let (iso_eff, is_isolated) =
        super::resolve_effective_state_dir(&live_state, &other_bin, true).unwrap();
    assert!(is_isolated);
    assert_eq!(iso_eff, other_bin.join(".agentchat-state"));

    // No-receipt live state with `ipc.cookie`: an arbitrary non-default `--bin-dir` (outside
    // live_state's parent) isolates, while `default_install_bin_dir()` stays on live state.
    let no_receipt_state = tmp.path().join("no-receipt").join("state");
    let unrelated_bin = tmp.path().join("elsewhere").join("bin");
    fs::create_dir_all(&no_receipt_state).unwrap();
    fs::create_dir_all(&unrelated_bin).unwrap();
    fs::write(no_receipt_state.join("ipc.cookie"), b"live-cookie").unwrap();
    let (other_eff, other_iso) =
        super::resolve_effective_state_dir(&no_receipt_state, &unrelated_bin, true).unwrap();
    assert!(other_iso);
    assert_eq!(other_eff, unrelated_bin.join(".agentchat-state"));
    if let Ok(default_bin) = super::default_install_bin_dir() {
        let (def_eff, def_iso) =
            super::resolve_effective_state_dir(&no_receipt_state, &default_bin, true).unwrap();
        assert!(!def_iso);
        assert_eq!(def_eff, no_receipt_state);
    }
}

#[tokio::test]
async fn t13_execute_local_update_uses_installed_receipt_version_not_staging_binary_version() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let state_dir = target.paths.state_dir();
    let bin_dir = tmp.path().join("bin");
    let staging_dir = tmp.path().join("staging");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&staging_dir).unwrap();

    fs::write(bin_dir.join("agentchat"), b"installed-0.128-cli").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"installed-0.128-daemon").unwrap();
    fs::write(staging_dir.join("agentchat"), b"incoming-0.129-cli").unwrap();
    fs::write(staging_dir.join("agentchatd"), b"incoming-0.129-daemon").unwrap();
    fs::write(staging_dir.join("agentchat-mcp"), b"incoming-0.129-mcp").unwrap();
    fs::write(staging_dir.join("version.txt"), "0.129\n").unwrap();

    let receipt = InstallReceipt {
        bin_dir: bin_dir.to_string_lossy().into_owned(),
        current: Some(InstalledReleaseMeta {
            version: "0.128".into(),
            tx_id: Some("tx-128".into()),
            archive_sha256: None,
            sequence: Some(1),
        }),
        binaries: vec!["agentchat".into(), "agentchatd".into()],
        ..Default::default()
    };
    receipt.save(&state_dir).unwrap();

    let runner = StubRunner::smoke_ok("0.129");
    let rpc = StubRpc::offline();
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    // Simulate invoking the unpacked 0.129 binary with `--from <staging> --check`!
    let env = UpdateEnv {
        current_version: "0.129",
        platform: linux,
        is_interactive: false,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(100),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &rpc,
    };
    let opts = UpdateOptions {
        from: Some(staging_dir.clone()),
        check: true,
        bin_dir: Some(bin_dir.clone()),
        ..Default::default()
    };
    let cur_ver = ReleaseVersion::parse("0.129").unwrap();
    let silent = UpdateProgress::silent();
    let (report, _) = super::execute_local_update(
        &target,
        &state_dir,
        &staging_dir,
        &bin_dir,
        true,
        false,
        &opts,
        &cur_ver,
        &Brand::CURRENT,
        &env,
        &silent,
    )
    .await
    .unwrap();
    assert_eq!(report.current_version, "0.128");
    assert_eq!(report.latest_version.as_deref(), Some("0.129"));
    assert!(report.update_available);
    assert_eq!(report.status, "update_available");
}

#[test]
fn t14_explicit_rollback_journal_recovery_preserves_quarantine_and_rolls_forward_committed_verifying()
 {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let prev_dir = bin_dir.join(".agentchat-old").join("tx-prev");
    let displaced_dir = bin_dir.join(".agentchat-old").join("tx-rb-crash");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&prev_dir).unwrap();
    fs::create_dir_all(&displaced_dir).unwrap();

    // 1. Interrupted `ExplicitRollback` must restore live binaries AND preserve `prev_dir` + `.agentchat-tx`!
    let cur_cli = b"v130-cli";
    let prev_cli = b"v129-cli";
    fs::write(displaced_dir.join("agentchat"), cur_cli).unwrap();
    fs::write(bin_dir.join("agentchat"), prev_cli).unwrap();
    fs::write(prev_dir.join(".agentchat-tx"), b"tx-prev\n").unwrap();

    let mut pre_hashes = BTreeMap::new();
    pre_hashes.insert("agentchat".into(), sha256_hex(cur_cli));
    let mut new_hashes = BTreeMap::new();
    new_hashes.insert("agentchat".into(), sha256_hex(prev_cli));

    let rb_journal = UpdateJournal {
        tx_id: "tx-rb-crash".into(),
        kind: JournalKind::ExplicitRollback,
        phase: JournalPhase::Swapping,
        bin_dir: bin_dir.clone(),
        stage_dir: prev_dir.clone(),
        quarantine_dir: displaced_dir.clone(),
        target_version: Some("0.129".into()),
        previous_version: Some("0.130".into()),
        binaries: vec!["agentchat".into()],
        pre_existing: vec!["agentchat".into()],
        pre_hashes,
        new_hashes,
        moved_to_quarantine: vec!["agentchat".into()],
        moved_to_live: vec!["agentchat".into()],
    };
    rb_journal.write_fsynced(&state_dir).unwrap();

    let note = recover_interrupted_journal(&state_dir, &RealFsOps)
        .unwrap()
        .expect("should recover interrupted explicit rollback");
    assert!(note.contains("tx-rb-crash"), "{note}");
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), cur_cli);
    assert!(
        prev_dir.exists(),
        "ExplicitRollback recovery MUST NEVER delete previous_quarantine_dir"
    );
    assert_eq!(fs::read(prev_dir.join("agentchat")).unwrap(), prev_cli);
    assert_eq!(
        fs::read(prev_dir.join(".agentchat-tx")).unwrap(),
        b"tx-prev\n"
    );
    assert!(!UpdateJournal::path(&state_dir).exists());

    // 2. Crash in `Verifying` AFTER `receipt.save` committed `tx_id` MUST roll forward, NOT roll back!
    let stage_dir = bin_dir.join(".agentchat-stage-tx-fwd");
    let quarantine_dir = bin_dir.join(".agentchat-old").join("tx-fwd");
    fs::create_dir_all(&stage_dir).unwrap();
    fs::create_dir_all(&quarantine_dir).unwrap();
    fs::write(bin_dir.join("agentchat"), b"v131-committed-cli").unwrap();
    fs::write(quarantine_dir.join("agentchat"), b"v130-old-cli").unwrap();

    let committed_receipt = InstallReceipt {
        bin_dir: bin_dir.to_string_lossy().into_owned(),
        current: Some(InstalledReleaseMeta {
            version: "0.131".into(),
            tx_id: Some("tx-fwd".into()),
            archive_sha256: None,
            sequence: Some(10),
        }),
        ..Default::default()
    };
    committed_receipt.save(&state_dir).unwrap();

    let fwd_journal = UpdateJournal {
        tx_id: "tx-fwd".into(),
        kind: JournalKind::Update,
        phase: JournalPhase::Verifying,
        bin_dir: bin_dir.clone(),
        stage_dir: stage_dir.clone(),
        quarantine_dir: quarantine_dir.clone(),
        target_version: Some("0.131".into()),
        previous_version: Some("0.130".into()),
        binaries: vec!["agentchat".into()],
        pre_existing: vec!["agentchat".into()],
        pre_hashes: BTreeMap::new(),
        new_hashes: BTreeMap::new(),
        moved_to_quarantine: vec!["agentchat".into()],
        moved_to_live: vec!["agentchat".into()],
    };
    fwd_journal.write_fsynced(&state_dir).unwrap();

    let fwd_note = recover_interrupted_journal(&state_dir, &RealFsOps)
        .unwrap()
        .expect("should roll forward committed Verifying journal");
    assert!(
        fwd_note.contains("Finalized already-committed"),
        "{fwd_note}"
    );
    assert_eq!(
        fs::read(bin_dir.join("agentchat")).unwrap(),
        b"v131-committed-cli"
    );
    assert!(!stage_dir.exists());
    assert!(!UpdateJournal::path(&state_dir).exists());
}

struct FailOnTargetedRenameFs {
    fail_on_call: usize,
    fail_on_remove_name: Option<String>,
    rename_calls: AtomicUsize,
}

impl FsOps for FailOnTargetedRenameFs {
    fn write_and_sync(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        RealFsOps.write_and_sync(path, bytes)
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        let n = self.rename_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_on_call != 0 && n == self.fail_on_call {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("injected rename failure #{n}"),
            ));
        }
        RealFsOps.rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> std::io::Result<()> {
        if let Some(target_name) = &self.fail_on_remove_name
            && path.file_name().and_then(|s| s.to_str()) == Some(target_name.as_str())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "injected remove_file failure",
            ));
        }
        RealFsOps.remove_file(path)
    }

    fn remove_dir_all(&self, path: &Path) -> std::io::Result<()> {
        RealFsOps.remove_dir_all(path)
    }

    fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
        RealFsOps.create_dir_all(path)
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

#[test]
fn t14_explicit_rollback_failed_compensation_preserves_journal_and_displaced_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let prev_dir = bin_dir.join(".agentchat-old").join("tx-prev");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&prev_dir).unwrap();

    fs::write(bin_dir.join("agentchat"), b"v130-cli").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"v130-daemon").unwrap();
    fs::write(prev_dir.join("agentchat"), b"v129-cli").unwrap();
    fs::write(prev_dir.join("agentchatd"), b"v129-daemon").unwrap();

    // Rename #1 moves agentchat -> displaced, #2 moves agentchatd -> displaced,
    // #3 moves prev/agentchat -> live, #4 fails moving prev/agentchatd -> live,
    // and then compensation fails on #5!
    struct FailSwapAndCompFs {
        calls: AtomicUsize,
    }
    impl FsOps for FailSwapAndCompFs {
        fn write_and_sync(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
            RealFsOps.write_and_sync(path, bytes)
        }
        fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 4 || n == 5 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("injected rename error #{n}"),
                ));
            }
            RealFsOps.rename(from, to)
        }
        fn remove_file(&self, path: &Path) -> std::io::Result<()> {
            RealFsOps.remove_file(path)
        }
        fn remove_dir_all(&self, path: &Path) -> std::io::Result<()> {
            RealFsOps.remove_dir_all(path)
        }
        fn create_dir_all(&self, path: &Path) -> std::io::Result<()> {
            RealFsOps.create_dir_all(path)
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

    let bins = vec!["agentchat".to_string(), "agentchatd".to_string()];
    let err = apply_explicit_rollback(
        &state_dir,
        &bin_dir,
        &prev_dir,
        &bins,
        &bins,
        &FailSwapAndCompFs {
            calls: AtomicUsize::new(0),
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("compensation also failed"),
        "{err}"
    );
    // Journal and displaced quarantine dir MUST remain intact so the next invocation recovers!
    assert!(UpdateJournal::path(&state_dir).exists());
    let saved: UpdateJournal =
        serde_json::from_str(&fs::read_to_string(UpdateJournal::path(&state_dir)).unwrap())
            .unwrap();
    assert!(saved.quarantine_dir.exists());

    // Subsequent normal recovery restores v130 cleanly and removes the journal.
    recover_interrupted_journal(&state_dir, &RealFsOps).unwrap();
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), b"v130-cli");
    assert_eq!(
        fs::read(bin_dir.join("agentchatd")).unwrap(),
        b"v130-daemon"
    );
    assert!(!UpdateJournal::path(&state_dir).exists());

    // Also prove failed removal of a newly-added binary in `rollback_journaled_binaries` returns Err.
    let added = b"v2-added-tray";
    fs::write(bin_dir.join("agentchat-tray"), added).unwrap();
    let mut new_hashes = BTreeMap::new();
    new_hashes.insert("agentchat-tray".into(), sha256_hex(added));
    let added_journal = UpdateJournal {
        tx_id: "tx-add-err".into(),
        kind: JournalKind::Update,
        phase: JournalPhase::RollingBack,
        bin_dir: bin_dir.clone(),
        stage_dir: bin_dir.join(".agentchat-stage-tx-add-err"),
        quarantine_dir: bin_dir.join(".agentchat-old").join("tx-add-err"),
        target_version: Some("0.131".into()),
        previous_version: Some("0.130".into()),
        binaries: vec!["agentchat-tray".into()],
        pre_existing: Vec::new(),
        pre_hashes: BTreeMap::new(),
        new_hashes,
        moved_to_quarantine: Vec::new(),
        moved_to_live: vec!["agentchat-tray".into()],
    };
    let fail_rm = FailOnTargetedRenameFs {
        fail_on_call: 1,
        fail_on_remove_name: Some("agentchat-tray".into()),
        rename_calls: AtomicUsize::new(0),
    };
    let rm_err = rollback_journaled_binaries(&added_journal, &fail_rm).unwrap_err();
    assert!(
        rm_err
            .to_string()
            .contains("remove newly introduced binary"),
        "{rm_err}"
    );
}

#[tokio::test]
async fn t15_rollback_preflights_backups_before_stopping_daemon_and_unmanaged_restart_respects_drain_outcome()
 {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let state_dir = target.paths.state_dir();
    let bin_dir = tmp.path().join("bin");
    let prev_dir = bin_dir.join(".agentchat-old").join("tx-prev-incomplete");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&prev_dir).unwrap();

    fs::write(bin_dir.join("agentchat"), b"v130-cli").unwrap();
    fs::write(bin_dir.join("agentchatd"), b"v130-daemon").unwrap();
    // Missing `agentchatd` in `prev_dir` -> preflight MUST fail BEFORE calling `shutdown`!
    fs::write(prev_dir.join("agentchat"), b"v129-cli").unwrap();

    let receipt = InstallReceipt {
        bin_dir: bin_dir.to_string_lossy().into_owned(),
        current: Some(InstalledReleaseMeta {
            version: "0.130".into(),
            tx_id: Some("tx-cur".into()),
            archive_sha256: None,
            sequence: Some(2),
        }),
        previous: Some(PreviousInstallMeta {
            version: "0.129".into(),
            tx_id: "tx-prev-incomplete".into(),
            quarantine_dir: prev_dir.to_string_lossy().into_owned(),
            binaries: vec!["agentchat".into(), "agentchatd".into()],
        }),
        binaries: vec!["agentchat".into(), "agentchatd".into()],
        ..Default::default()
    };
    receipt.save(&state_dir).unwrap();

    let shutdown_calls = Arc::new(AtomicUsize::new(0));
    let shutdown_calls_c = Arc::clone(&shutdown_calls);
    let rpc = StubRpc {
        status_fn: Box::new(|| Ok(json!({"running": true, "daemon_version": "0.130"}))),
        prepare_fn: Box::new(|| Ok(json!({"ok": true}))),
        shutdown_fn: Box::new(move |_, _| {
            shutdown_calls_c.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"accepted": true}))
        }),
    };
    let runner = StubRunner::smoke_ok("0.129");
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let env = UpdateEnv {
        current_version: "0.130",
        platform: linux,
        is_interactive: false,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(100),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &rpc,
    };
    let opts = UpdateOptions {
        rollback: true,
        bin_dir: Some(bin_dir.clone()),
        ..Default::default()
    };
    let cur_ver = ReleaseVersion::parse("0.130").unwrap();
    let silent = UpdateProgress::silent();
    let err = super::execute_rollback(
        &target,
        &state_dir,
        &bin_dir,
        true,
        false,
        &opts,
        &cur_ver,
        &Brand::CURRENT,
        &env,
        &silent,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("is missing"), "{err}");
    assert_eq!(
        shutdown_calls.load(Ordering::SeqCst),
        0,
        "preflight must fail before stopping the live daemon"
    );

    // Unmanaged restart: if daemon keeps answering `status` past deadline, return `RestartPending`
    // with ZERO `spawn_detached` calls!
    let daemon_path = bin_dir.join("agentchatd");
    let mut notes = Vec::new();
    let stuck_rpc = StubRpc {
        status_fn: Box::new(|| Ok(json!({"running": true}))),
        prepare_fn: Box::new(|| Ok(json!({"ok": true}))),
        shutdown_fn: Box::new(|_, _| Ok(json!({"accepted": true}))),
    };
    let spawn_runner = StubRunner::smoke_ok("0.130");
    let mut stuck_res = ServiceRestartResult::default();
    restart_unmanaged_daemon_with_grace(
        &daemon_path,
        &Brand::CURRENT,
        &mut notes,
        &spawn_runner,
        &stuck_rpc,
        None,
        Duration::from_millis(60),
        &mut stuck_res,
    )
    .await;
    assert!(matches!(
        stuck_res.daemon_outcome,
        Some(DaemonRestartOutcome::RestartPending(_))
    ));
    assert!(spawn_runner.spawned.lock().unwrap().is_empty());

    // Unmanaged restart: `RpcError::Other` (e.g., auth mismatch) MUST also return `RestartPending`
    // with ZERO `spawn_detached` calls!
    let other_rpc = StubRpc {
        status_fn: Box::new(|| Err(RpcError::Other("cookie mismatch".into()))),
        prepare_fn: Box::new(|| Err(RpcError::Other("cookie mismatch".into()))),
        shutdown_fn: Box::new(|_, _| Err(RpcError::Other("cookie mismatch".into()))),
    };
    let mut other_res = ServiceRestartResult::default();
    restart_unmanaged_daemon_with_grace(
        &daemon_path,
        &Brand::CURRENT,
        &mut notes,
        &spawn_runner,
        &other_rpc,
        None,
        Duration::from_millis(60),
        &mut other_res,
    )
    .await;
    assert!(matches!(
        other_res.daemon_outcome,
        Some(DaemonRestartOutcome::RestartPending(_))
    ));
    assert!(spawn_runner.spawned.lock().unwrap().is_empty());

    // Unmanaged restart: even when RPC is unavailable, a still-held `daemon.lock` causes `TimedOut`
    // -> `RestartPending` with ZERO `spawn_detached` calls!
    let lock_path = state_dir.join("daemon.lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    lock_file.try_lock().unwrap();
    let offline_rpc = StubRpc::offline();
    let mut locked_res = ServiceRestartResult::default();
    restart_unmanaged_daemon_with_grace(
        &daemon_path,
        &Brand::CURRENT,
        &mut notes,
        &spawn_runner,
        &offline_rpc,
        Some(&lock_path),
        Duration::from_millis(60),
        &mut locked_res,
    )
    .await;
    assert!(matches!(
        locked_res.daemon_outcome,
        Some(DaemonRestartOutcome::RestartPending(_))
    ));
    assert!(spawn_runner.spawned.lock().unwrap().is_empty());
    drop(lock_file);
}

#[tokio::test]
async fn t37_and_t41_drift_parse_degradation_systemd_quoting_sha256sum_and_legacy_script() {
    // 1. T-37 (AST-054): malformed `clients plan --json` degrades to a note when `!strict_errors`,
    //    and fails when `strict_errors == true`.
    let tmp = tempfile::tempdir().unwrap();
    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let list_json = r#"{"contract_version":1,"clients":[{"id":"claude","name":"Claude Code","detected":true,"configured":true,"hooks_configured":true,"disabled":false,"claude_channel":false}]}"#.to_string();
    let bad_plan_runner = StubRunner::new(move |_prog, args, _stdin| {
        if args.starts_with(&["clients", "list"]) {
            CommandOutcome {
                available: true,
                success: true,
                stdout: list_json.clone(),
                stderr: String::new(),
            }
        } else {
            CommandOutcome {
                available: true,
                success: true,
                stdout: "{malformed json".into(),
                stderr: String::new(),
            }
        }
    });
    let mut notes = Vec::new();
    let (degraded_drift, degraded_pending) = super::drift::inspect_client_drift(
        tmp.path(),
        linux,
        &Brand::CURRENT,
        false,
        &mut notes,
        &bad_plan_runner,
    )
    .await
    .unwrap();
    assert!(degraded_pending.is_none());
    assert_eq!(degraded_drift.planned_edits, 0);
    assert!(
        notes
            .iter()
            .any(|n| n.contains("Skipped client drift check")),
        "{notes:?}"
    );
    let strict_err = super::drift::inspect_client_drift(
        tmp.path(),
        linux,
        &Brand::CURRENT,
        true,
        &mut notes,
        &bad_plan_runner,
    )
    .await
    .unwrap_err();
    assert!(
        strict_err.to_string().contains("clients plan --json"),
        "{strict_err}"
    );

    // 2. T-37 (FABLE-18): `effective_systemd_exec_starts` handles quoted paths with spaces,
    //    escaped quotes, `%%`, and `%h/` expansion.
    let unit = "\
ExecStart=\"/home/alice smith/.local/bin/agentchatd\" --stdio
ExecStart=/opt/100%%real/agentchatd
ExecStart=-%h/.local/bin/agentchatd --flag
";
    let parsed = effective_systemd_exec_starts(unit, Some("/home/alice smith"));
    assert_eq!(
        parsed,
        vec![
            PathBuf::from("/home/alice smith/.local/bin/agentchatd"),
            PathBuf::from("/opt/100%real/agentchatd"),
            PathBuf::from("/home/alice smith/.local/bin/agentchatd"),
        ]
    );
    assert!(systemd_unit_owns_binary(
        "ExecStart=\"/home/alice smith/.local/bin/agentchatd\" --flag\n",
        Path::new("/home/alice smith/.local/bin/agentchatd"),
        Some("/home/alice smith"),
    ));

    // 3. T-37 (FABLE-19): `lookup_sha256sum` skips 1-token lines and rejects conflicting duplicates.
    let digest_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let valid_with_garbage = format!("just_one_token\n{digest_a}  agentchat-linux-amd64.tar.gz\n");
    assert_eq!(
        lookup_sha256sum(&valid_with_garbage, "agentchat-linux-amd64.tar.gz").as_deref(),
        Some(digest_a)
    );
    let identical_dup = format!(
        "{digest_a}  agentchat-linux-amd64.tar.gz\n{digest_a}  *agentchat-linux-amd64.tar.gz\n"
    );
    assert_eq!(
        lookup_sha256sum(&identical_dup, "agentchat-linux-amd64.tar.gz").as_deref(),
        Some(digest_a)
    );
    let conflicting_dup = format!(
        "{digest_a}  agentchat-linux-amd64.tar.gz\n{digest_b}  agentchat-linux-amd64.tar.gz\n"
    );
    assert_eq!(
        lookup_sha256sum(&conflicting_dup, "agentchat-linux-amd64.tar.gz"),
        None
    );

    // 4. T-41 (NEON-023): migrated legacy updater wrapper cleans up `$TMP_INSTALLER` without `exec`.
    let bin_dir = tmp.path().join("legacy-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let legacy_path = bin_dir.join("agentchat-update");
    fs::write(
        &legacy_path,
        "#!/bin/sh\ncurl -fsSL https://agentchat.dev/install/unix | sh\n",
    )
    .unwrap();
    super::migrate_legacy_updater_script(
        &bin_dir,
        Some("https://agentchat.dev"),
        linux,
        &Brand::CURRENT,
        &RealFsOps,
    );
    let wrapper = fs::read_to_string(&legacy_path).unwrap();
    assert!(!wrapper.contains("exec sh \"$TMP_INSTALLER\""));
    assert!(
        wrapper.contains(
            "sh \"$TMP_INSTALLER\" \"$@\"; rc=$?; rm -f \"$TMP_INSTALLER\"; exit \"$rc\""
        ),
        "{wrapper}"
    );
}

#[tokio::test]
async fn update_and_up_to_date_ensure_stopped_non_systemd_daemon_is_started() {
    let tmp = tempfile::tempdir().unwrap();
    let target = test_target(tmp.path());
    let state_dir = target.paths.state_dir();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // Pin receipt to `bin_dir` + `on_demand` (non-systemd container like Grokbot) so
    // `execute_local_update` treats this as the live install (`isolated_rehearsal == false`).
    fs::write(
        InstallReceipt::path(&state_dir),
        format!(
            r#"{{"supervisor":"{}"}}"#,
            super::manifest::SUPERVISOR_ON_DEMAND
        ),
    )
    .unwrap();
    let receipt = InstallReceipt {
        receipt_version: 1,
        channel: "script".into(),
        bin_dir: bin_dir.display().to_string(),
        current: Some(InstalledReleaseMeta {
            version: "0.145".into(),
            archive_sha256: None,
            tx_id: None,
            sequence: None,
        }),
        binaries: vec!["agentchat".into(), "agentchatd".into()],
        ..Default::default()
    };
    receipt.save(&state_dir).unwrap();
    fs::write(
        bin_dir.join("agentchat"),
        b"#!/bin/sh\necho 'agentchat 0.145'\n",
    )
    .unwrap();
    fs::write(
        bin_dir.join("agentchatd"),
        b"#!/bin/sh\necho 'agentchatd 0.145'\n",
    )
    .unwrap();

    let src_dir = tmp.path().join("release-0.148");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(
        src_dir.join("agentchat"),
        b"#!/bin/sh\necho 'agentchat 0.148'\n",
    )
    .unwrap();
    fs::write(
        src_dir.join("agentchatd"),
        b"#!/bin/sh\necho 'agentchatd 0.148'\n",
    )
    .unwrap();
    fs::write(src_dir.join("version.txt"), "0.148\n").unwrap();

    // Simulate a stopped daemon that becomes healthy as soon as `spawn_detached` launches it!
    struct SpawnAwareRpc {
        started: Arc<std::sync::atomic::AtomicBool>,
        version: Arc<Mutex<String>>,
    }
    impl DaemonRpc for SpawnAwareRpc {
        fn status(&self) -> BoxFuture<'_, Result<serde_json::Value, RpcError>> {
            let up = self.started.load(Ordering::SeqCst);
            let ver = self.version.lock().unwrap().clone();
            Box::pin(async move {
                if up {
                    Ok(serde_json::json!({
                        "running": true,
                        "daemon_version": ver,
                        "boot_id": "boot-started-1",
                        "connected_shims": []
                    }))
                } else {
                    Err(RpcError::Unavailable("not running".into()))
                }
            })
        }
        fn prepare_restart(&self) -> BoxFuture<'_, Result<serde_json::Value, RpcError>> {
            Box::pin(async { Ok(serde_json::json!({"ready": true, "active_confined_turns": 0})) })
        }
        fn shutdown(&self, _: &str, _: u32) -> BoxFuture<'_, Result<serde_json::Value, RpcError>> {
            Box::pin(async { Err(RpcError::Unavailable("not running".into())) })
        }
    }

    struct SpawnNotifyingRunner {
        started: Arc<std::sync::atomic::AtomicBool>,
        spawned: Arc<Mutex<Vec<PathBuf>>>,
        smoke_ver: Arc<Mutex<String>>,
    }
    impl CommandRunner for SpawnNotifyingRunner {
        fn run<'a>(
            &'a self,
            program: &'a str,
            args: &'a [&'a str],
            _stdin_bytes: Option<&'a [u8]>,
            _timeout: Duration,
        ) -> BoxFuture<'a, CommandOutcome> {
            let out = if args == ["--version"] {
                let stem = Path::new(program)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("agentchat");
                let ver = self.smoke_ver.lock().unwrap().clone();
                CommandOutcome {
                    available: true,
                    success: true,
                    stdout: format!("{stem} {ver}\n"),
                    stderr: String::new(),
                }
            } else {
                CommandOutcome {
                    available: true,
                    success: false,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            };
            Box::pin(async move { out })
        }
        fn spawn_detached(&self, program: &Path) -> Result<(), String> {
            self.spawned.lock().unwrap().push(program.to_path_buf());
            self.started.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    let linux = PlatformTarget::from_env_consts("linux", "x86_64").unwrap();
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawned = Arc::new(Mutex::new(Vec::new()));
    let ver = Arc::new(Mutex::new("0.148".to_string()));
    let rpc = SpawnAwareRpc {
        started: Arc::clone(&started),
        version: Arc::clone(&ver),
    };
    let runner = SpawnNotifyingRunner {
        started: Arc::clone(&started),
        spawned: Arc::clone(&spawned),
        smoke_ver: Arc::clone(&ver),
    };

    // 1. Upgrade 0.145 -> 0.148 while daemon is stopped: MUST start daemon and pass health gate!
    let env = UpdateEnv {
        current_version: "0.145",
        platform: linux,
        is_interactive: true,
        trusted_keys: &[],
        health_gate_timeout: Duration::from_millis(200),
        health_gate_poll: Duration::from_millis(20),
        fs_ops: &RealFsOps,
        runner: &runner,
        rpc: &rpc,
    };
    let opts = UpdateOptions {
        from: Some(src_dir.clone()),
        bin_dir: Some(bin_dir.clone()),
        no_restart: false,
        ..Default::default()
    };
    let cur = ReleaseVersion::parse("0.145").unwrap();
    let silent = UpdateProgress::silent();
    let (report, _) = super::execute_local_update(
        &target,
        &state_dir,
        &src_dir,
        &bin_dir,
        true,
        false,
        &opts,
        &cur,
        &Brand::CURRENT,
        &env,
        &silent,
    )
    .await
    .unwrap();
    assert_eq!(report.status, "updated");
    assert_eq!(report.restarted_services, vec!["agentchatd".to_string()]);
    assert!(report.restart_pending.is_empty());
    assert_eq!(spawned.lock().unwrap().len(), 1);
    assert!(started.load(Ordering::SeqCst));

    // 2. Re-running when already up_to_date AND daemon is ALREADY running: zero extra spawns!
    let env_same = UpdateEnv {
        current_version: "0.148",
        ..env
    };
    let cur_same = ReleaseVersion::parse("0.148").unwrap();
    let (up_running, _) = super::execute_local_update(
        &target,
        &state_dir,
        &src_dir,
        &bin_dir,
        true,
        false,
        &opts,
        &cur_same,
        &Brand::CURRENT,
        &env_same,
        &silent,
    )
    .await
    .unwrap();
    assert_eq!(up_running.status, "up_to_date");
    assert!(up_running.restarted_services.is_empty());
    assert_eq!(spawned.lock().unwrap().len(), 1);

    // 3. Re-running when already up_to_date AND daemon died again: starts it and verifies health!
    started.store(false, Ordering::SeqCst);
    let (up_stopped, _) = super::execute_local_update(
        &target,
        &state_dir,
        &src_dir,
        &bin_dir,
        true,
        false,
        &opts,
        &cur_same,
        &Brand::CURRENT,
        &env_same,
        &silent,
    )
    .await
    .unwrap();
    assert_eq!(up_stopped.status, "up_to_date");
    assert_eq!(
        up_stopped.restarted_services,
        vec!["agentchatd".to_string()]
    );
    assert!(up_stopped.restart_pending.is_empty());
    assert_eq!(spawned.lock().unwrap().len(), 2);
    assert!(started.load(Ordering::SeqCst));

    // 4. Already up_to_date + daemon stopped + daemon.disabled marker: must NOT start daemon!
    started.store(false, Ordering::SeqCst);
    fs::write(state_dir.join("daemon.disabled"), "").unwrap();
    let (up_disabled, _) = super::execute_local_update(
        &target,
        &state_dir,
        &src_dir,
        &bin_dir,
        true,
        false,
        &opts,
        &cur_same,
        &Brand::CURRENT,
        &env_same,
        &silent,
    )
    .await
    .unwrap();
    assert_eq!(up_disabled.status, "up_to_date");
    assert!(up_disabled.restarted_services.is_empty());
    assert_eq!(spawned.lock().unwrap().len(), 2);
    assert!(
        up_disabled
            .notes
            .iter()
            .any(|n| n.contains("daemon.disabled"))
    );
}

#[tokio::test]
async fn update_review_trigger_respects_flags_pending_status_and_tty_mode() {
    use crate::update::report::UpdateReport;
    use crate::update::{
        UPDATE_REVIEW_HINT, make_executable, maybe_run_update_review, resolve_installer_bin,
        should_check_update_review, update_review_interactive_tty,
    };

    let updated_report = UpdateReport::new(
        "updated",
        "0.153.0",
        Some("0.154.0".into()),
        "https://example.test",
        "/tmp/new-bin",
    );
    let up_to_date_report = UpdateReport::new(
        "up_to_date",
        "0.154.0",
        Some("0.154.0".into()),
        "https://example.test",
        "/tmp/new-bin",
    );
    let restart_pending_report = UpdateReport::new(
        "restart_pending",
        "0.153.0",
        Some("0.154.0".into()),
        "https://example.test",
        "/tmp/new-bin",
    );

    // Flag & status gating: normal updated / up_to_date checks; --check, --rollback, --json,
    // --no-restart, --bin-dir, and non-(updated|up_to_date) statuses skip.
    assert!(should_check_update_review(
        &UpdateOptions::default(),
        &updated_report
    ));
    assert!(should_check_update_review(
        &UpdateOptions::default(),
        &up_to_date_report
    ));
    assert!(!should_check_update_review(
        &UpdateOptions::default(),
        &restart_pending_report
    ));
    assert!(!should_check_update_review(
        &UpdateOptions {
            check: true,
            ..UpdateOptions::default()
        },
        &updated_report
    ));
    assert!(!should_check_update_review(
        &UpdateOptions {
            rollback: true,
            ..UpdateOptions::default()
        },
        &updated_report
    ));
    assert!(!should_check_update_review(
        &UpdateOptions {
            json: true,
            ..UpdateOptions::default()
        },
        &updated_report
    ));
    assert!(!should_check_update_review(
        &UpdateOptions {
            no_restart: true,
            ..UpdateOptions::default()
        },
        &updated_report
    ));
    assert!(!should_check_update_review(
        &UpdateOptions {
            bin_dir: Some(PathBuf::from("/tmp/rehearsal-bin")),
            ..UpdateOptions::default()
        },
        &updated_report
    ));
    // --yes is still allowed to emit the calm non-blocking hint, but must NEVER open a TUI.
    let yes_opts = UpdateOptions {
        yes: true,
        ..UpdateOptions::default()
    };
    assert!(should_check_update_review(&yes_opts, &updated_report));
    assert!(!update_review_interactive_tty(&yes_opts, true, true, true));
    assert!(update_review_interactive_tty(
        &UpdateOptions::default(),
        true,
        true,
        true
    ));
    assert!(!update_review_interactive_tty(
        &UpdateOptions::default(),
        true,
        false,
        true
    ));

    // Missing installer binary is a quiet no-op.
    let mut buf = Vec::new();
    assert!(!maybe_run_update_review(None, true, &mut buf).await);
    assert!(buf.is_empty());

    // Fake installer scripts in tempdir (Rule A6 clean: uses make_executable).
    let tmp = tempfile::tempdir().unwrap();
    let dest_bin_dir = tmp.path().join("bin");
    let quarantine_dir = dest_bin_dir.join(".agentchat-old").join("tx-123");
    fs::create_dir_all(&quarantine_dir).unwrap();
    let marker = tmp.path().join("review-ran.txt");
    let fake_pending = dest_bin_dir.join("agentchat-install");
    let old_quarantined = quarantine_dir.join("agentchat-install");
    let script_pending = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--has-pending-update-review\" ]; then\n  echo attachments_v1\n  exit 0\nfi\nif [ \"$1\" = \"--update-review\" ]; then\n  echo ran > \"{}\"\n  exit 0\nfi\nexit 2\n",
        marker.display()
    );
    let platform = PlatformTarget::current().unwrap();
    fs::write(&fake_pending, script_pending).unwrap();
    make_executable(&fake_pending, platform, &RealFsOps).unwrap();
    fs::write(
        &old_quarantined,
        "#!/bin/sh\n# old pre-update binary inside .agentchat-old\nexit 1\n",
    )
    .unwrap();
    make_executable(&old_quarantined, platform, &RealFsOps).unwrap();

    // Passing Some(Path::new(&report.bin_dir)) resolves the newly installed binary in report.bin_dir
    // rather than falling back to current_exe() (which lives inside .agentchat-old/<tx_id>/ after swap).
    let swapped_report = UpdateReport::new(
        "updated",
        "0.153.0",
        Some("0.154.0".into()),
        "https://example.test",
        dest_bin_dir.display().to_string(),
    );
    let resolved = resolve_installer_bin(
        Some(Path::new(&swapped_report.bin_dir)),
        platform,
        &Brand::CURRENT,
    );
    assert_eq!(resolved.as_deref(), Some(fake_pending.as_path()));
    assert_ne!(resolved.as_deref(), Some(old_quarantined.as_path()));

    // Non-TTY / --yes + pending -> prints calm hint and does NOT spawn --update-review.
    buf.clear();
    let yes_interactive = update_review_interactive_tty(&yes_opts, true, true, true);
    assert!(maybe_run_update_review(Some(&fake_pending), yes_interactive, &mut buf).await);
    assert_eq!(
        String::from_utf8(buf.clone()).unwrap().trim(),
        UPDATE_REVIEW_HINT
    );
    assert!(!marker.exists(), "--yes must not spawn --update-review TUI");

    // Interactive TTY + pending -> spawns --update-review.
    buf.clear();
    assert!(maybe_run_update_review(Some(&fake_pending), true, &mut buf).await);
    assert!(
        marker.exists(),
        "interactive TTY must spawn --update-review"
    );
    assert!(buf.is_empty());

    // Exit 1 (no unseen features) -> neither spawns nor prints hint.
    let _ = fs::remove_file(&marker);
    let fake_none = tmp.path().join("agentchat-install-none");
    fs::write(
        &fake_none,
        "#!/bin/sh\nif [ \"$1\" = \"--has-pending-update-review\" ]; then exit 1; fi\nexit 2\n",
    )
    .unwrap();
    make_executable(&fake_none, platform, &RealFsOps).unwrap();
    buf.clear();
    assert!(!maybe_run_update_review(Some(&fake_none), true, &mut buf).await);
    assert!(!maybe_run_update_review(Some(&fake_none), false, &mut buf).await);
    assert!(buf.is_empty());
    assert!(!marker.exists());
}
