use std::collections::HashMap;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::boot_guard::{StartupOutcome, load_state as load_guard, startup_check_with_replacer};
use crate::handoff::{
    ApplyLimits, ApplyPlatform, acknowledge_whats_new, apply_staged_update_with_platform,
    find_valid_rollback_snapshot, load_pending_release, load_skipped_version, load_staged_update,
    load_whats_new, perform_manual_rollback_with_platform, stage_package, staged_manifest_path,
    whats_new_should_show,
};
use crate::model::{
    ReleaseNoteSection, StageProgress, UPDATE_CONTRACT_VERSION, UPDATE_MANIFEST_SCHEMA,
    UpdateManifest,
};
use crate::package::extract_package_zip;
use crate::test_http::{MockHttpRequest, MockHttpResponse, MockHttpServer};
use crate::test_zip::{TestZipEntry, build_zip, valid_package_bytes, valid_package_entries};
use crate::{CheckErrorKind, CheckOutcome, UpdateEngine, UpdateMode, UpdateTrack, sha256_hex};

fn temp_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "weir-package-e2e-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&root).expect("create test root");
    root
}

#[derive(Default)]
struct RecordingPlatform {
    synced: Vec<String>,
    launched: Vec<PathBuf>,
}

impl ApplyPlatform for RecordingPlatform {
    fn sync_installed_version(&mut self, install_root: &Path, version: &str) -> Result<(), String> {
        if !install_root.join(".portable").is_file() {
            self.synced.push(version.to_string());
        }
        Ok(())
    }

    fn launch_new_application(&mut self, exe: &Path, _home: &Path) -> Result<(), String> {
        self.launched.push(exe.to_path_buf());
        Ok(())
    }
}

fn fast_limits() -> ApplyLimits {
    ApplyLimits {
        lock_attempts: 2,
        lock_backoff_ms: 1,
        wait_parent_ms: 0,
        supervisor_wait_ms: 0,
    }
}

struct MockFeed {
    routes: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
    requests: Arc<StdMutex<Vec<String>>>,
    server: MockHttpServer,
}

impl MockFeed {
    fn start<F>(build_routes: F) -> Self
    where
        F: FnOnce(&str) -> HashMap<String, Vec<u8>>,
    {
        let routes = Arc::new(StdMutex::new(HashMap::new()));
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let routes_for_build = Arc::clone(&routes);
        let routes_for_handler = Arc::clone(&routes);
        let requests_for_handler = Arc::clone(&requests);
        let server = MockHttpServer::start(move |base| {
            *routes_for_build.lock().expect("routes") = build_routes(base);
            let routes = Arc::clone(&routes_for_handler);
            let requests = Arc::clone(&requests_for_handler);
            move |request: &MockHttpRequest| {
                requests
                    .lock()
                    .expect("requests")
                    .push(request.path.clone());
                match routes.lock().expect("routes").get(&request.path) {
                    Some(body) => MockHttpResponse::new(200, body.clone()),
                    None => MockHttpResponse::new(404, Vec::new()),
                }
            }
        });
        Self {
            routes,
            requests,
            server,
        }
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    fn set_route(&self, path: &str, body: Vec<u8>) {
        self.routes
            .lock()
            .expect("routes")
            .insert(path.to_string(), body);
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("requests").clone()
    }

    fn clear_requests(&self) {
        self.requests.lock().expect("requests").clear();
    }
}

fn sign_bytes(pair: &minisign::KeyPair, bytes: &[u8]) -> String {
    minisign::sign(
        None,
        &pair.sk,
        std::io::Cursor::new(bytes),
        None,
        Some("weir release asset"),
    )
    .expect("sign bytes")
    .into_string()
}

struct ReleaseFixture {
    feed: MockFeed,
    public_key: String,
    lang: String,
    version: String,
    package_sha256: String,
    manifest_path: String,
}

fn release_fixture(
    version: &str,
    ui_bytes: &[u8],
    core_bytes: &[u8],
    schema: u32,
    min_contract: u32,
) -> ReleaseFixture {
    let lang = weir_contract::build_info::LANG_CODE.to_string();
    let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("generate keypair");
    let public_key = pair.pk.to_box().expect("public key").into_string();
    let package_bytes = valid_package_bytes(ui_bytes, core_bytes, &[]);
    let package_sha256 = sha256_hex(&package_bytes);
    let ui_sig = sign_bytes(&pair, ui_bytes);
    let core_sig = sign_bytes(&pair, core_bytes);
    let version_for_manifest = version.to_string();
    let lang_for_manifest = lang.clone();
    let sha_for_manifest = package_sha256.clone();
    let ui_owned = ui_bytes.to_vec();
    let core_owned = core_bytes.to_vec();
    let package_for_routes = package_bytes.clone();
    let feed = MockFeed::start(move |base| {
        let asset = |url: String, bytes: &[u8], signature: &str| {
            serde_json::json!({
                "url": url,
                "sha256": sha256_hex(bytes),
                "size": bytes.len(),
                "signature": signature,
            })
        };
        let base_assets = format!("{base}/assets");
        let ui_url = format!("{base_assets}/Weir-{lang_for_manifest}.exe");
        let core_url = format!("{base_assets}/mihomo.exe");
        let package_url = format!("{base_assets}/Weir-{lang_for_manifest}-portable.zip");
        let route_package = format!("/assets/Weir-{lang_for_manifest}-portable.zip");
        let manifest_path = format!("/stable/update-manifest-{lang_for_manifest}.json");
        let notes = format!("Weir {version_for_manifest} (stable, {lang_for_manifest})");
        let package_size = package_for_routes.len();
        let manifest = serde_json::json!({
            "schema": schema,
            "min_contract": min_contract,
            "core_recommended": "v1.19.35",
            "channels": {
                "stable": {
                    "version": version_for_manifest,
                    "published_at": "2026-12-25T00:00:00Z",
                    "notes": notes,
                    "lang": lang_for_manifest,
                    "ui": asset(ui_url, &ui_owned, &ui_sig),
                    "core": asset(core_url, &core_owned, &core_sig),
                    "package": {
                        "url": package_url,
                        "sha256": sha_for_manifest,
                        "size": package_size,
                    },
                }
            }
        });
        let manifest = serde_json::to_vec(&manifest).expect("serialize manifest");
        let signature = sign_bytes(&pair, &manifest);
        let mut routes = HashMap::new();
        routes.insert(manifest_path.clone(), manifest);
        routes.insert(format!("{manifest_path}.minisig"), signature.into_bytes());
        routes.insert(route_package, package_for_routes);
        routes
    });
    let manifest_path = format!("/stable/update-manifest-{lang}.json");
    ReleaseFixture {
        feed,
        public_key,
        lang,
        version: version.to_string(),
        package_sha256,
        manifest_path,
    }
}

fn seed_install(root: &Path, portable: bool, old_ui: &[u8], old_core: &[u8]) -> PathBuf {
    fs::create_dir_all(root.join("bin")).expect("create bin");
    fs::create_dir_all(root.join("runtime")).expect("create runtime");
    fs::write(root.join("Weir.exe"), old_ui).expect("write old ui");
    fs::write(
        root.join("Uninstall.exe"),
        b"installer-uninstaller-sentinel",
    )
    .expect("write root uninstaller");
    fs::write(
        root.join("runtime").join("settings.json"),
        b"{\"dark\":true}",
    )
    .expect("write settings sentinel");
    for (name, data) in [
        ("weir.exe", b"old-cli".as_slice()),
        ("mihomo.exe", old_core),
        ("weir-tun-service.exe", b"old-tun-service".as_slice()),
        (
            "weir-tun-service-install.exe",
            b"old-tun-install".as_slice(),
        ),
        (
            "weir-tun-service-uninstall.exe",
            b"old-tun-uninstall".as_slice(),
        ),
        ("weir-uninstall.exe", b"old-bin-uninstaller".as_slice()),
    ] {
        fs::write(root.join("bin").join(name), data).expect("write old bin");
    }
    if portable {
        fs::write(root.join(".portable"), b"weir-portable-v1").expect("write portable marker");
    }
    root.join("runtime").to_path_buf()
}

fn dev_release_fixture(
    version: &str,
    ui_bytes: &[u8],
    core_bytes: &[u8],
    release_notes: Vec<ReleaseNoteSection>,
) -> ReleaseFixture {
    let lang = weir_contract::build_info::LANG_CODE.to_string();
    let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("generate keypair");
    let public_key = pair.pk.to_box().expect("public key").into_string();
    let package_bytes = valid_package_bytes(ui_bytes, core_bytes, &[]);
    let package_sha256 = sha256_hex(&package_bytes);
    let ui_sig = sign_bytes(&pair, ui_bytes);
    let core_sig = sign_bytes(&pair, core_bytes);
    let version_for_manifest = version.to_string();
    let lang_for_manifest = lang.clone();
    let sha_for_manifest = package_sha256.clone();
    let ui_owned = ui_bytes.to_vec();
    let core_owned = core_bytes.to_vec();
    let package_for_routes = package_bytes.clone();
    let notes_for_manifest = release_notes;
    let feed = MockFeed::start(move |base| {
        let asset = |url: String, bytes: &[u8], signature: &str| {
            serde_json::json!({
                "url": url,
                "sha256": sha256_hex(bytes),
                "size": bytes.len(),
                "signature": signature,
            })
        };
        let base_assets = format!("{base}/assets");
        let ui_url = format!("{base_assets}/Weir-{lang_for_manifest}.exe");
        let core_url = format!("{base_assets}/mihomo.exe");
        let package_url = format!("{base_assets}/Weir-{lang_for_manifest}-portable.zip");
        let route_package = format!("/assets/Weir-{lang_for_manifest}-portable.zip");
        let manifest_path = format!("/dev/update-manifest-{lang_for_manifest}.json");
        let notes = format!("Weir {version_for_manifest} (dev, {lang_for_manifest})");
        let package_size = package_for_routes.len();
        let manifest = serde_json::json!({
            "schema": UPDATE_MANIFEST_SCHEMA,
            "min_contract": UPDATE_CONTRACT_VERSION,
            "core_recommended": "v1.19.35",
            "release_notes": notes_for_manifest,
            "channels": {
                "dev": {
                    "version": version_for_manifest,
                    "published_at": "2026-12-25T00:00:00Z",
                    "notes": notes,
                    "lang": lang_for_manifest,
                    "ui": asset(ui_url, &ui_owned, &ui_sig),
                    "core": asset(core_url, &core_owned, &core_sig),
                    "package": {
                        "url": package_url,
                        "sha256": sha_for_manifest,
                        "size": package_size,
                    },
                }
            }
        });
        let manifest = serde_json::to_vec(&manifest).expect("serialize dev manifest");
        let signature = sign_bytes(&pair, &manifest);
        let mut routes = HashMap::new();
        routes.insert(manifest_path.clone(), manifest);
        routes.insert(format!("{manifest_path}.minisig"), signature.into_bytes());
        routes.insert(route_package, package_for_routes);
        routes
    });
    let manifest_path = format!("/dev/update-manifest-{lang}.json");
    ReleaseFixture {
        feed,
        public_key,
        lang,
        version: version.to_string(),
        package_sha256,
        manifest_path,
    }
}

fn dev_engine_for(root: &Path, fixture: &ReleaseFixture, current_version: &str) -> UpdateEngine {
    UpdateEngine {
        home: root.join("runtime"),
        feed_url: String::new(),
        feed_dev: Some(fixture.feed.url(&fixture.manifest_path)),
        feed_stable: None,
        feed_nightly: None,
        current_version: current_version.to_string(),
        current_track: Some(UpdateTrack::Dev),
        public_key: fixture.public_key.clone(),
        exe: root.join("Weir.exe"),
    }
}

fn sample_release_notes() -> Vec<ReleaseNoteSection> {
    vec![
        ReleaseNoteSection {
            title: "New".into(),
            items: vec!["Structured release notes in signed manifests".into()],
        },
        ReleaseNoteSection {
            title: "Fixes".into(),
            items: vec!["Rollback restores the complete previous package".into()],
        },
    ]
}

fn engine_for(root: &Path, fixture: &ReleaseFixture, current_version: &str) -> UpdateEngine {
    UpdateEngine {
        home: root.join("runtime"),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: Some(fixture.feed.url(&fixture.manifest_path)),
        feed_nightly: None,
        current_version: current_version.to_string(),
        current_track: Some(UpdateTrack::Stable),
        public_key: fixture.public_key.clone(),
        exe: root.join("Weir.exe"),
    }
}

fn stage_fixture(root: &Path, fixture: &ReleaseFixture, current_version: &str) -> UpdateEngine {
    let engine = engine_for(root, fixture, current_version);
    let outcome = engine.check(UpdateTrack::Stable, UpdateMode::Auto, None);
    assert!(matches!(outcome, CheckOutcome::Ready { .. }));
    assert!(staged_manifest_path(&root.join("runtime")).is_file());
    engine
}

fn assert_bin_matches_package(root: &Path, core_bytes: &[u8]) {
    assert_eq!(
        fs::read(root.join("bin").join("weir.exe")).expect("read bin weir"),
        b"cli-fixture"
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-tun-service.exe")).expect("read tun service"),
        b"tun-service-fixture"
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-tun-service-install.exe")).expect("read tun install"),
        b"tun-install-fixture"
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-tun-service-uninstall.exe"))
            .expect("read tun uninstall"),
        b"tun-uninstall-fixture"
    );
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("read mihomo"),
        core_bytes
    );
}

#[test]
fn whole_package_update_success_for_portable_and_installed_trees() {
    let lang = weir_contract::build_info::LANG_CODE;
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let old_core = b"old-core-0.3.2".to_vec();
    let new_core = b"new-core-0.3.3".to_vec();
    let _ = lang;
    for portable in [true, false] {
        let root = temp_root(if portable {
            "portable-ok"
        } else {
            "installed-ok"
        });
        seed_install(&root, portable, &old_ui, &old_core);
        let fixture = release_fixture(
            "0.3.3",
            &new_ui,
            &new_core,
            UPDATE_MANIFEST_SCHEMA,
            UPDATE_CONTRACT_VERSION,
        );
        let engine = stage_fixture(&root, &fixture, "0.3.2");
        assert_eq!(
            fs::read(root.join("Weir.exe")).expect("running old ui"),
            old_ui
        );
        let mut platform = RecordingPlatform::default();
        let applied = apply_staged_update_with_platform(
            &root.join("runtime"),
            &root,
            "0.3.2",
            &fixture.version,
            &mut platform,
            fast_limits(),
        )
        .expect("apply whole package");
        assert_eq!(applied.version, "0.3.3");
        assert_eq!(applied.previous_version, "0.3.2");
        assert_eq!(applied.portable, portable);
        assert_eq!(fs::read(root.join("Weir.exe")).expect("new ui"), new_ui);
        assert_bin_matches_package(&root, &new_core);
        assert_eq!(
            fs::read(root.join("Uninstall.exe")).expect("root uninstaller"),
            b"installer-uninstaller-sentinel"
        );
        assert_eq!(
            fs::read(root.join("bin").join("weir-uninstall.exe")).expect("bin uninstaller"),
            b"old-bin-uninstaller"
        );
        assert_eq!(
            fs::read(root.join("runtime").join("settings.json")).expect("runtime settings"),
            b"{\"dark\":true}"
        );
        assert_eq!(
            root.join(".portable").exists(),
            portable,
            "package marker is skipped and existing portable marker is untouched"
        );
        if portable {
            assert_eq!(
                fs::read(root.join(".portable")).expect("portable marker"),
                b"weir-portable-v1"
            );
            assert!(platform.synced.is_empty());
        } else {
            assert_eq!(platform.synced, vec!["0.3.3".to_string()]);
        }
        let expected_exe = fs::canonicalize(root.join("Weir.exe")).expect("canonical ui path");
        assert_eq!(platform.launched, vec![expected_exe]);
        let rollback_dir = root
            .join("runtime")
            .join("updater")
            .join("rollback")
            .join("0.3.2");
        assert!(rollback_dir.join("manifest.json").is_file());
        assert_eq!(
            fs::read(rollback_dir.join("Weir.exe")).expect("rollback old ui"),
            old_ui
        );
        assert_eq!(
            fs::read(rollback_dir.join("bin").join("mihomo.exe")).expect("rollback old core"),
            old_core
        );
        let guard = load_guard(&root.join("runtime"));
        assert_eq!(guard.pending_version.as_deref(), Some("0.3.3"));
        assert_eq!(guard.pending_from_version, "0.3.2");
        assert_eq!(guard.pending_package_sha256, fixture.package_sha256);
        assert!(!guard.pending_rollback_sha256.is_empty());
        assert_eq!(guard.pending_rollback_dir, rollback_dir.to_string_lossy());
        assert!(!staged_manifest_path(&root.join("runtime")).exists());
        let _ = engine;
        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn mid_apply_write_failure_restores_old_package_atomically() {
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let old_core = b"old-core-0.3.2".to_vec();
    let new_core = b"new-core-0.3.3".to_vec();
    let root = temp_root("mid-failure");
    let home = seed_install(&root, true, &old_ui, &old_core);
    let fixture = release_fixture(
        "0.3.3",
        &new_ui,
        &new_core,
        UPDATE_MANIFEST_SCHEMA,
        UPDATE_CONTRACT_VERSION,
    );
    let _engine = stage_fixture(&root, &fixture, "0.3.2");
    fs::create_dir_all(home.join("boot_guard.json")).expect("make boot guard path unwritable");
    let mut platform = RecordingPlatform::default();
    let result = apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2",
        &fixture.version,
        &mut platform,
        fast_limits(),
    );
    assert!(result.is_err());
    assert_eq!(
        fs::read(root.join("Weir.exe")).expect("old ui restored"),
        old_ui
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir.exe")).expect("old cli restored"),
        b"old-cli"
    );
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("old core restored"),
        old_core
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-uninstall.exe")).expect("uninstaller preserved"),
        b"old-bin-uninstaller"
    );
    assert_eq!(
        fs::read(root.join(".portable")).expect("portable marker preserved"),
        b"weir-portable-v1"
    );
    assert_eq!(
        fs::read(root.join("Uninstall.exe")).expect("root uninstaller preserved"),
        b"installer-uninstaller-sentinel"
    );
    assert_eq!(
        fs::read(home.join("settings.json")).expect("runtime untouched"),
        b"{\"dark\":true}"
    );
    assert!(!home.join("updater").join("rollback").join("0.3.2").exists());
    assert!(!staged_manifest_path(&home).exists());
    assert!(platform.launched.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn apply_lock_failure_restores_old_exe_and_bin_without_half_state() {
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let old_core = b"old-core-0.3.2".to_vec();
    let new_core = b"new-core-0.3.3".to_vec();
    let root = temp_root("lock-failure");
    let home = seed_install(&root, false, &old_ui, &old_core);
    let fixture = release_fixture(
        "0.3.3",
        &new_ui,
        &new_core,
        UPDATE_MANIFEST_SCHEMA,
        UPDATE_CONTRACT_VERSION,
    );
    let _engine = stage_fixture(&root, &fixture, "0.3.2");
    #[cfg(target_os = "windows")]
    let locked = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(root.join("bin").join("weir.exe"))
            .expect("exclusive lock fixture")
    };
    let mut platform = RecordingPlatform::default();
    let result = apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2",
        &fixture.version,
        &mut platform,
        fast_limits(),
    );
    #[cfg(target_os = "windows")]
    drop(locked);
    assert!(result.is_err());
    assert_eq!(fs::read(root.join("Weir.exe")).expect("old ui"), old_ui);
    assert_eq!(
        fs::read(root.join("bin").join("weir.exe")).expect("old cli"),
        b"old-cli"
    );
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("old core"),
        old_core
    );
    assert!(!home.join("updater").join("rollback").join("0.3.2").exists());
    let guard = load_guard(&home);
    assert!(guard.pending_version.is_none());
    assert!(guard.pending_rollback_dir.is_empty());
    assert!(platform.launched.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn ntfs_handoff_vcurrent_to_vnext_atomic_swap_and_rollback_leaves_no_corruption() {
    let old_ui = b"ntfs-old-ui-0.3.2-dev-1".to_vec();
    let new_ui = b"ntfs-new-ui-0.3.3-dev-2".to_vec();
    let old_core = b"ntfs-old-core-0.3.2-dev-1".to_vec();
    let new_core = b"ntfs-new-core-0.3.3-dev-2".to_vec();
    let root = temp_root("ntfs-handoff");
    let home = seed_install(&root, false, &old_ui, &old_core);
    let fixture = dev_release_fixture("0.3.3-dev-2", &new_ui, &new_core, sample_release_notes());
    let engine = dev_engine_for(&root, &fixture, "0.3.2-dev-1");
    assert_eq!(
        engine.check(UpdateTrack::Dev, UpdateMode::Auto, None),
        CheckOutcome::Ready {
            version: "0.3.3-dev-2".into(),
            channel_switch: false,
        }
    );

    let mut platform = RecordingPlatform::default();
    let applied = apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2-dev-1",
        "0.3.3-dev-2",
        &mut platform,
        fast_limits(),
    )
    .expect("atomic vCurrent -> vNext handoff on NTFS");
    assert_eq!(applied.version, "0.3.3-dev-2");
    assert_eq!(applied.previous_version, "0.3.2-dev-1");
    assert_eq!(fs::read(root.join("Weir.exe")).expect("new ui"), new_ui);
    assert_bin_matches_package(&root, &new_core);
    assert!(!staged_manifest_path(&home).exists());
    assert_eq!(
        fs::read(
            root.join("runtime")
                .join("updater")
                .join("rollback")
                .join("0.3.2-dev-1")
                .join("Weir.exe")
        )
        .expect("vCurrent snapshot"),
        old_ui
    );

    let candidate =
        find_valid_rollback_snapshot(&home, "0.3.3-dev-2").expect("valid vCurrent snapshot");
    assert_eq!(candidate.version, "0.3.2-dev-1");
    let mut rollback_platform = RecordingPlatform::default();
    let rolled_back = perform_manual_rollback_with_platform(
        &home,
        &root,
        "0.3.3-dev-2",
        "0.3.2-dev-1",
        &mut rollback_platform,
        fast_limits(),
    )
    .expect("rollback vNext -> vCurrent on NTFS");
    assert_eq!(rolled_back.version, "0.3.2-dev-1");
    assert_eq!(
        fs::read(root.join("Weir.exe")).expect("restored ui"),
        old_ui
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir.exe")).expect("restored cli"),
        b"old-cli"
    );
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("restored core"),
        old_core
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-tun-service.exe")).expect("restored tun"),
        b"old-tun-service"
    );
    assert!(!staged_manifest_path(&home).exists());
    assert!(
        !home
            .join("updater")
            .join("rollback")
            .join("0.3.2-dev-1")
            .exists(),
        "consumed rollback snapshot must be removed"
    );
    let guard = load_guard(&home);
    assert!(guard.pending_version.is_none());
    assert_eq!(guard.current_version, "0.3.2-dev-1");
    assert_eq!(guard.last_good_version, "0.3.2-dev-1");

    let mut residue = Vec::new();
    for dir in [&root, &root.join("bin"), &home.join("updater")] {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".download") || name.ends_with(".part") || name.ends_with(".tmp")
                {
                    residue.push(name);
                }
            }
        }
    }
    assert!(
        residue.is_empty(),
        "NTFS handoff and rollback must not leave partial or corrupt residue: {residue:?}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn two_early_exits_rollback_whole_package_and_block_auto_retry() {
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let old_core = b"old-core-0.3.2".to_vec();
    let new_core = b"new-core-0.3.3".to_vec();
    let root = temp_root("rollback-e2e");
    let home = seed_install(&root, true, &old_ui, &old_core);
    let fixture = release_fixture(
        "0.3.3",
        &new_ui,
        &new_core,
        UPDATE_MANIFEST_SCHEMA,
        UPDATE_CONTRACT_VERSION,
    );
    let engine = stage_fixture(&root, &fixture, "0.3.2");
    let mut platform = RecordingPlatform::default();
    apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2",
        &fixture.version,
        &mut platform,
        fast_limits(),
    )
    .expect("apply package");
    assert_eq!(fs::read(root.join("Weir.exe")).expect("new ui"), new_ui);
    fs::create_dir_all(home.join("updater")).expect("updater dir");
    fs::write(home.join("updater").join("etag-stable.txt"), "\"etag\"").expect("etag");
    let exe = root.join("Weir.exe");
    let first =
        startup_check_with_replacer(
            &home,
            &exe,
            "0.3.3",
            |_| Err("must not replace".to_string()),
        );
    assert_eq!(first, StartupOutcome::PendingAttempt { attempt: 0 });
    let second =
        startup_check_with_replacer(
            &home,
            &exe,
            "0.3.3",
            |_| Err("must not replace".to_string()),
        );
    assert_eq!(second, StartupOutcome::PendingAttempt { attempt: 1 });
    let rolled_back = startup_check_with_replacer(&home, &exe, "0.3.3", |staged| {
        fs::copy(staged, &exe)
            .map(|_| ())
            .map_err(|err| err.to_string())
    });
    assert!(matches!(rolled_back, StartupOutcome::RolledBack(_)));
    assert_eq!(fs::read(&exe).expect("restored ui"), old_ui);
    assert_eq!(
        fs::read(root.join("bin").join("weir.exe")).expect("restored cli"),
        b"old-cli"
    );
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("restored core"),
        old_core
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-uninstall.exe")).expect("restored uninstaller"),
        b"old-bin-uninstaller"
    );
    assert_eq!(
        fs::read(root.join("Uninstall.exe")).expect("root uninstaller untouched"),
        b"installer-uninstaller-sentinel"
    );
    assert!(!home.join("updater").join("etag-stable.txt").exists());
    let guard = load_guard(&home);
    assert!(guard.blacklist.iter().any(|entry| entry == "0.3.3"));
    assert!(guard.pending_version.is_none());
    assert!(guard.pending_rollback_dir.is_empty());
    assert!(guard.pending_package_sha256.is_empty());
    assert!(guard.pending_rollback_sha256.is_empty());
    assert!(guard.healthy);
    fixture.feed.clear_requests();
    let blocked = engine.check(UpdateTrack::Stable, UpdateMode::Auto, None);
    assert!(matches!(blocked, CheckOutcome::UpToDate { .. }));
    assert!(
        fixture
            .feed
            .requests()
            .iter()
            .all(|path| !path.ends_with("-portable.zip")),
        "blacklisted versions must never be downloaded again"
    );
    assert_eq!(fs::read(&exe).expect("old ui stays restored"), old_ui);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn zip_slip_absolute_drive_symlink_and_whitelist_entries_are_rejected() {
    let base_entries = || valid_package_entries(b"ui", b"core", &[]);
    let cases: Vec<(&str, Vec<TestZipEntry>)> = vec![
        ("parent traversal", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("../evil.txt", b"evil"));
            entries
        }),
        ("nested traversal", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("bin/../../evil.exe", b"evil"));
            entries
        }),
        ("absolute path", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("/evil.exe", b"evil"));
            entries
        }),
        ("drive path", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("C:/evil.exe", b"evil"));
            entries
        }),
        ("unknown bin file", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("bin/evil.exe", b"evil"));
            entries
        }),
        ("runtime write attempt", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("runtime/settings.json", b"{}"));
            entries
        }),
        ("uninstaller write attempt", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("Uninstall.exe", b"evil"));
            entries
        }),
        ("symlink entry", {
            let mut entries = base_entries();
            entries.retain(|entry| entry.name != "Weir.exe");
            entries.push(TestZipEntry::deflated("Weir.exe", b"ui").with_unix_mode(0o120777));
            entries
        }),
        ("duplicate case-folded entry", {
            let mut entries = base_entries();
            entries.push(TestZipEntry::stored("weir.exe", b"evil"));
            entries
        }),
        ("missing required binary", {
            let mut entries = base_entries();
            entries.retain(|entry| entry.name != "bin\\mihomo.exe");
            entries
        }),
    ];
    for (index, (_, entries)) in cases.into_iter().enumerate() {
        let zip = build_zip(&entries);
        let payload = temp_root("zip-reject").join(format!("payload-{index}"));
        assert!(
            extract_package_zip(&zip, &payload).is_err(),
            "malicious or incomplete package must be rejected"
        );
        assert!(!payload.exists());
    }

    let valid = build_zip(&base_entries());
    let payload = temp_root("zip-valid").join("payload");
    let extracted = extract_package_zip(&valid, &payload).expect("valid package extracts");
    assert!(extracted.iter().any(|file| file.path == "Weir.exe"));
    assert!(extracted.iter().any(|file| file.path == "bin/weir.exe"));
    assert!(!payload.join(".portable").exists());
}

#[test]
fn tampered_package_digest_and_tampered_staged_payload_are_rejected() {
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let old_core = b"old-core-0.3.2".to_vec();
    let new_core = b"new-core-0.3.3".to_vec();
    let root = temp_root("tampered");
    let home = seed_install(&root, true, &old_ui, &old_core);
    let fixture = release_fixture(
        "0.3.3",
        &new_ui,
        &new_core,
        UPDATE_MANIFEST_SCHEMA,
        UPDATE_CONTRACT_VERSION,
    );
    let engine = engine_for(&root, &fixture, "0.3.2");
    let package_path = format!("/assets/Weir-{}-portable.zip", fixture.lang);
    let valid_package = valid_package_bytes(&new_ui, &new_core, &[]);
    let mut tampered = valid_package.clone();
    tampered[0] ^= 0xFF;
    fixture.feed.set_route(&package_path, tampered);
    let outcome = engine.check(UpdateTrack::Stable, UpdateMode::Auto, None);
    assert!(matches!(outcome, CheckOutcome::Error(_)));
    assert!(!staged_manifest_path(&home).exists());
    assert_eq!(fs::read(root.join("Weir.exe")).expect("old ui"), old_ui);

    fixture.feed.set_route(&package_path, valid_package);
    let _staged = stage_fixture(&root, &fixture, "0.3.2");
    fs::write(
        home.join("updater")
            .join("staging")
            .join("0.3.3")
            .join("payload")
            .join("Weir.exe"),
        b"tampered-stage",
    )
    .expect("tamper staged payload");
    assert!(load_staged_update(&home).is_err());
    let mut platform = RecordingPlatform::default();
    let result = apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2",
        &fixture.version,
        &mut platform,
        fast_limits(),
    );
    assert!(result.is_err());
    assert_eq!(
        fs::read(root.join("Weir.exe")).expect("old ui intact"),
        old_ui
    );
    assert!(platform.launched.is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn min_contract_two_and_legacy_schema_are_rejected_by_current_contract() {
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let core = b"core".to_vec();
    for (schema, min_contract) in [(UPDATE_MANIFEST_SCHEMA, 3u32), (1, 2)] {
        let root = temp_root("contract-gate");
        let _home = seed_install(&root, true, &old_ui, &core);
        let fixture = release_fixture("0.3.3", &new_ui, &core, schema, min_contract);
        let engine = engine_for(&root, &fixture, "0.3.2");
        let outcome = engine.check(UpdateTrack::Stable, UpdateMode::Notify, None);
        match outcome {
            CheckOutcome::Error(err) => {
                assert_eq!(err.kind, CheckErrorKind::SourceRejected);
            }
            _ => panic!("unsupported contract or schema must be rejected"),
        }
        let _ = fs::remove_dir_all(&root);
    }
    let manifest: UpdateManifest = serde_json::from_value(serde_json::json!({
        "schema": 2,
        "min_contract": 2,
        "core_recommended": "v1.19.35",
        "channels": {}
    }))
    .expect("manifest");
    assert!(!crate::model::manifest_contract_compatible(&manifest, 1));
    assert!(crate::model::manifest_contract_compatible(
        &manifest,
        UPDATE_CONTRACT_VERSION
    ));
}

#[test]
fn closed_proxy_tun_or_standby_check_falls_back_direct_without_proxy_error() {
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let core = b"core".to_vec();
    let root = temp_root("proxy-fallback");
    let _home = seed_install(&root, true, &old_ui, &core);
    let fixture = release_fixture(
        "0.3.3",
        &new_ui,
        &core,
        UPDATE_MANIFEST_SCHEMA,
        UPDATE_CONTRACT_VERSION,
    );
    let engine = engine_for(&root, &fixture, "0.3.2");
    let reject_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind reset proxy");
    let closed = reject_listener
        .local_addr()
        .expect("reset proxy addr")
        .port();
    let stop_reject = Arc::new(AtomicBool::new(false));
    let stop_reject_thread = Arc::clone(&stop_reject);
    let reject_thread = std::thread::spawn(move || {
        while let Ok((stream, _)) = reject_listener.accept() {
            if stop_reject_thread.load(Ordering::Acquire) {
                break;
            }
            drop(stream);
        }
    });
    let notify = engine.check(UpdateTrack::Stable, UpdateMode::Notify, Some(closed));
    assert!(matches!(notify, CheckOutcome::Available { .. }));
    let auto = engine.check(UpdateTrack::Stable, UpdateMode::Auto, Some(closed));
    assert!(matches!(auto, CheckOutcome::Ready { .. }));

    let dead_feed = format!(
        "http://127.0.0.1:{closed}/stable/update-manifest-{}.json",
        fixture.lang
    );
    let mut dead_engine = engine_for(&root, &fixture, "0.3.2");
    dead_engine.feed_stable = Some(dead_feed);
    let failed = dead_engine.check(UpdateTrack::Stable, UpdateMode::Notify, Some(closed));
    match failed {
        CheckOutcome::Error(err) => {
            assert_ne!(err.kind, CheckErrorKind::ProxyUnavailable);
        }
        _ => panic!("unreachable feed must fail"),
    }
    stop_reject.store(true, Ordering::Release);
    let _ = TcpStream::connect(("127.0.0.1", closed));
    reject_thread.join().expect("reset proxy thread");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn installer_marker_with_package_snapshot_uses_whole_package_rollback() {
    let old_ui = b"old-ui-0.3.2".to_vec();
    let new_ui = b"new-ui-0.3.3".to_vec();
    let old_core = b"old-core-0.3.2".to_vec();
    let new_core = b"new-core-0.3.3".to_vec();
    let root = temp_root("nsis-marker");
    let home = seed_install(&root, false, &old_ui, &old_core);
    let fixture = release_fixture(
        "0.3.3",
        &new_ui,
        &new_core,
        UPDATE_MANIFEST_SCHEMA,
        UPDATE_CONTRACT_VERSION,
    );
    let _engine = stage_fixture(&root, &fixture, "0.3.2");
    let mut platform = RecordingPlatform::default();
    apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2",
        &fixture.version,
        &mut platform,
        fast_limits(),
    )
    .expect("apply package before simulating installer overwrite");
    let rollback_dir = home.join("updater").join("rollback").join("0.3.2");
    let manifest: serde_json::Value = serde_json::from_slice(
        &fs::read(rollback_dir.join("manifest.json")).expect("rollback manifest"),
    )
    .expect("parse rollback manifest");
    let aggregate = manifest["aggregate_sha256"]
        .as_str()
        .expect("aggregate string")
        .to_string();
    let _ = fs::remove_file(home.join("boot_guard.json"));
    let marker = serde_json::json!({
        "schema": 1,
        "from_version": "0.3.2",
        "to_version": "0.3.3",
        "prev_sha256": sha256_hex(&old_ui),
        "lang": weir_contract::build_info::LANG_CODE,
        "rollback_dir": rollback_dir.to_string_lossy(),
        "rollback_sha256": aggregate,
    });
    fs::write(
        home.join(crate::boot_guard::INSTALL_MARKER_NAME),
        serde_json::to_vec(&marker).expect("serialize marker"),
    )
    .expect("write installer marker");
    let exe = root.join("Weir.exe");
    assert_eq!(
        startup_check_with_replacer(&home, &exe, "0.3.3", |_| Err("no replace".to_string())),
        StartupOutcome::PendingAttempt { attempt: 0 }
    );
    assert!(!home.join(crate::boot_guard::INSTALL_MARKER_NAME).exists());
    assert_eq!(
        startup_check_with_replacer(&home, &exe, "0.3.3", |_| Err("no replace".to_string())),
        StartupOutcome::PendingAttempt { attempt: 1 }
    );
    let rolled_back = startup_check_with_replacer(&home, &exe, "0.3.3", |staged| {
        fs::copy(staged, &exe)
            .map(|_| ())
            .map_err(|err| err.to_string())
    });
    assert!(matches!(rolled_back, StartupOutcome::RolledBack(_)));
    assert_eq!(fs::read(&exe).expect("old ui restored"), old_ui);
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("old core restored"),
        old_core
    );
    assert!(
        load_guard(&home)
            .blacklist
            .iter()
            .any(|entry| entry == "0.3.3")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stage_package_rejects_digest_mismatch_and_unsafe_version() {
    let root = temp_root("stage-digest");
    let home = root.join("runtime");
    fs::create_dir_all(&home).expect("runtime");
    let zip = valid_package_bytes(b"ui", b"core", &[]);
    let wrong = "00".repeat(32);
    assert!(stage_package(&home, "0.3.3", "zh", &zip, &wrong).is_err());
    let correct = sha256_hex(&zip);
    assert!(stage_package(&home, "../0.3.3", "zh", &zip, &correct).is_err());
    assert!(!staged_manifest_path(&home).exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn signed_release_notes_notify_download_progress_and_whats_new_ack_round_trip() {
    let old_ui = b"old-ui-0.3.2-dev-1".to_vec();
    let new_ui = b"new-ui-0.3.3-dev-2".to_vec();
    let old_core = b"old-core-0.3.2-dev-1".to_vec();
    let new_core = b"new-core-0.3.3-dev-2".to_vec();
    let root = temp_root("dev-notes-progress");
    seed_install(&root, true, &old_ui, &old_core);
    let notes = sample_release_notes();
    let fixture = dev_release_fixture("0.3.3-dev-2", &new_ui, &new_core, notes.clone());
    let engine = dev_engine_for(&root, &fixture, "0.3.2-dev-1");
    fixture.feed.clear_requests();

    let outcome = engine.check(UpdateTrack::Dev, UpdateMode::Notify, None);
    assert_eq!(
        outcome,
        CheckOutcome::Available {
            version: "0.3.3-dev-2".into(),
            channel_switch: false,
        }
    );
    let requests = fixture.feed.requests();
    assert!(
        requests
            .iter()
            .any(|path| path.starts_with("/dev/update-manifest-")),
        "notify mode must fetch the signed Dev manifest: {requests:?}"
    );
    assert!(
        requests.iter().all(|path| !path.contains("portable.zip")),
        "notify mode must never download the package before the user confirms: {requests:?}"
    );
    let home = root.join("runtime");
    let cached = load_pending_release(&home).expect("signed release notes cache");
    assert_eq!(cached.version, "0.3.3-dev-2");
    assert_eq!(cached.release_notes, notes);
    assert!(!staged_manifest_path(&home).exists());

    let progress = Arc::new(StdMutex::new(Vec::<StageProgress>::new()));
    let progress_sink = Arc::clone(&progress);
    let outcome =
        engine.download_update_for_version(UpdateTrack::Dev, None, "0.3.3-dev-2", &move |event| {
            progress_sink.lock().expect("progress").push(event)
        });
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: "0.3.3-dev-2".into(),
            channel_switch: false,
        }
    );
    let events = progress.lock().expect("progress").clone();
    assert!(
        events
            .iter()
            .any(|event| matches!(event, StageProgress::Downloading { total, .. } if *total > 0)),
        "download progress must report a signed total size: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, StageProgress::Downloading { downloaded, total } if *downloaded > 0 && downloaded <= total)),
        "download progress must advance past zero: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, StageProgress::Verifying)),
        "downloads must report verification before staging completes: {events:?}"
    );
    assert_eq!(
        fs::read(root.join("Weir.exe")).expect("running exe"),
        old_ui,
        "explicit download stages only and never replaces the running executable"
    );
    let staged = load_staged_update(&home).expect("staged update");
    assert_eq!(staged.release_notes, notes);

    let mut platform = RecordingPlatform::default();
    let applied = apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2-dev-1",
        "0.3.3-dev-2",
        &mut platform,
        fast_limits(),
    )
    .expect("apply staged update");
    assert_eq!(applied.version, "0.3.3-dev-2");
    let record = load_whats_new(&home).expect("whats_new.json written during swap");
    assert_eq!(record.version, "0.3.3-dev-2");
    assert_eq!(record.release_notes, notes);
    assert!(record.pending_show);
    assert!(
        whats_new_should_show(&home, "0.3.3-dev-2").is_some(),
        "first launch after an upgrade must offer the What's New card"
    );
    assert!(
        whats_new_should_show(&home, "0.3.2-dev-1").is_none(),
        "a different running version must never show stale What's New notes"
    );
    let acked = acknowledge_whats_new(&home, "0.3.3-dev-2").expect("acknowledge whats new");
    assert!(!acked.pending_show);
    assert_eq!(acked.acknowledged_version, "0.3.3-dev-2");
    assert!(
        whats_new_should_show(&home, "0.3.3-dev-2").is_none(),
        "closing or viewing once must suppress replay after window reopen"
    );
    let reloaded = load_whats_new(&home).expect("reload whats_new.json");
    assert!(!reloaded.pending_show);
    assert_eq!(reloaded.release_notes, notes);
    assert!(
        !load_pending_release(&home).is_some(),
        "pending cache is cleared after apply"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn manual_rollback_restores_whole_package_skips_abandoned_version_and_allows_newer() {
    let old_ui = b"old-ui-0.3.2-dev-1".to_vec();
    let new_ui = b"new-ui-0.3.3-dev-2".to_vec();
    let old_core = b"old-core-0.3.2-dev-1".to_vec();
    let new_core = b"new-core-0.3.3-dev-2".to_vec();
    let root = temp_root("manual-rollback");
    let home = seed_install(&root, false, &old_ui, &old_core);
    let fixture = dev_release_fixture("0.3.3-dev-2", &new_ui, &new_core, sample_release_notes());
    let engine = dev_engine_for(&root, &fixture, "0.3.2-dev-1");
    assert_eq!(
        engine.check(UpdateTrack::Dev, UpdateMode::Auto, None),
        CheckOutcome::Ready {
            version: "0.3.3-dev-2".into(),
            channel_switch: false,
        }
    );
    let mut platform = RecordingPlatform::default();
    apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2-dev-1",
        "0.3.3-dev-2",
        &mut platform,
        fast_limits(),
    )
    .expect("apply first upgrade");
    assert_eq!(fs::read(root.join("Weir.exe")).expect("new ui"), new_ui);
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("new core"),
        new_core
    );
    assert!(whats_new_should_show(&home, "0.3.3-dev-2").is_some());
    fs::write(home.join("updater").join("etag-dev.txt"), "\"dev\"").expect("seed dev etag");
    fs::write(home.join("updater").join("etag-nightly.txt"), "\"nightly\"")
        .expect("seed nightly etag");

    let candidate = find_valid_rollback_snapshot(&home, "0.3.3-dev-2").expect("rollback candidate");
    assert_eq!(candidate.version, "0.3.2-dev-1");
    platform.synced.clear();
    platform.launched.clear();
    let rolled_back = perform_manual_rollback_with_platform(
        &home,
        &root,
        "0.3.3-dev-2",
        "0.3.2-dev-1",
        &mut platform,
        fast_limits(),
    )
    .expect("manual rollback");
    assert_eq!(rolled_back.version, "0.3.2-dev-1");
    assert_eq!(rolled_back.previous_version, "0.3.3-dev-2");
    assert_eq!(rolled_back.files_restored, 7);
    assert_eq!(
        fs::read(root.join("Weir.exe")).expect("restored ui"),
        old_ui
    );
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("restored core"),
        old_core
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-tun-service.exe")).expect("restored tun service"),
        b"old-tun-service"
    );
    assert_eq!(
        fs::read(root.join("bin").join("weir-uninstall.exe")).expect("restored uninstaller"),
        b"old-bin-uninstaller"
    );
    assert_eq!(platform.synced, vec!["0.3.2-dev-1".to_string()]);
    assert_eq!(
        platform.launched,
        vec![fs::canonicalize(root.join("Weir.exe")).expect("canonical restored exe")]
    );
    assert!(!home.join("updater").join("etag-dev.txt").exists());
    assert!(!home.join("updater").join("etag-nightly.txt").exists());
    assert_eq!(
        load_skipped_version(&home).as_deref(),
        Some("0.3.3-dev-2"),
        "the abandoned release must be recorded in skipped_version"
    );
    assert!(
        whats_new_should_show(&home, "0.3.2-dev-1").is_none(),
        "the first launch after manual rollback must not show the abandoned release notes"
    );
    let guard = load_guard(&home);
    assert_eq!(guard.current_version, "0.3.2-dev-1");
    assert_eq!(guard.last_good_version, "0.3.2-dev-1");
    assert!(guard.pending_version.is_none());
    assert!(guard.healthy);
    assert!(
        !guard.blacklist.iter().any(|entry| entry == "0.3.3-dev-2"),
        "manual rollback uses skipped_version instead of a hard blacklist"
    );
    assert!(find_valid_rollback_snapshot(&home, "0.3.2-dev-1").is_none());
    assert!(
        !home
            .join("updater")
            .join("rollback")
            .join("0.3.2-dev-1")
            .exists(),
        "consumed rollback snapshot is removed after success"
    );

    fixture.feed.clear_requests();
    let suppressed = engine.check(UpdateTrack::Dev, UpdateMode::Notify, None);
    assert_eq!(
        suppressed,
        CheckOutcome::UpToDate {
            latest: "0.3.3-dev-2".into(),
        },
        "automatic checks must not immediately re-offer the abandoned release"
    );
    assert!(
        fixture
            .feed
            .requests()
            .iter()
            .all(|path| !path.contains("portable.zip")),
        "suppressed automatic checks must not download the skipped package"
    );
    let manual = engine.check_manual(UpdateTrack::Dev, UpdateMode::Notify, None);
    assert_eq!(
        manual,
        CheckOutcome::Available {
            version: "0.3.3-dev-2".into(),
            channel_switch: false,
        },
        "a manual check must still be able to re-pull the skipped release"
    );

    let newer_ui = b"newer-ui-0.3.4-dev-3".to_vec();
    let newer_core = b"newer-core-0.3.4-dev-3".to_vec();
    let newer = dev_release_fixture(
        "0.3.4-dev-3",
        &newer_ui,
        &newer_core,
        sample_release_notes(),
    );
    let newer_engine = dev_engine_for(&root, &newer, "0.3.2-dev-1");
    assert_eq!(
        newer_engine.check(UpdateTrack::Dev, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.4-dev-3".into(),
            channel_switch: false,
        },
        "a newer release than skipped_version must still be offered normally"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn manual_rollback_rejects_tampered_snapshot_without_touching_current_package() {
    let old_ui = b"old-ui-0.3.2-dev-1".to_vec();
    let new_ui = b"new-ui-0.3.3-dev-2".to_vec();
    let old_core = b"old-core-0.3.2-dev-1".to_vec();
    let new_core = b"new-core-0.3.3-dev-2".to_vec();
    let root = temp_root("manual-rollback-tampered");
    let home = seed_install(&root, true, &old_ui, &old_core);
    let fixture = dev_release_fixture("0.3.3-dev-2", &new_ui, &new_core, sample_release_notes());
    let engine = dev_engine_for(&root, &fixture, "0.3.2-dev-1");
    assert!(matches!(
        engine.check(UpdateTrack::Dev, UpdateMode::Auto, None),
        CheckOutcome::Ready { .. }
    ));
    let mut platform = RecordingPlatform::default();
    apply_staged_update_with_platform(
        &home,
        &root,
        "0.3.2-dev-1",
        "0.3.3-dev-2",
        &mut platform,
        fast_limits(),
    )
    .expect("apply first upgrade");
    let snapshot_exe = home
        .join("updater")
        .join("rollback")
        .join("0.3.2-dev-1")
        .join("Weir.exe");
    fs::write(&snapshot_exe, b"tampered-rollback-exe").expect("tamper snapshot");
    assert!(
        find_valid_rollback_snapshot(&home, "0.3.3-dev-2").is_none(),
        "tampered snapshot must not be offered as a rollback candidate"
    );
    let refused = perform_manual_rollback_with_platform(
        &home,
        &root,
        "0.3.3-dev-2",
        "0.3.2-dev-1",
        &mut platform,
        fast_limits(),
    );
    assert!(refused.is_err(), "tampered rollback must fail closed");
    assert_eq!(
        fs::read(root.join("Weir.exe")).expect("current ui remains"),
        new_ui
    );
    assert_eq!(
        fs::read(root.join("bin").join("mihomo.exe")).expect("current core remains"),
        new_core
    );
    let _ = fs::remove_dir_all(&root);
}
