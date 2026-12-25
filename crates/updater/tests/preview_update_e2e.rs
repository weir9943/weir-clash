#[path = "../src/test_http.rs"]
mod test_http;
#[path = "../src/test_zip.rs"]
mod test_zip;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use test_http::{MockHttpRequest, MockHttpResponse, MockHttpServer};
use test_zip::valid_package_bytes;
use weir_updater::sha256_hex;

const REAL_PREVIEW_2_VERSION: &str = "0.3.0-preview.2";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "weir-updater-e2e-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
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

struct MockFeed {
    server: MockHttpServer,
}

impl MockFeed {
    fn start<F>(build_routes: F) -> Self
    where
        F: FnOnce(&str) -> HashMap<String, Vec<u8>>,
    {
        let server = MockHttpServer::start(|base| {
            let routes = build_routes(base);
            move |request: &MockHttpRequest| match routes.get(&request.path) {
                Some(body) => MockHttpResponse::new(200, body.clone())
                    .header("Content-Type", "application/octet-stream"),
                None => MockHttpResponse::new(404, Vec::new()),
            }
        });
        Self { server }
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }
}

fn run_helper(
    app_exe: &Path,
    home: &Path,
    feed: &str,
    pubkey: &Path,
    version: &str,
    track: &str,
    mode: &str,
) -> String {
    run_helper_with_current_track(app_exe, home, feed, pubkey, version, track, mode, None)
}

#[allow(clippy::too_many_arguments)]
fn run_helper_with_current_track(
    app_exe: &Path,
    home: &Path,
    feed: &str,
    pubkey: &Path,
    version: &str,
    track: &str,
    mode: &str,
    current_track: Option<&str>,
) -> String {
    let mut command = Command::new(app_exe);
    command
        .arg("--home")
        .arg(home)
        .arg("--exe")
        .arg(app_exe)
        .arg("--feed")
        .arg(feed)
        .arg("--pubkey-file")
        .arg(pubkey)
        .arg("--version")
        .arg(version)
        .arg("--track")
        .arg(track)
        .arg("--mode")
        .arg(mode)
        .arg("--checks")
        .arg("1");
    if let Some(current_track) = current_track {
        command.arg("--current-track").arg(current_track);
    }
    let output = command.output().expect("run updater helper");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        output.status.success(),
        "helper failed status={:?} stdout={stdout} stderr={stderr}",
        output.status
    );
    stdout.trim().to_string()
}

#[test]
fn preview_update_available_ready_and_up_to_date_with_real_manifest_shape() {
    let lang = weir_contract::build_info::LANG_CODE;
    let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("generate keypair");
    let public_key = pair.pk.to_box().expect("public key box").into_string();
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_weir-update-check"));
    let helper_bytes = fs::read(&helper).expect("read helper");
    let ui_bytes = b"MZ-weir-preview-ui-fixture-0.3.0-preview.2".to_vec();
    let core_bytes = b"weir-preview-core-fixture".to_vec();
    let ui_sig = sign_bytes(&pair, &ui_bytes);
    let core_sig = sign_bytes(&pair, &core_bytes);

    let feed = MockFeed::start(|base| {
        let ui_url = format!("{base}/assets/Weir-{lang}.exe");
        let core_url = format!("{base}/assets/mihomo.exe");
        let package_url = format!("{base}/assets/Weir-{lang}-portable.zip");
        let package_bytes = valid_package_bytes(&ui_bytes, &core_bytes, &[]);
        let asset = |url: &str, bytes: &[u8], signature: &str| {
            serde_json::json!({
                "url": url,
                "sha256": sha256_hex(bytes),
                "size": bytes.len(),
                "signature": signature,
            })
        };
        let manifest = serde_json::json!({
            "schema": 2,
            "min_contract": 2,
            "core_recommended": "v1.19.35",
            "channels": {
                "nightly": {
                    "version": REAL_PREVIEW_2_VERSION,
                    "published_at": "2026-12-22T08:08:39Z",
                    "notes": format!("Weir {REAL_PREVIEW_2_VERSION} (preview, {lang})"),
                    "lang": lang,
                    "ui": asset(&ui_url, &ui_bytes, &ui_sig),
                    "core": asset(&core_url, &core_bytes, &core_sig),
                    "package": {
                        "url": package_url,
                        "sha256": sha256_hex(&package_bytes),
                        "size": package_bytes.len(),
                    },
                }
            }
        });
        let manifest = serde_json::to_vec(&manifest).expect("serialize manifest");
        let manifest_sig = sign_bytes(&pair, &manifest);
        let mut routes = HashMap::new();
        let manifest_path = format!("/nightly/update-manifest-{lang}.json");
        routes.insert(manifest_path.clone(), manifest);
        routes.insert(
            format!("{manifest_path}.minisig"),
            manifest_sig.into_bytes(),
        );
        routes.insert(format!("/assets/Weir-{lang}.exe"), ui_bytes.clone());
        routes.insert("/assets/mihomo.exe".into(), core_bytes.clone());
        routes.insert(
            format!("/assets/Weir-{lang}-portable.zip"),
            package_bytes.clone(),
        );
        routes
    });
    let feed_url = feed.url(&format!("/nightly/update-manifest-{lang}.json"));

    let root = temp_dir("ready");
    let pubkey_path = root.join("update-pubkey.txt");
    fs::write(&pubkey_path, &public_key).expect("write public key");

    let notify_dir = root.join("notify-app");
    fs::create_dir_all(&notify_dir).unwrap();
    let notify_exe = notify_dir.join("Weir.exe");
    fs::copy(&helper, &notify_exe).expect("copy notify helper");
    let notify_home = root.join("notify-home");
    let notify_line = run_helper(
        &notify_exe,
        &notify_home,
        &feed_url,
        &pubkey_path,
        "0.3.0-preview.1",
        "nightly",
        "notify",
    );
    assert_eq!(
        notify_line,
        format!("check 1: AVAILABLE version={REAL_PREVIEW_2_VERSION}"),
        "preview.1 must discover preview.2 through the signed nightly manifest"
    );
    assert_eq!(
        fs::read(&notify_exe).expect("notify exe remains"),
        helper_bytes,
        "notify mode must not replace the executable"
    );

    let auto_dir = root.join("auto-app");
    fs::create_dir_all(&auto_dir).unwrap();
    let auto_exe = auto_dir.join("Weir.exe");
    fs::copy(&helper, &auto_exe).expect("copy auto helper");
    let auto_home = root.join("auto-home");
    let auto_line = run_helper(
        &auto_exe,
        &auto_home,
        &feed_url,
        &pubkey_path,
        "0.3.0-preview.1",
        "nightly",
        "auto",
    );
    assert_eq!(
        auto_line,
        format!("check 1: READY version={REAL_PREVIEW_2_VERSION}"),
        "auto mode must verify the signature and stage the whole package"
    );
    assert_eq!(
        fs::read(&auto_exe).expect("running exe is not swapped during background staging"),
        helper_bytes,
        "background staging must not replace the running executable"
    );
    let staged: serde_json::Value = serde_json::from_slice(
        &fs::read(auto_home.join("updater").join("staged.json")).expect("read staged manifest"),
    )
    .expect("parse staged manifest");
    assert_eq!(staged["schema"], 1);
    assert_eq!(staged["version"], REAL_PREVIEW_2_VERSION);
    assert_eq!(staged["lang"], lang);
    let payload_exe = auto_home
        .join("updater")
        .join("staging")
        .join(REAL_PREVIEW_2_VERSION)
        .join("payload")
        .join("Weir.exe");
    assert_eq!(
        fs::read(&payload_exe).expect("staged payload exe"),
        ui_bytes
    );
    assert!(
        auto_home
            .join("updater")
            .join("staging")
            .join(REAL_PREVIEW_2_VERSION)
            .join("payload")
            .join("bin")
            .join("weir.exe")
            .is_file(),
        "staged package must include the complete bin payload"
    );
    assert!(
        !auto_dir.join("Weir.exe.prev").exists(),
        "staging must not create the legacy single-file .prev backup"
    );
    let guard = weir_updater::boot_guard::load_state(&auto_home);
    assert!(
        guard.pending_version.is_none(),
        "staging alone must not arm pending boot guard state"
    );
    let status: serde_json::Value = serde_json::from_slice(
        &fs::read(auto_home.join("updater").join("status.json")).expect("read update status"),
    )
    .expect("parse update status");
    assert_eq!(status["track"], "nightly");
    assert_eq!(status["status"], "ready");
    assert_eq!(status["detail"], REAL_PREVIEW_2_VERSION);

    let latest_dir = root.join("latest-app");
    fs::create_dir_all(&latest_dir).unwrap();
    let latest_exe = latest_dir.join("Weir.exe");
    fs::copy(&helper, &latest_exe).expect("copy latest helper");
    let latest_home = root.join("latest-home");
    let latest_line = run_helper(
        &latest_exe,
        &latest_home,
        &feed_url,
        &pubkey_path,
        REAL_PREVIEW_2_VERSION,
        "nightly",
        "notify",
    );
    assert_eq!(
        latest_line,
        format!("check 1: UP_TO_DATE latest={REAL_PREVIEW_2_VERSION}"),
        "preview.2 must not reinstall preview.2"
    );
    assert_eq!(
        fs::read(&latest_exe).expect("latest exe remains"),
        helper_bytes
    );

    let stable_dir = root.join("stable-app");
    fs::create_dir_all(&stable_dir).unwrap();
    let stable_exe = stable_dir.join("Weir.exe");
    fs::copy(&helper, &stable_exe).expect("copy stable helper");
    let stable_home = root.join("stable-home");
    let stable_line = run_helper(
        &stable_exe,
        &stable_home,
        &feed_url,
        &pubkey_path,
        "0.2.0",
        "stable",
        "auto",
    );
    assert_eq!(
        stable_line, "check 1: ERROR no stable release in manifest",
        "the stable track must never adopt a nightly-only preview manifest"
    );
    assert_eq!(
        fs::read(&stable_exe).expect("stable exe remains"),
        helper_bytes,
        "stable track must not install the preview payload"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cross_channel_switch_via_helper_marks_switch_and_installs_target_channel() {
    let lang = weir_contract::build_info::LANG_CODE;
    let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("generate keypair");
    let public_key = pair.pk.to_box().expect("public key box").into_string();
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_weir-update-check"));
    let helper_bytes = fs::read(&helper).expect("read helper");
    let stable_ui = b"MZ-weir-stable-ui-fixture-0.3.1".to_vec();
    let preview_ui = b"MZ-weir-preview-ui-fixture-0.3.1-preview.2".to_vec();
    let core_bytes = b"weir-switch-core-fixture".to_vec();
    let stable_ui_sig = sign_bytes(&pair, &stable_ui);
    let preview_ui_sig = sign_bytes(&pair, &preview_ui);
    let core_sig = sign_bytes(&pair, &core_bytes);

    let feed = MockFeed::start(|base| {
        let asset = |url: &str, bytes: &[u8], signature: &str| {
            serde_json::json!({
                "url": url,
                "sha256": sha256_hex(bytes),
                "size": bytes.len(),
                "signature": signature,
            })
        };
        let core_url = format!("{base}/assets/mihomo.exe");
        let stable_ui_url = format!("{base}/assets/Weir-stable-{lang}.exe");
        let preview_ui_url = format!("{base}/assets/Weir-preview-{lang}.exe");
        let stable_package_url = format!("{base}/assets/Weir-stable-{lang}-portable.zip");
        let preview_package_url = format!("{base}/assets/Weir-preview-{lang}-portable.zip");
        let stable_package = valid_package_bytes(&stable_ui, &core_bytes, &[]);
        let preview_package = valid_package_bytes(&preview_ui, &core_bytes, &[]);
        let stable_manifest = serde_json::json!({
            "schema": 2,
            "min_contract": 2,
            "core_recommended": "v1.19.35",
            "channels": {
                "stable": {
                    "version": "0.3.1",
                    "published_at": "2026-12-22T08:08:39Z",
                    "notes": format!("Weir 0.3.1 (stable, {lang})"),
                    "lang": lang,
                    "ui": asset(&stable_ui_url, &stable_ui, &stable_ui_sig),
                    "core": asset(&core_url, &core_bytes, &core_sig),
                    "package": {
                        "url": stable_package_url,
                        "sha256": sha256_hex(&stable_package),
                        "size": stable_package.len(),
                    },
                }
            }
        });
        let stable_manifest = serde_json::to_vec(&stable_manifest).expect("serialize stable");
        let stable_sig = sign_bytes(&pair, &stable_manifest);
        let preview_manifest = serde_json::json!({
            "schema": 2,
            "min_contract": 2,
            "core_recommended": "v1.19.35",
            "channels": {
                "nightly": {
                    "version": "0.3.1-preview.2",
                    "published_at": "2026-12-22T08:08:39Z",
                    "notes": format!("Weir 0.3.1-preview.2 (preview, {lang})"),
                    "lang": lang,
                    "ui": asset(&preview_ui_url, &preview_ui, &preview_ui_sig),
                    "core": asset(&core_url, &core_bytes, &core_sig),
                    "package": {
                        "url": preview_package_url,
                        "sha256": sha256_hex(&preview_package),
                        "size": preview_package.len(),
                    },
                }
            }
        });
        let preview_manifest = serde_json::to_vec(&preview_manifest).expect("serialize preview");
        let preview_sig = sign_bytes(&pair, &preview_manifest);
        let mut routes = HashMap::new();
        let stable_path = format!("/stable/update-manifest-{lang}.json");
        routes.insert(stable_path.clone(), stable_manifest);
        routes.insert(format!("{stable_path}.minisig"), stable_sig.into_bytes());
        let preview_path = format!("/nightly/update-manifest-{lang}.json");
        routes.insert(preview_path.clone(), preview_manifest);
        routes.insert(format!("{preview_path}.minisig"), preview_sig.into_bytes());
        routes.insert(format!("/assets/Weir-stable-{lang}.exe"), stable_ui.clone());
        routes.insert(
            format!("/assets/Weir-preview-{lang}.exe"),
            preview_ui.clone(),
        );
        routes.insert(
            format!("/assets/Weir-stable-{lang}-portable.zip"),
            stable_package,
        );
        routes.insert(
            format!("/assets/Weir-preview-{lang}-portable.zip"),
            preview_package,
        );
        routes.insert("/assets/mihomo.exe".into(), core_bytes.clone());
        routes
    });
    let stable_feed = feed.url(&format!("/stable/update-manifest-{lang}.json"));
    let preview_feed = feed.url(&format!("/nightly/update-manifest-{lang}.json"));

    let root = temp_dir("channel-switch");
    let pubkey_path = root.join("update-pubkey.txt");
    fs::write(&pubkey_path, &public_key).expect("write public key");

    // Explicit stable -> preview switch: preview.2 is older than stable 0.3.1
    // under numeric precedence, yet the signed switch is offered.
    let notify_dir = root.join("stable-notify");
    fs::create_dir_all(&notify_dir).unwrap();
    let notify_exe = notify_dir.join("Weir.exe");
    fs::copy(&helper, &notify_exe).expect("copy notify helper");
    let notify_home = root.join("stable-notify-home");
    let notify_line = run_helper_with_current_track(
        &notify_exe,
        &notify_home,
        &preview_feed,
        &pubkey_path,
        "0.3.1",
        "nightly",
        "notify",
        Some("stable"),
    );
    assert_eq!(
        notify_line, "check 1: AVAILABLE version=0.3.1-preview.2 switch=true",
        "explicit channel switch must be reported with switch=true"
    );
    assert_eq!(
        fs::read(&notify_exe).expect("notify exe remains"),
        helper_bytes
    );
    let status: serde_json::Value = serde_json::from_slice(
        &fs::read(notify_home.join("updater").join("status.json")).expect("read notify status"),
    )
    .expect("parse notify status");
    assert_eq!(status["track"], "nightly");
    assert_eq!(status["status"], "available_switch");
    assert_eq!(status["detail"], "0.3.1-preview.2");

    // Without the explicit current channel marker the same request keeps the
    // strict same-channel gate and refuses to adopt the preview build.
    let strict_dir = root.join("no-switch-strict");
    fs::create_dir_all(&strict_dir).unwrap();
    let strict_exe = strict_dir.join("Weir.exe");
    fs::copy(&helper, &strict_exe).expect("copy strict helper");
    let strict_home = root.join("no-switch-home");
    let strict_line = run_helper(
        &strict_exe,
        &strict_home,
        &preview_feed,
        &pubkey_path,
        "0.3.1",
        "nightly",
        "notify",
    );
    assert_eq!(
        strict_line, "check 1: UP_TO_DATE latest=0.3.1-preview.2",
        "unknown current channel must keep the same-channel anti-downgrade gate"
    );
    assert_eq!(
        fs::read(&strict_exe).expect("strict exe remains"),
        helper_bytes
    );

    // Explicit preview -> stable switch: stable 0.3.1 is numerically lower than
    // preview 0.4.0-preview.1 and Auto installs it.
    let auto_dir = root.join("preview-auto");
    fs::create_dir_all(&auto_dir).unwrap();
    let auto_exe = auto_dir.join("Weir.exe");
    fs::copy(&helper, &auto_exe).expect("copy auto helper");
    let auto_home = root.join("preview-auto-home");
    let auto_line = run_helper_with_current_track(
        &auto_exe,
        &auto_home,
        &stable_feed,
        &pubkey_path,
        "0.4.0-preview.1",
        "stable",
        "auto",
        Some("nightly"),
    );
    assert_eq!(
        auto_line, "check 1: READY version=0.3.1 switch=true",
        "preview build must explicitly switch to the signed stable release"
    );
    assert_eq!(
        fs::read(&auto_exe).expect("running exe is not swapped during background staging"),
        helper_bytes
    );
    let staged: serde_json::Value = serde_json::from_slice(
        &fs::read(auto_home.join("updater").join("staged.json")).expect("read stable staged"),
    )
    .expect("parse stable staged");
    assert_eq!(staged["version"], "0.3.1");
    assert_eq!(staged["lang"], lang);
    assert_eq!(
        fs::read(
            auto_home
                .join("updater")
                .join("staging")
                .join("0.3.1")
                .join("payload")
                .join("Weir.exe")
        )
        .expect("stable staged payload"),
        stable_ui
    );
    assert!(!auto_dir.join("Weir.exe.prev").exists());
    let guard = weir_updater::boot_guard::load_state(&auto_home);
    assert!(guard.pending_version.is_none());
    let status: serde_json::Value = serde_json::from_slice(
        &fs::read(auto_home.join("updater").join("status.json")).expect("read auto status"),
    )
    .expect("parse auto status");
    assert_eq!(status["track"], "stable");
    assert_eq!(status["status"], "ready_switch");
    assert_eq!(status["detail"], "0.3.1");

    // Equal version stays up to date even with an explicit channel mismatch.
    let equal_dir = root.join("preview-equal");
    fs::create_dir_all(&equal_dir).unwrap();
    let equal_exe = equal_dir.join("Weir.exe");
    fs::copy(&helper, &equal_exe).expect("copy equal helper");
    let equal_home = root.join("preview-equal-home");
    let equal_line = run_helper_with_current_track(
        &equal_exe,
        &equal_home,
        &stable_feed,
        &pubkey_path,
        "0.3.1",
        "stable",
        "notify",
        Some("nightly"),
    );
    assert_eq!(
        equal_line, "check 1: UP_TO_DATE latest=0.3.1",
        "equal version must remain up to date across channels"
    );
    assert_eq!(
        fs::read(&equal_exe).expect("equal exe remains"),
        helper_bytes
    );

    let _ = fs::remove_dir_all(&root);
}
