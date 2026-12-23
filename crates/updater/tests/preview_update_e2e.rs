use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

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
    base: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockFeed {
    fn start<F>(build_routes: F) -> Self
    where
        F: FnOnce(&str) -> HashMap<String, Vec<u8>>,
    {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock feed");
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock feed");
        let port = listener.local_addr().expect("mock addr").port();
        let base = format!("http://127.0.0.1:{port}");
        let routes = Arc::new(build_routes(&base));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // Windows may inherit non-blocking mode from the listener;
                        // force the accepted socket back to blocking with timeouts.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let Ok(clone) = stream.try_clone() else {
                            continue;
                        };
                        let mut reader = BufReader::new(clone);
                        let mut request_line = String::new();
                        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let target = request_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .to_string();
                        let path = target.split('?').next().unwrap_or("").to_string();
                        let mut content_length = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0
                                || line == "\r\n"
                                || line == "\n"
                            {
                                break;
                            }
                            if let Some(value) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        // Consume any request body so closing cannot reset the
                        // connection with unread inbound bytes still queued.
                        let mut remaining = content_length.min(1024 * 1024);
                        let mut scratch = [0u8; 512];
                        while remaining > 0 {
                            let limit = remaining.min(scratch.len());
                            match reader.read(&mut scratch[..limit]) {
                                Ok(0) | Err(_) => break,
                                Ok(read) => remaining -= read,
                            }
                        }
                        drop(reader);
                        let (status, body): (&str, &[u8]) = match routes.get(&path) {
                            Some(body) => ("200 OK", body.as_slice()),
                            None => ("404 Not Found", &[]),
                        };
                        let header = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(body);
                        let _ = stream.flush();
                        let _ = stream.shutdown(Shutdown::Write);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                        let mut drain = [0u8; 64];
                        let _ = stream.read(&mut drain);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            base,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }
}

impl Drop for MockFeed {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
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
    let output = Command::new(app_exe)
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
        .arg("1")
        .output()
        .expect("run updater helper");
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
    let helper_hash = sha256_hex(&helper_bytes);
    let ui_bytes = b"MZ-weir-preview-ui-fixture-0.3.0-preview.2".to_vec();
    let core_bytes = b"weir-preview-core-fixture".to_vec();
    let ui_sig = sign_bytes(&pair, &ui_bytes);
    let core_sig = sign_bytes(&pair, &core_bytes);

    let feed = MockFeed::start(|base| {
        let ui_url = format!("{base}/assets/Weir-{lang}.exe");
        let core_url = format!("{base}/assets/mihomo.exe");
        let asset = |url: &str, bytes: &[u8], signature: &str| {
            serde_json::json!({
                "url": url,
                "sha256": sha256_hex(bytes),
                "size": bytes.len(),
                "signature": signature,
            })
        };
        let manifest = serde_json::json!({
            "schema": 1,
            "min_contract": 1,
            "core_recommended": "v1.19.35",
            "channels": {
                "nightly": {
                    "version": REAL_PREVIEW_2_VERSION,
                    "published_at": "2026-12-22T08:08:39Z",
                    "notes": format!("Weir {REAL_PREVIEW_2_VERSION} (preview, {lang})"),
                    "lang": lang,
                    "ui": asset(&ui_url, &ui_bytes, &ui_sig),
                    "core": asset(&core_url, &core_bytes, &core_sig),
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
        "auto mode must verify the signature and stage the UI update"
    );
    assert_eq!(
        fs::read(&auto_exe).expect("auto exe replaced"),
        ui_bytes,
        "self-replace must install the verified UI payload"
    );
    assert_eq!(
        fs::read(auto_dir.join("Weir.exe.prev")).expect("previous exe backup"),
        helper_bytes,
        "update must keep a restorable previous executable"
    );
    let guard: serde_json::Value = serde_json::from_slice(
        &fs::read(auto_home.join("boot_guard.json")).expect("read boot guard"),
    )
    .expect("parse boot guard");
    assert_eq!(guard["pending_version"], REAL_PREVIEW_2_VERSION);
    assert_eq!(guard["current_version"], "0.3.0-preview.1");
    assert_eq!(guard["pending_lang"], lang);
    assert_eq!(guard["pending_prev_sha256"], helper_hash);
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
