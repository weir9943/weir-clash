#[path = "../src/test_http.rs"]
mod test_http;
#[path = "../src/test_zip.rs"]
mod test_zip;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use test_http::{MockHttpRequest, MockHttpResponse, MockHttpServer};
use test_zip::valid_package_bytes;
use weir_updater::handoff::staged_manifest_path;
use weir_updater::{
    CheckOutcome, StageProgress, UpdateEngine, UpdateMode, UpdateTrack, load_pending_release,
    load_staged_update, sha256_hex,
};

const TARGET_VERSION: &str = "0.3.3-dev-39";
const CURRENT_VERSION: &str = "0.3.3-dev-37";

fn temp_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "weir-update-flow-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&root).expect("create test root");
    root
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

struct FlowFeed {
    server: MockHttpServer,
    public_key: String,
    manifest_path: String,
    etag: Arc<Mutex<String>>,
    requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl FlowFeed {
    fn start(fail_package: Arc<AtomicBool>) -> Self {
        let lang = weir_contract::build_info::LANG_CODE.to_string();
        let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
            .expect("generate test keypair");
        let public_key = pair.pk.to_box().expect("public key box").into_string();
        let ui_bytes = b"MZ-weir-mock-ui-0.3.3-dev-39".to_vec();
        let core_bytes = b"weir-mock-core-0.3.3-dev-39".to_vec();
        let package_bytes = valid_package_bytes(&ui_bytes, &core_bytes, &[]);
        let ui_sig = sign_bytes(&pair, &ui_bytes);
        let core_sig = sign_bytes(&pair, &core_bytes);
        let manifest_path = format!("/dev/update-manifest-{lang}.json");
        let signature_path = format!("{manifest_path}.minisig");
        let manifest_path_for_feed = manifest_path.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_for_feed = Arc::clone(&requests);
        let etag = Arc::new(Mutex::new(String::new()));
        let etag_for_feed = Arc::clone(&etag);
        let server = MockHttpServer::start(move |base| {
            let package_path = format!("/assets/Weir-{lang}-portable.zip");
            let redirect_path = format!("/assets/redirect-{lang}-portable.zip");
            let package_path_abs = format!("{base}{package_path}");
            let redirect_path_for_handler = redirect_path.clone();
            let ui_url = format!("{base}/assets/Weir-{lang}.exe");
            let core_url = format!("{base}/assets/mihomo.exe");
            let package_url = format!("{base}{redirect_path}");
            let asset = |url: &str, bytes: &[u8], signature: &str| {
                serde_json::json!({
                    "url": url,
                    "sha256": sha256_hex(bytes),
                    "size": bytes.len(),
                    "signature": signature,
                })
            };
            let manifest = serde_json::to_vec(&serde_json::json!({
                "schema": 2,
                "min_contract": 2,
                "core_recommended": "v1.19.35",
                "release_notes": [{
                    "title": "Updates",
                    "items": ["Download intent bypasses stale ETag validators"],
                }],
                "channels": {
                    "dev": {
                        "version": TARGET_VERSION,
                        "published_at": "2026-12-26T00:00:00Z",
                        "notes": "Weir 0.3.3-dev-39 mock release",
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
            }))
            .expect("serialize mock manifest");
            let manifest_signature = sign_bytes(&pair, &manifest);
            let manifest_etag = format!("\"{}\"", &sha256_hex(&manifest)[..24]);
            *etag_for_feed.lock().expect("etag slot") = manifest_etag.clone();
            let manifest_path_for_handler = manifest_path_for_feed.clone();
            let signature_path_for_handler = signature_path.clone();
            let fail_for_handler = Arc::clone(&fail_package);
            move |request: &MockHttpRequest| {
                requests_for_feed
                    .lock()
                    .expect("requests")
                    .push((request.path.clone(), request.if_none_match.clone()));
                if request.path == manifest_path_for_handler {
                    if !request.if_none_match.is_empty() && request.if_none_match == manifest_etag {
                        return MockHttpResponse::new(304, Vec::new())
                            .header("ETag", manifest_etag.clone());
                    }
                    return MockHttpResponse::new(200, manifest.clone())
                        .header("ETag", manifest_etag.clone());
                }
                if request.path == signature_path_for_handler {
                    return MockHttpResponse::new(200, manifest_signature.clone().into_bytes());
                }
                if request.path == redirect_path_for_handler {
                    return MockHttpResponse::new(302, Vec::new())
                        .header("Location", package_path_abs.clone());
                }
                if request.path == package_path {
                    if fail_for_handler.load(Ordering::SeqCst) {
                        return MockHttpResponse::new(500, b"simulated package failure".to_vec());
                    }
                    return MockHttpResponse::new(200, package_bytes.clone());
                }
                MockHttpResponse::new(404, Vec::new())
            }
        });
        Self {
            server,
            public_key,
            manifest_path,
            etag,
            requests,
        }
    }

    fn manifest_url(&self) -> String {
        self.server.url(&self.manifest_path)
    }

    fn etag(&self) -> String {
        self.etag.lock().expect("etag").clone()
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.requests.lock().expect("requests").clone()
    }

    fn clear_requests(&self) {
        self.requests.lock().expect("requests").clear();
    }
}

fn seed_root(root: &Path) {
    fs::create_dir_all(root.join("runtime")).expect("runtime dir");
    fs::write(root.join("Weir.exe"), b"MZ-old-weir-exe").expect("fixture exe");
}

fn engine_for(root: &Path, feed: &FlowFeed, current_version: &str) -> UpdateEngine {
    UpdateEngine {
        home: root.join("runtime"),
        feed_url: String::new(),
        feed_dev: Some(feed.manifest_url()),
        feed_stable: None,
        feed_nightly: None,
        current_version: current_version.to_string(),
        current_track: Some(UpdateTrack::Dev),
        public_key: feed.public_key.clone(),
        exe: root.join("Weir.exe"),
    }
}

#[derive(Clone)]
struct FixturePayload {
    public_key: String,
    manifest_path: String,
    manifest: Vec<u8>,
    manifest_signature: String,
    manifest_etag: String,
    redirect_path: String,
    redirect_location: String,
    package_path: String,
    package_bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct LoggedRequest {
    target: String,
    path: String,
}

fn large_incompressible_bytes(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state & 0xff) as u8
        })
        .collect()
}

fn fixture_payload(base: &str, large_package: bool) -> FixturePayload {
    let lang = weir_contract::build_info::LANG_CODE.to_string();
    let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("generate test keypair");
    let public_key = pair.pk.to_box().expect("public key box").into_string();
    let ui_bytes = if large_package {
        large_incompressible_bytes(128 * 1024)
    } else {
        b"MZ-weir-mock-ui-0.3.3-dev-39".to_vec()
    };
    let core_bytes = b"weir-mock-core-0.3.3-dev-39".to_vec();
    let package_bytes = valid_package_bytes(&ui_bytes, &core_bytes, &[]);
    let ui_sig = sign_bytes(&pair, &ui_bytes);
    let core_sig = sign_bytes(&pair, &core_bytes);
    let manifest_path = format!("/dev/update-manifest-{lang}.json");
    let redirect_path = format!("/assets/redirect-{lang}-portable.zip");
    let package_path = format!("/assets/Weir-{lang}-portable.zip");
    let ui_url = format!("{base}/assets/Weir-{lang}.exe");
    let core_url = format!("{base}/assets/mihomo.exe");
    let package_url = format!("{base}{redirect_path}");
    let redirect_location = format!("{base}{package_path}");
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schema": 2,
        "min_contract": 2,
        "core_recommended": "v1.19.35",
        "release_notes": [{
            "title": "Updates",
            "items": ["Proxy-first transfer with retry and range resume"],
        }],
        "channels": {
            "dev": {
                "version": TARGET_VERSION,
                "published_at": "2026-12-26T00:00:00Z",
                "notes": "Weir 0.3.3-dev-39 mock release",
                "lang": lang,
                "ui": {
                    "url": ui_url,
                    "sha256": sha256_hex(&ui_bytes),
                    "size": ui_bytes.len(),
                    "signature": ui_sig,
                },
                "core": {
                    "url": core_url,
                    "sha256": sha256_hex(&core_bytes),
                    "size": core_bytes.len(),
                    "signature": core_sig,
                },
                "package": {
                    "url": package_url,
                    "sha256": sha256_hex(&package_bytes),
                    "size": package_bytes.len(),
                },
            }
        }
    }))
    .expect("serialize mock manifest");
    let manifest_signature = sign_bytes(&pair, &manifest);
    let manifest_etag = format!("\"{}\"", &sha256_hex(&manifest)[..24]);
    FixturePayload {
        public_key,
        manifest_path,
        manifest,
        manifest_signature,
        manifest_etag,
        redirect_path,
        redirect_location,
        package_path,
        package_bytes,
    }
}

fn static_fixture_response(
    payload: &FixturePayload,
    request: &MockHttpRequest,
) -> Option<MockHttpResponse> {
    if request.path == payload.manifest_path {
        return Some(
            MockHttpResponse::new(200, payload.manifest.clone())
                .header("ETag", payload.manifest_etag.clone()),
        );
    }
    if request.path == format!("{}.minisig", payload.manifest_path) {
        return Some(MockHttpResponse::new(
            200,
            payload.manifest_signature.clone().into_bytes(),
        ));
    }
    if request.path == payload.redirect_path {
        return Some(
            MockHttpResponse::new(302, Vec::new())
                .header("Location", payload.redirect_location.clone()),
        );
    }
    None
}

fn start_payload_server<F>(
    large_package: bool,
    requests: Arc<Mutex<Vec<LoggedRequest>>>,
    mut package_handler: F,
) -> (MockHttpServer, FixturePayload)
where
    F: FnMut(&FixturePayload, &MockHttpRequest) -> MockHttpResponse + Send + 'static,
{
    let slot = Arc::new(Mutex::new(None::<FixturePayload>));
    let slot_for_build = Arc::clone(&slot);
    let server = MockHttpServer::start(move |base| {
        let payload = fixture_payload(base, large_package);
        *slot_for_build.lock().expect("payload slot") = Some(payload.clone());
        move |request: &MockHttpRequest| {
            requests.lock().expect("request log").push(LoggedRequest {
                target: request.target.clone(),
                path: request.path.clone(),
            });
            if let Some(response) = static_fixture_response(&payload, request) {
                return response;
            }
            if request.path == payload.package_path {
                return package_handler(&payload, request);
            }
            MockHttpResponse::new(404, Vec::new())
        }
    });
    let payload = slot
        .lock()
        .expect("payload slot")
        .take()
        .expect("fixture payload initialized");
    (server, payload)
}

fn engine_for_feed(root: &Path, feed_url: String, public_key: &str) -> UpdateEngine {
    UpdateEngine {
        home: root.join("runtime"),
        feed_url: String::new(),
        feed_dev: Some(feed_url),
        feed_stable: None,
        feed_nightly: None,
        current_version: CURRENT_VERSION.to_string(),
        current_track: Some(UpdateTrack::Dev),
        public_key: public_key.to_string(),
        exe: root.join("Weir.exe"),
    }
}

fn part_file_sizes(home: &Path) -> Vec<u64> {
    let mut sizes = Vec::new();
    let Ok(entries) = fs::read_dir(home.join("updater")) else {
        return sizes;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".part")
            && let Ok(metadata) = entry.metadata()
        {
            sizes.push(metadata.len());
        }
    }
    sizes.sort_unstable();
    sizes
}

fn range_offset(range: &str) -> Option<usize> {
    let rest = range.strip_prefix("bytes=")?;
    let (start, _end) = rest.split_once('-')?;
    start.parse::<usize>().ok()
}

fn route_log(home: &Path) -> String {
    fs::read_to_string(home.join("logs").join("supervisor.log")).unwrap_or_default()
}

#[test]
fn scenario_a_notify_cache_then_download_bypasses_etag_and_reaches_ready() {
    let root = temp_root("scenario-a");
    seed_root(&root);
    let feed = FlowFeed::start(Arc::new(AtomicBool::new(false)));
    let engine = engine_for(&root, &feed, CURRENT_VERSION);
    let home = root.join("runtime");

    let notify = engine.check(UpdateTrack::Dev, UpdateMode::Notify, None);
    assert_eq!(
        notify,
        CheckOutcome::Available {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        }
    );
    let pending = load_pending_release(&home).expect("pending release cache");
    assert_eq!(pending.version, TARGET_VERSION);
    let etag_path = home.join("updater").join("etag-dev.txt");
    assert_eq!(
        fs::read_to_string(&etag_path).expect("etag-dev.txt"),
        feed.etag()
    );

    feed.clear_requests();
    let progress = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let progress_sink = Arc::clone(&progress);
    let download =
        engine.download_update_for_version(UpdateTrack::Dev, None, TARGET_VERSION, &move |event| {
            if matches!(event, StageProgress::Downloading { .. }) {
                progress_sink.fetch_add(1, Ordering::Relaxed);
            }
        });
    assert_eq!(
        download,
        CheckOutcome::Ready {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        },
        "download intent must bypass the notify ETag and stage the verified zip"
    );
    assert!(progress.load(Ordering::Relaxed) > 0);
    let requests = feed.requests();
    let manifest_requests: Vec<&(String, String)> = requests
        .iter()
        .filter(|(path, _)| path == &feed.manifest_path)
        .collect();
    assert!(
        !manifest_requests.is_empty(),
        "download must refetch the signed manifest: {requests:?}"
    );
    assert!(
        manifest_requests
            .iter()
            .all(|(_, if_none_match)| if_none_match.is_empty()),
        "download intent must never send If-None-Match: {manifest_requests:?}"
    );
    let lang = weir_contract::build_info::LANG_CODE;
    assert!(
        requests
            .iter()
            .any(|(path, _)| path == &format!("/assets/redirect-{lang}-portable.zip")),
        "mock package must be fetched through the redirect route: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|(path, _)| path == &format!("/assets/Weir-{lang}-portable.zip")),
        "mock zip payload must be downloaded: {requests:?}"
    );
    let staged = load_staged_update(&home).expect("staged verified package");
    assert_eq!(staged.version, TARGET_VERSION);
    let status: serde_json::Value = serde_json::from_slice(
        &fs::read(home.join("updater").join("status.json")).expect("status.json"),
    )
    .expect("parse status");
    assert_eq!(status["status"], "ready");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scenario_b_background_304_keeps_available_without_overwriting_not_modified() {
    let root = temp_root("scenario-b");
    seed_root(&root);
    let feed = FlowFeed::start(Arc::new(AtomicBool::new(false)));
    let engine = engine_for(&root, &feed, CURRENT_VERSION);
    let home = root.join("runtime");

    assert_eq!(
        engine.check(UpdateTrack::Dev, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        }
    );
    assert_eq!(
        fs::read_to_string(home.join("updater").join("etag-dev.txt")).expect("etag"),
        feed.etag()
    );

    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Dev, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        },
        "background 304 with a newer cached manifest must stay UpdateAvailable"
    );
    let requests = feed.requests();
    assert!(
        requests
            .iter()
            .any(|(path, if_none_match)| path == &feed.manifest_path
                && if_none_match == &feed.etag()),
        "background poll must replay the persisted ETag: {requests:?}"
    );
    let status: serde_json::Value = serde_json::from_slice(
        &fs::read(home.join("updater").join("status.json")).expect("status.json"),
    )
    .expect("parse status");
    assert_eq!(status["status"], "available");
    assert_ne!(status["status"], "not_modified");
    assert_eq!(
        load_pending_release(&home)
            .expect("pending release")
            .version,
        TARGET_VERSION
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scenario_c_package_http_500_fails_visibly_then_retry_reaches_ready() {
    let root = temp_root("scenario-c");
    seed_root(&root);
    let fail_package = Arc::new(AtomicBool::new(true));
    let feed = FlowFeed::start(Arc::clone(&fail_package));
    let engine = engine_for(&root, &feed, CURRENT_VERSION);
    let home = root.join("runtime");

    let failed =
        engine.download_update_for_version(UpdateTrack::Dev, None, TARGET_VERSION, &|_| {});
    match failed {
        CheckOutcome::Error(err) => {
            assert!(
                err.detail.contains("500") || err.detail.contains("package download"),
                "unexpected failure detail: {}",
                err.detail
            );
        }
        other => panic!("package HTTP 500 must return Error, got {other:?}"),
    }
    assert!(
        !staged_manifest_path(&home).exists(),
        "failed download must not leave a staged package"
    );
    let status: serde_json::Value = serde_json::from_slice(
        &fs::read(home.join("updater").join("status.json")).expect("status.json"),
    )
    .expect("parse status");
    assert_eq!(status["status"], "error");

    fail_package.store(false, Ordering::SeqCst);
    let retry = engine.download_update_for_version(UpdateTrack::Dev, None, TARGET_VERSION, &|_| {});
    assert_eq!(
        retry,
        CheckOutcome::Ready {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        },
        "retrying after a failed package download must recover into Ready"
    );
    assert!(staged_manifest_path(&home).is_file());
    assert_eq!(
        load_staged_update(&home).expect("staged").version,
        TARGET_VERSION
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scenario_1_proxy_priority_uses_proxy_and_never_touches_direct() {
    let root = temp_root("scenario-1-proxy-priority");
    seed_root(&root);
    let direct_requests = Arc::new(Mutex::new(Vec::new()));
    let direct_log = Arc::clone(&direct_requests);
    let direct = MockHttpServer::start(move |_base| {
        move |request: &MockHttpRequest| {
            direct_log.lock().expect("direct log").push(LoggedRequest {
                target: request.target.clone(),
                path: request.path.clone(),
            });
            MockHttpResponse::new(404, Vec::new())
        }
    });
    let direct_base = direct.url("");
    let payload = fixture_payload(&direct_base, false);
    let proxy_requests = Arc::new(Mutex::new(Vec::new()));
    let proxy_log = Arc::clone(&proxy_requests);
    let proxy_payload = payload.clone();
    let proxy = MockHttpServer::start(move |_base| {
        move |request: &MockHttpRequest| {
            proxy_log.lock().expect("proxy log").push(LoggedRequest {
                target: request.target.clone(),
                path: request.path.clone(),
            });
            if let Some(response) = static_fixture_response(&proxy_payload, request) {
                return response;
            }
            if request.path == proxy_payload.package_path {
                return MockHttpResponse::new(200, proxy_payload.package_bytes.clone());
            }
            MockHttpResponse::new(404, Vec::new())
        }
    });
    let home = root.join("runtime");
    let engine = engine_for_feed(
        &root,
        format!("{direct_base}{}", payload.manifest_path),
        &payload.public_key,
    );
    let outcome = engine.download_update_for_version(
        UpdateTrack::Dev,
        Some(proxy.port()),
        TARGET_VERSION,
        &|_| {},
    );
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        }
    );
    assert!(
        direct_requests.lock().expect("direct log").is_empty(),
        "the direct origin must not be contacted while the local proxy succeeds"
    );
    let proxy_records = proxy_requests.lock().expect("proxy log");
    assert!(
        proxy_records
            .iter()
            .any(|request| request.path == payload.manifest_path
                && request.target.starts_with("http://")),
        "manifest must be fetched through the proxy in absolute-form: {proxy_records:?}"
    );
    assert!(
        proxy_records
            .iter()
            .any(|request| request.path == payload.package_path),
        "package bytes must come from the proxy: {proxy_records:?}"
    );
    drop(proxy_records);
    let log = route_log(&home);
    assert!(
        log.contains("[updater] route") && log.contains("path=proxy"),
        "supervisor.log must record the desensitized proxy route: {log}"
    );
    assert!(part_file_sizes(&home).is_empty());
    assert_eq!(
        load_staged_update(&home).expect("staged").version,
        TARGET_VERSION
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scenario_2_proxy_failure_retries_then_falls_back_to_direct() {
    let root = temp_root("scenario-2-direct-fallback");
    seed_root(&root);
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (origin, payload) = start_payload_server(false, Arc::clone(&requests), |payload, _| {
        MockHttpResponse::new(200, payload.package_bytes.clone())
    });
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let hits_log = Arc::clone(&proxy_hits);
    let proxy = MockHttpServer::start(move |_base| {
        move |_request: &MockHttpRequest| {
            hits_log.fetch_add(1, Ordering::SeqCst);
            MockHttpResponse::disconnect()
        }
    });
    let home = root.join("runtime");
    let engine = engine_for_feed(
        &root,
        origin.url(&payload.manifest_path),
        &payload.public_key,
    );
    let outcome = engine.download_update_for_version(
        UpdateTrack::Dev,
        Some(proxy.port()),
        TARGET_VERSION,
        &|_| {},
    );
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        }
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        3,
        "a failing proxy route must be retried up to three total attempts"
    );
    let records = requests.lock().expect("origin requests");
    assert!(
        records
            .iter()
            .all(|request| !request.target.starts_with("http://")),
        "fallback direct requests must not use absolute proxy-form targets: {records:?}"
    );
    assert!(
        records
            .iter()
            .any(|request| request.path == payload.package_path)
    );
    drop(records);
    let log = route_log(&home);
    assert!(
        log.contains("proxy -> retry") && log.contains("proxy -> retry -> direct_fallback"),
        "supervisor.log must record proxy retry and direct fallback transitions: {log}"
    );
    assert!(part_file_sizes(&home).is_empty());
    assert_eq!(
        load_staged_update(&home).expect("staged").version,
        TARGET_VERSION
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scenario_3_weak_network_resumes_part_with_range_and_reaches_ready() {
    let root = temp_root("scenario-3-range-resume");
    seed_root(&root);
    let home = root.join("runtime");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let package_ranges = Arc::new(Mutex::new(Vec::new()));
    let ranges_log = Arc::clone(&package_ranges);
    let part_sizes_seen = Arc::new(Mutex::new(Vec::new()));
    let parts_log = Arc::clone(&part_sizes_seen);
    let home_for_handler = home.clone();
    let (origin, payload) =
        start_payload_server(true, Arc::clone(&requests), move |payload, req| {
            ranges_log.lock().expect("ranges").push(req.range.clone());
            parts_log
                .lock()
                .expect("part sizes")
                .push(part_file_sizes(&home_for_handler));
            let total = payload.package_bytes.len();
            let cut = total * 2 / 5;
            if req.range.is_empty() {
                return MockHttpResponse::new(200, payload.package_bytes.clone())
                    .header("Accept-Ranges", "bytes")
                    .truncate_after(cut);
            }
            let offset = range_offset(&req.range).expect("range offset");
            assert_eq!(offset, cut, "resume must start at bytes already written");
            MockHttpResponse::new(206, payload.package_bytes[offset..].to_vec())
                .header("Accept-Ranges", "bytes")
                .header(
                    "Content-Range",
                    format!("bytes {offset}-{}/{}", total - 1, total),
                )
        });
    let engine = engine_for_feed(
        &root,
        origin.url(&payload.manifest_path),
        &payload.public_key,
    );
    let outcome =
        engine.download_update_for_version(UpdateTrack::Dev, None, TARGET_VERSION, &|_| {});
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        }
    );
    let cut = payload.package_bytes.len() * 2 / 5;
    assert_eq!(
        package_ranges.lock().expect("ranges").clone(),
        vec![String::new(), format!("bytes={cut}-")]
    );
    let observed = part_sizes_seen.lock().expect("part sizes").clone();
    assert_eq!(observed.len(), 2);
    assert!(
        observed[0].is_empty(),
        "first attempt starts without a part file"
    );
    assert_eq!(
        observed[1],
        vec![cut as u64],
        "the partial response must be persisted in a .part file before Range resume"
    );
    assert!(part_file_sizes(&home).is_empty());
    let log = route_log(&home);
    assert!(
        log.contains("direct -> retry"),
        "supervisor.log must record the direct retry transition: {log}"
    );
    let staged = load_staged_update(&home).expect("staged");
    assert_eq!(staged.version, TARGET_VERSION);
    assert_eq!(staged.package_sha256, sha256_hex(&payload.package_bytes));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scenario_4_range_ignored_200_resets_part_without_corruption() {
    let root = temp_root("scenario-4-range-reset");
    seed_root(&root);
    let home = root.join("runtime");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let package_ranges = Arc::new(Mutex::new(Vec::new()));
    let ranges_log = Arc::clone(&package_ranges);
    let part_sizes_seen = Arc::new(Mutex::new(Vec::new()));
    let parts_log = Arc::clone(&part_sizes_seen);
    let home_for_handler = home.clone();
    let (origin, payload) =
        start_payload_server(true, Arc::clone(&requests), move |payload, req| {
            ranges_log.lock().expect("ranges").push(req.range.clone());
            parts_log
                .lock()
                .expect("part sizes")
                .push(part_file_sizes(&home_for_handler));
            let total = payload.package_bytes.len();
            let cut = total * 2 / 5;
            if req.range.is_empty() {
                return MockHttpResponse::new(200, payload.package_bytes.clone())
                    .truncate_after(cut);
            }
            MockHttpResponse::new(200, payload.package_bytes.clone())
        });
    let engine = engine_for_feed(
        &root,
        origin.url(&payload.manifest_path),
        &payload.public_key,
    );
    let outcome =
        engine.download_update_for_version(UpdateTrack::Dev, None, TARGET_VERSION, &|_| {});
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: TARGET_VERSION.into(),
            channel_switch: false,
        }
    );
    let cut = payload.package_bytes.len() * 2 / 5;
    assert_eq!(
        package_ranges.lock().expect("ranges").clone(),
        vec![String::new(), format!("bytes={cut}-")]
    );
    let observed = part_sizes_seen.lock().expect("part sizes").clone();
    assert_eq!(observed.len(), 2);
    assert_eq!(observed[1], vec![cut as u64]);
    assert!(part_file_sizes(&home).is_empty());
    let staged = load_staged_update(&home).expect("staged");
    assert_eq!(staged.version, TARGET_VERSION);
    assert_eq!(staged.package_sha256, sha256_hex(&payload.package_bytes));
    let _ = fs::remove_dir_all(&root);
}
