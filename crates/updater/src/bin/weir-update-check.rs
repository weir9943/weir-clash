use std::path::PathBuf;

use weir_updater::{CheckOutcome, UpdateEngine, UpdateMode, UpdateTrack};

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|ix| args.get(ix + 1))
        .cloned()
}

/// Parses `--current-track`: `preview`/`nightly` maps to the preview track,
/// `none`/`unknown`/empty means the running channel is unknown and keeps the
/// strict same-channel gate, anything else maps to stable.
fn parse_current_track(value: &str) -> Option<UpdateTrack> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "unknown" => None,
        "dev" => Some(UpdateTrack::Dev),
        "nightly" | "preview" => Some(UpdateTrack::Nightly),
        _ => Some(UpdateTrack::Stable),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let home = PathBuf::from(arg(&args, "--home").expect("--home"));
    let exe = PathBuf::from(arg(&args, "--exe").expect("--exe"));
    let feed_url = arg(&args, "--feed").expect("--feed");
    let pubkey_path = arg(&args, "--pubkey-file").expect("--pubkey-file");
    let current_version = arg(&args, "--version").unwrap_or_else(|| "0.2.0".to_string());
    let track = UpdateTrack::parse(&arg(&args, "--track").unwrap_or_else(|| "stable".into()));
    let mode = UpdateMode::parse(&arg(&args, "--mode").unwrap_or_else(|| "auto".into()));
    let checks: usize = arg(&args, "--checks")
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let proxy_port: Option<u16> = arg(&args, "--proxy-port").and_then(|v| v.parse().ok());
    let current_track = arg(&args, "--current-track").and_then(|raw| parse_current_track(&raw));
    let public_key = std::fs::read_to_string(&pubkey_path).expect("read public key");
    let engine = UpdateEngine {
        home,
        feed_url,
        feed_dev: None,
        feed_stable: None,
        feed_nightly: None,
        current_version,
        current_track,
        public_key,
        exe,
    };
    for ix in 0..checks {
        let outcome = engine.check(track, mode, proxy_port);
        match outcome {
            CheckOutcome::Disabled => println!("check {}: DISABLED", ix + 1),
            CheckOutcome::NotModified => println!("check {}: NOT_MODIFIED_304", ix + 1),
            CheckOutcome::UpToDate { latest } => {
                println!("check {}: UP_TO_DATE latest={latest}", ix + 1)
            }
            CheckOutcome::Available {
                version,
                channel_switch,
            } => {
                if channel_switch {
                    println!("check {}: AVAILABLE version={version} switch=true", ix + 1)
                } else {
                    println!("check {}: AVAILABLE version={version}", ix + 1)
                }
            }
            CheckOutcome::Ready {
                version,
                channel_switch,
            } => {
                if channel_switch {
                    println!("check {}: READY version={version} switch=true", ix + 1)
                } else {
                    println!("check {}: READY version={version}", ix + 1)
                }
            }
            CheckOutcome::Error(err) => println!("check {}: ERROR {err}", ix + 1),
        }
    }
}
