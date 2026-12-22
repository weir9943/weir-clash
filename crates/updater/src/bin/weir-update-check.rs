use std::path::PathBuf;

use weir_updater::{CheckOutcome, UpdateEngine, UpdateMode, UpdateTrack};

fn arg(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|ix| args.get(ix + 1))
        .cloned()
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
    let public_key = std::fs::read_to_string(&pubkey_path).expect("read public key");
    let engine = UpdateEngine {
        home,
        feed_url,
        feed_stable: None,
        feed_nightly: None,
        current_version,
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
            CheckOutcome::Available { version } => {
                println!("check {}: AVAILABLE version={version}", ix + 1)
            }
            CheckOutcome::Ready { version } => {
                println!("check {}: READY version={version}", ix + 1)
            }
            CheckOutcome::Error(err) => println!("check {}: ERROR {err}", ix + 1),
        }
    }
}
