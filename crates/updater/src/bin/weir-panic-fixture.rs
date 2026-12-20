use std::path::PathBuf;

use weir_updater::boot_guard::{StartupOutcome, startup_check};

const BAD_VERSION: &str = "0.3.9-bad";

fn main() {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(weir_contract::UI_EXE_NAME));
    let home = std::env::var("WEIR_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| exe.parent().map(|p| p.join("runtime")).unwrap_or_default());
    if let StartupOutcome::RolledBack(notice) = startup_check(&home, &exe, BAD_VERSION) {
        println!(
            "rollback complete: {} -> {}",
            notice.from_version, notice.to_version
        );
        return;
    }
    println!("simulated bad release {BAD_VERSION} started; panicking in 2s");
    std::thread::sleep(std::time::Duration::from_secs(2));
    panic!("simulated startup crash in {BAD_VERSION}");
}
