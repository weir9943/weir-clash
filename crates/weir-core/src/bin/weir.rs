fn main() {
    // Controlled elevated autostart helper stays out of the public CLI schema.
    if let Some(code) = weir_contract::autostart::try_run_helper_from_env() {
        std::process::exit(code);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Internal daemon modes stay out of clap/schema so the machine contract is unchanged.
    if matches!(
        args.first().map(String::as_str),
        Some("supervise") | Some("rpc")
    ) {
        std::process::exit(weir_core::daemon::run(&args));
    }
    if args.first().map(String::as_str) == Some("apply-update") {
        std::process::exit(weir_updater::handoff::run_apply_update_cli(&args[1..]));
    }
    if args.first().map(String::as_str) == Some("apply-rollback") {
        std::process::exit(weir_updater::handoff::run_apply_rollback_cli(&args[1..]));
    }
    std::process::exit(weir_core::cli::run());
}
