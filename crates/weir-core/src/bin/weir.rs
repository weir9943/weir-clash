fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Internal daemon modes stay out of clap/schema so the machine contract is unchanged.
    if matches!(
        args.first().map(String::as_str),
        Some("supervise") | Some("rpc")
    ) {
        std::process::exit(weir_core::daemon::run(&args));
    }
    std::process::exit(weir_core::cli::run());
}
