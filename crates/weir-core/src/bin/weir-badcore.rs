fn main() {
    // Deliberate unhealthy fixture for the A/B rollback drill: stays alive,
    // consumes the same CLI arguments, and never opens the API or proxy port.
    let _ = std::env::args().count();
    std::thread::sleep(std::time::Duration::from_secs(90));
}
