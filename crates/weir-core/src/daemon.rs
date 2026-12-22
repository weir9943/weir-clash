use std::fs::OpenOptions;
use std::io::Write;
use std::time::Duration;

use chrono::Local;
use serde_json::{Value, json};
use weir_contract::{
    CONTRACT_VERSION, RuntimePaths, normalize_slot, read_control_info, rpc_call_from,
};

use crate::supervisor::Supervisor;

/// Internal daemon entry exposed through the hidden `weir.exe supervise|rpc`
/// subcommands. Kept out of the public CLI schema on purpose.
pub fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("rpc") => run_rpc(&args[1..]),
        Some("supervise") | None => {
            supervise();
            0
        }
        Some("version") | Some("--version") => {
            println!(
                "weir supervisor {} · contract v{CONTRACT_VERSION}",
                weir_contract::build_info::DISPLAY_VERSION
            );
            0
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            eprintln!("usage: weir [supervise | rpc <op> [json] | version]");
            2
        }
    }
}

fn supervise() {
    let paths = RuntimePaths::new(weir_contract::resolve_home());
    let _control_plane_guard = match weir_contract::instance::acquire_control_plane(&paths.home) {
        Ok(guard) => guard,
        Err(err) => {
            let line = weir_diagnostics::redact_text(&format!(
                "[{}] supervisor refused control-plane takeover: {}\n",
                Local::now().format("%Y-%m-%d %H:%M:%S"),
                err
            ));
            let _ = std::fs::create_dir_all(&paths.logs);
            if let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&paths.supervisor_log)
            {
                let _ = file.write_all(line.as_bytes());
            }
            eprintln!("{line}");
            return;
        }
    };
    match Supervisor::bootstrap(paths.clone()) {
        Ok((sup, listener)) => {
            let control_port = sup.control_port();
            let token = sup.ui_token().to_string();
            crate::tray::spawn(control_port, token);
            sup.run(listener);
        }
        Err(err) => {
            let line = weir_diagnostics::redact_text(&format!(
                "[{}] supervisor bootstrap failed: {}\n",
                Local::now().format("%Y-%m-%d %H:%M:%S"),
                err
            ));
            let _ = std::fs::create_dir_all(&paths.logs);
            if let Ok(mut file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&paths.supervisor_log)
            {
                let _ = file.write_all(line.as_bytes());
            }
            eprintln!("{line}");
        }
    }
}

fn run_rpc(args: &[String]) -> i32 {
    let Some(op_raw) = args.first().map(String::as_str) else {
        eprintln!(
            "usage: weir rpc <snapshot|config-reload|system-proxy on|off|switch-slot a|b|set-mode rule|global|direct|core-on|core-off|shutdown>"
        );
        return 2;
    };
    let second = args.get(1).map(String::as_str);
    let (op, params, timeout_ms): (&str, Value, u64) = match op_raw {
        "snapshot" | "status" => ("snapshot", json!({}), 2_000),
        "config-reload" | "revalidate_config" => ("revalidate_config", json!({}), 8_000),
        "switch-slot" => {
            let Some(slot) = second.and_then(normalize_slot) else {
                eprintln!("switch-slot needs slot a or b");
                return 2;
            };
            ("switch_slot", json!({ "slot": slot }), 30_000)
        }
        "system-proxy" => {
            let enabled = matches!(second, Some("on") | Some("true") | Some("1"));
            ("set_system_proxy", json!({ "enabled": enabled }), 12_000)
        }
        "core-on" => ("set_core_enabled", json!({ "enabled": true }), 60_000),
        "core-off" => ("set_core_enabled", json!({ "enabled": false }), 30_000),
        "set-mode" => {
            let Some(mode) = second else {
                eprintln!("set-mode needs rule|global|direct");
                return 2;
            };
            ("set_mode", json!({ "mode": mode }), 5_000)
        }
        "shutdown" => ("shutdown", json!({}), 5_000),
        other => {
            let params = second
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .unwrap_or_else(|| json!({}));
            (other, params, 15_000)
        }
    };
    let paths = RuntimePaths::new(weir_contract::resolve_home());
    let Some(control) = read_control_info(&paths.control_file) else {
        eprintln!(
            "supervisor control file not found at {}",
            paths.control_file.display()
        );
        return 1;
    };
    // read_control_info rejects missing or zero ports; the supervisor binds a
    // random loopback port and records the actual endpoint in run/control.json.
    let port = control.port;
    match rpc_call_from(
        port,
        &control.token,
        1,
        op,
        params,
        Duration::from_millis(timeout_ms),
        "internal",
    ) {
        Ok(response) => {
            let pretty = if response.ok {
                serde_json::to_string_pretty(&response.data).unwrap_or_default()
            } else {
                serde_json::to_string_pretty(&response).unwrap_or_default()
            };
            println!("{pretty}");
            if response.ok { 0 } else { 1 }
        }
        Err(err) => {
            eprintln!("rpc failed: {err}");
            1
        }
    }
}
