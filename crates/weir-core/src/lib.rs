#![recursion_limit = "256"]

#[cfg(all(feature = "lang-zh", feature = "lang-en"))]
compile_error!("features `lang-zh` and `lang-en` are mutually exclusive");
#[cfg(not(any(feature = "lang-zh", feature = "lang-en")))]
compile_error!("exactly one of `lang-zh` or `lang-en` must be enabled");

pub mod agent;
pub mod ai;
mod ai_bind;
pub mod app_whitelist;
pub mod audit;
pub mod autostart;
pub mod cli;
pub mod config_pipeline;
pub mod daemon;
pub mod data_plane;
mod delay_test;
pub mod local_nodes;
pub mod mcp;
pub mod mihomo_api;
pub mod net_conflict;
pub mod node_detail;
pub mod override_doc;
pub mod override_store;
pub mod probe;
pub mod settings;
pub mod subscription;
pub mod supervisor;
pub mod sysproxy_guard;
pub mod sysproxy_owner;
pub mod takeover;
pub mod tray;
pub mod tun;
pub mod uwp;
