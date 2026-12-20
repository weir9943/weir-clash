use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};

use crate::agent::{self, AgentError, Source};

const ABOUT: &str = "Weir local proxy control CLI (thin client over Contract v1)";

#[derive(Args, Debug, Clone, Copy, Default)]
struct JsonOut {
    /// Emit deterministic single-line JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Parser, Debug)]
#[command(name = "weir", version = weir_contract::build_info::DISPLAY_VERSION, about = ABOUT)]
struct Cli {
    /// Emit deterministic single-line JSON output (may also follow the subcommand).
    #[arg(long)]
    json: bool,
    /// Stream NDJSON progress events on stderr (audit / ai subcommands).
    #[arg(long, global = true)]
    progress: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Version, slot, mode, system proxy, active node, revision, core health.
    Status(JsonOut),
    /// List, select, or latency-test proxy nodes.
    Node {
        #[command(subcommand)]
        cmd: NodeCmd,
    },
    /// Get or set the core routing mode.
    Mode {
        #[command(subcommand)]
        cmd: ModeCmd,
    },
    /// Get or switch the Windows system proxy (writes require Agent control=Full).
    Sysproxy {
        #[command(subcommand)]
        cmd: SysproxyCmd,
    },
    /// Get or switch the Weir TUN (virtual NIC) service state.
    Tun {
        #[command(subcommand)]
        cmd: TunCmd,
    },
    /// Traffic summary.
    Traffic {
        #[command(subcommand)]
        cmd: TrafficCmd,
    },
    /// List active connections (opaque conn_ handles, filtered and bounded).
    Connections {
        #[arg(long)]
        query: Option<String>,
        #[arg(long, default_value_t = agent::DEFAULT_LIMIT)]
        limit: u64,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Close one active connection by its opaque handle.
    Close {
        id: String,
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Inspect, validate, patch, or reload the managed override.json.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Export a local redacted diagnostics bundle (zero network).
    Diagnostics {
        #[command(subcommand)]
        cmd: DiagnosticsCmd,
    },
    /// Network security & leak audit (connectivity, DNS, UDP/STUN, exit IP).
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// One-stop AI Agent integration (doctor, route, bind).
    Ai {
        #[command(subcommand)]
        cmd: AiCmd,
    },
    /// Print the CLI + MCP self-description JSON.
    Schema,
    /// Run the MCP stdio server (stdout carries JSON-RPC frames only).
    Mcp,
}

#[derive(Subcommand, Debug)]
enum NodeCmd {
    /// Paginated node list (limit 1..=100, default 20).
    List {
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long, default_value_t = agent::DEFAULT_LIMIT)]
        limit: u64,
        #[arg(long, default_value_t = 0)]
        offset: u64,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Select a node by exact name.
    Select {
        name: String,
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Test latency for a node, all nodes, or the active node when called bare.
    Test {
        #[arg(long, conflicts_with = "all")]
        name: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Rule,
    Global,
    Direct,
}

impl ModeArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Subcommand, Debug)]
enum ModeCmd {
    /// Show the current routing mode.
    Get(JsonOut),
    /// Switch the routing mode.
    Set {
        mode: ModeArg,
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
enum SysproxyCmd {
    /// Show system proxy state.
    Get(JsonOut),
    /// Enable system proxy (high-risk; requires Full).
    On {
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Disable system proxy.
    Off {
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
enum TunCmd {
    /// Show TUN state (installed, service, enabled, wintun readiness).
    Get(JsonOut),
    /// Enable TUN through the installed Weir TUN service (requires Full; never triggers UAC).
    On {
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Disable TUN and return to the normal-privilege core.
    Off {
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
enum TrafficCmd {
    /// Current throughput and active connection count.
    Summary(JsonOut),
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    /// Inspect the managed override (redacted, single-line content).
    Inspect(JsonOut),
    /// Read-only preflight: schema -> locked compose -> mihomo -t.
    Validate(JsonOut),
    /// Merge-patch runtime/override.json. --json carries the partial object and
    /// output is always structured JSON; --dry-run previews preflight + diff.
    Patch {
        #[arg(long = "json", value_name = "PARTIAL")]
        partial: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        if_revision: Option<u64>,
    },
    /// Force revalidate and hot reload.
    Reload {
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
enum DiagnosticsCmd {
    /// Export runtime/diagnostics/weir-diagnostics-<timestamp>.json.
    Export(JsonOut),
}

#[derive(Subcommand, Debug)]
enum AuditCmd {
    /// Run redacted network security checks (connectivity, dns, stun, ip).
    Run {
        /// Comma-separated subset of connectivity,dns,stun,ip (default all).
        #[arg(long, default_value = "connectivity,dns,stun,ip")]
        checks: String,
        /// Also open the read-only WebRTC page in the system default browser.
        #[arg(long)]
        open_browser: bool,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Open the system default browser on a read-only WebRTC check page (no WebView).
    Webrtc(JsonOut),
}

#[derive(Subcommand, Debug)]
enum AiCmd {
    /// Probe OpenAI/Codex, Anthropic/Claude, Gemini, Cursor and Copilot endpoints.
    Doctor {
        #[command(flatten)]
        out: JsonOut,
    },
    /// Manage compact AI domain routing rules in the managed override layer.
    Route {
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        reset: bool,
        #[arg(long)]
        if_revision: Option<u64>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Bind or unbind local proxy + weir mcp configs for AI agents (with backups).
    Bind {
        #[arg(long, default_value = "codex,claude,cursor,gemini,terminal")]
        targets: String,
        #[arg(long)]
        with_mcp: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        unbind: bool,
        #[arg(long)]
        config_root: Option<String>,
        #[command(flatten)]
        out: JsonOut,
    },
}

struct Plan {
    json: bool,
    tool: &'static str,
    action: &'static str,
    args: Value,
}

fn optional_u64(map: &mut Map<String, Value>, key: &str, value: Option<u64>) {
    if let Some(value) = value {
        map.insert(key.to_string(), json!(value));
    }
}

fn optional_str(map: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value {
        map.insert(key.to_string(), json!(value));
    }
}

fn plan(top_json: bool, cmd: Cmd) -> Result<Plan, Box<(bool, AgentError)>> {
    let mut map = Map::new();
    let plan = match cmd {
        Cmd::Status(out) => Plan {
            json: top_json || out.json,
            tool: "status",
            action: "",
            args: Value::Object(map),
        },
        Cmd::Node { cmd } => match cmd {
            NodeCmd::List {
                region,
                query,
                limit,
                offset,
                out,
            } => {
                optional_str(&mut map, "region", region);
                optional_str(&mut map, "query", query);
                map.insert("limit".into(), json!(limit));
                map.insert("offset".into(), json!(offset));
                Plan {
                    json: top_json || out.json,
                    tool: "node",
                    action: "list",
                    args: Value::Object(map),
                }
            }
            NodeCmd::Select {
                name,
                if_revision,
                out,
            } => {
                map.insert("name".into(), json!(name));
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "node",
                    action: "select",
                    args: Value::Object(map),
                }
            }
            NodeCmd::Test {
                name,
                all,
                if_revision,
                out,
            } => {
                optional_str(&mut map, "name", name);
                if all {
                    map.insert("all".into(), json!(true));
                }
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "node",
                    action: "test",
                    args: Value::Object(map),
                }
            }
        },
        Cmd::Mode { cmd } => match cmd {
            ModeCmd::Get(out) => Plan {
                json: top_json || out.json,
                tool: "mode",
                action: "get",
                args: Value::Object(map),
            },
            ModeCmd::Set {
                mode,
                if_revision,
                out,
            } => {
                map.insert("mode".into(), json!(mode.as_str()));
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "mode",
                    action: "set",
                    args: Value::Object(map),
                }
            }
        },
        Cmd::Sysproxy { cmd } => match cmd {
            SysproxyCmd::Get(out) => Plan {
                json: top_json || out.json,
                tool: "sysproxy",
                action: "get",
                args: Value::Object(map),
            },
            SysproxyCmd::On { if_revision, out } => {
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "sysproxy",
                    action: "on",
                    args: Value::Object(map),
                }
            }
            SysproxyCmd::Off { if_revision, out } => {
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "sysproxy",
                    action: "off",
                    args: Value::Object(map),
                }
            }
        },
        Cmd::Tun { cmd } => match cmd {
            TunCmd::Get(out) => Plan {
                json: top_json || out.json,
                tool: "tun",
                action: "get",
                args: Value::Object(map),
            },
            TunCmd::On { if_revision, out } => {
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "tun",
                    action: "on",
                    args: Value::Object(map),
                }
            }
            TunCmd::Off { if_revision, out } => {
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "tun",
                    action: "off",
                    args: Value::Object(map),
                }
            }
        },
        Cmd::Traffic { cmd } => match cmd {
            TrafficCmd::Summary(out) => Plan {
                json: top_json || out.json,
                tool: "traffic",
                action: "summary",
                args: Value::Object(map),
            },
        },
        Cmd::Connections { query, limit, out } => {
            optional_str(&mut map, "query", query);
            map.insert("limit".into(), json!(limit));
            Plan {
                json: top_json || out.json,
                tool: "traffic",
                action: "connections",
                args: Value::Object(map),
            }
        }
        Cmd::Close {
            id,
            if_revision,
            out,
        } => {
            map.insert("id".into(), json!(id));
            optional_u64(&mut map, "if_revision", if_revision);
            Plan {
                json: top_json || out.json,
                tool: "traffic",
                action: "close",
                args: Value::Object(map),
            }
        }
        Cmd::Config { cmd } => match cmd {
            ConfigCmd::Inspect(out) => Plan {
                json: top_json || out.json,
                tool: "config",
                action: "inspect",
                args: Value::Object(map),
            },
            ConfigCmd::Validate(out) => Plan {
                json: top_json || out.json,
                tool: "config",
                action: "validate",
                args: Value::Object(map),
            },
            ConfigCmd::Patch {
                partial,
                dry_run,
                if_revision,
            } => {
                let parsed: Value = match serde_json::from_str(&partial) {
                    Ok(value) => value,
                    Err(err) => {
                        return Err(Box::new((
                            true,
                            AgentError::new(
                                "BAD_PARAM",
                                format!(
                                    "--json must be a valid JSON object: {}",
                                    agent::sanitize_text(&err.to_string())
                                ),
                            ),
                        )));
                    }
                };
                if !parsed.is_object() {
                    return Err(Box::new((
                        true,
                        AgentError::new("BAD_PARAM", "--json must be a JSON object"),
                    )));
                }
                map.insert("partial".into(), parsed);
                map.insert("dry_run".into(), json!(dry_run));
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    // `--json` on this subcommand is the partial object, so patch
                    // always emits deterministic single-line JSON.
                    json: true,
                    tool: "config",
                    action: "patch",
                    args: Value::Object(map),
                }
            }
            ConfigCmd::Reload { if_revision, out } => {
                optional_u64(&mut map, "if_revision", if_revision);
                Plan {
                    json: top_json || out.json,
                    tool: "config",
                    action: "reload",
                    args: Value::Object(map),
                }
            }
        },
        Cmd::Diagnostics { cmd } => match cmd {
            DiagnosticsCmd::Export(out) => Plan {
                json: top_json || out.json,
                tool: "diagnostics",
                action: "export",
                args: Value::Object(map),
            },
        },
        Cmd::Schema | Cmd::Mcp => unreachable!("handled before planning"),
        Cmd::Audit { .. } | Cmd::Ai { .. } => unreachable!("handled before planning"),
    };
    Ok(plan)
}

fn emit(json: bool, result: Result<Value, AgentError>) -> i32 {
    let exit = match &result {
        Ok(_) => 0,
        Err(err) => err.exit_code(),
    };
    let envelope = agent::envelope(result);
    let text = if json {
        serde_json::to_string(&envelope)
    } else {
        serde_json::to_string_pretty(&envelope)
    }
    .unwrap_or_else(|_| {
        "{\"ok\":false,\"error\":{\"code\":\"INTERNAL\",\"message\":\"serialize failed\"}}".into()
    });
    println!("{text}");
    exit
}

pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            return code;
        }
    };
    let home = weir_contract::resolve_home();
    let top_json = cli.json;
    let progress = cli.progress;
    match cli.cmd {
        Cmd::Schema => {
            let schema = agent::schema_json();
            println!(
                "{}",
                serde_json::to_string(&schema).unwrap_or_else(|_| "{}".to_string())
            );
            0
        }
        Cmd::Mcp => crate::mcp::run(home),
        Cmd::Audit { cmd } => match cmd {
            AuditCmd::Run {
                checks,
                open_browser,
                out,
            } => {
                let mut map = Map::new();
                map.insert("checks".into(), json!(checks));
                map.insert("open_browser".into(), json!(open_browser));
                emit(
                    top_json || out.json,
                    crate::audit::run_audit(&home, &Value::Object(map), progress),
                )
            }
            AuditCmd::Webrtc(out) => emit(top_json || out.json, crate::audit::open_webrtc_page()),
        },
        Cmd::Ai { cmd } => match cmd {
            AiCmd::Doctor { out } => emit(
                top_json || out.json,
                crate::ai::doctor(&home, &json!({}), progress),
            ),
            AiCmd::Route {
                group,
                node,
                dry_run,
                apply,
                reset,
                if_revision,
                out,
            } => {
                let mut map = Map::new();
                optional_str(&mut map, "group", group);
                optional_str(&mut map, "node", node);
                optional_u64(&mut map, "if_revision", if_revision);
                map.insert("dry_run".into(), json!(dry_run));
                map.insert("apply".into(), json!(apply));
                map.insert("reset".into(), json!(reset));
                emit(
                    top_json || out.json,
                    crate::ai::route(&home, Source::Cli, &Value::Object(map), progress),
                )
            }
            AiCmd::Bind {
                targets,
                with_mcp,
                dry_run,
                apply,
                unbind,
                config_root,
                out,
            } => {
                let mut map = Map::new();
                map.insert("targets".into(), json!(targets));
                map.insert("with_mcp".into(), json!(with_mcp));
                map.insert("dry_run".into(), json!(dry_run));
                map.insert("apply".into(), json!(apply));
                map.insert("unbind".into(), json!(unbind));
                optional_str(&mut map, "config_root", config_root);
                emit(
                    top_json || out.json,
                    crate::ai::bind(&home, Source::Cli, &Value::Object(map), progress),
                )
            }
        },
        cmd => match plan(top_json, cmd) {
            Ok(plan) => {
                let action = if plan.action.is_empty() {
                    None
                } else {
                    Some(plan.action)
                };
                let result = agent::execute(&home, Source::Cli, plan.tool, action, &plan.args);
                emit(plan.json, result)
            }
            Err(err) => {
                let (json, err) = *err;
                emit(json, Err(err))
            }
        },
    }
}
