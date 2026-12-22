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
    /// Use the in-memory UWP fixture for `weir uwp` (never touches the host).
    #[arg(long, global = true)]
    mock: bool,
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
    /// Inspect or change per-user autostart (off, user without UAC, elevated via one-time UAC).
    Autostart {
        #[command(subcommand)]
        cmd: AutostartCmd,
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
    /// Inspect or update runtime/settings.json preferences with effect levels.
    Settings {
        #[command(subcommand)]
        cmd: SettingsCmd,
    },
    /// Manage managed override rules (prepend / append / disable slots).
    Rule {
        #[command(subcommand)]
        cmd: RuleCmd,
    },
    /// Inspect, diff, validate, roll back or reset runtime/override.json.
    Override {
        #[command(subcommand)]
        cmd: OverrideCmd,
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
    /// Inspect or change UWP AppContainer loopback exemptions (CheckNetIsolation).
    Uwp {
        #[command(subcommand)]
        cmd: UwpCmd,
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

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AutostartArg {
    Off,
    User,
    Elevated,
}

impl AutostartArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::User => "user",
            Self::Elevated => "elevated",
        }
    }
}

#[derive(Subcommand, Debug)]
enum AutostartCmd {
    /// Show configured mode, live registry/task state, path drift and conflicts.
    Status(JsonOut),
    /// Apply one autostart mode; writes require Agent control=Full and never trigger UAC.
    Set {
        mode: AutostartArg,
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
enum SettingsCmd {
    /// List every known settings key with its effective value, range and effect level.
    List(JsonOut),
    /// Show one settings key with its effective value and effect level.
    Get {
        key: String,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Validate and atomically write one key; returns applied + effect (live/core_restart/ui_restart).
    Set {
        key: String,
        value: String,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RulePosArg {
    Prepend,
    Append,
    Disable,
}

impl RulePosArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepend => "prepend",
            Self::Append => "append",
            Self::Disable => "disable",
        }
    }
}

#[derive(Subcommand, Debug)]
enum RuleCmd {
    /// List managed rule slots, or effective merged rules with --effective.
    List {
        /// Show effective rules merged with the current subscription.
        #[arg(long)]
        effective: bool,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Add a rule to the prepend or append slot (transactional write to override.json).
    Add {
        /// Slot to insert into: prepend (highest priority) or append (fallback).
        #[arg(long, value_enum, default_value = "prepend")]
        pos: RulePosArg,
        /// Rule in mihomo `TYPE,payload,target` form.
        rule: String,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Remove a managed rule, or add it to the exact-match disable list.
    Remove {
        /// Rule string to remove.
        rule: String,
        /// Restrict removal to one slot instead of auto-detecting.
        #[arg(long, value_enum)]
        pos: Option<RulePosArg>,
        #[command(flatten)]
        out: JsonOut,
    },
}

#[derive(Subcommand, Debug)]
enum OverrideCmd {
    /// Show the active override document summary (redacted).
    Show(JsonOut),
    /// Diff runtime/override.json against runtime/override.json.bak.
    Diff(JsonOut),
    /// Read-only schema + compose + mihomo -t preflight (optional file inside runtime/).
    Validate {
        /// Optional path inside the runtime directory (for example override.json.bak).
        path: Option<String>,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Restore runtime/override.json from override.json.bak through preflight.
    Rollback(JsonOut),
    /// Reset runtime/override.json to {} through preflight (previous file kept as .bak).
    Reset(JsonOut),
}

#[derive(Subcommand, Debug)]
enum UwpCmd {
    /// List installed UWP AppContainers with loopback exemption status.
    List(JsonOut),
    /// Add or remove one exemption by SID/package family name, or all with --all.
    Exempt {
        /// AppContainer SID or package family name.
        target: Option<String>,
        /// Apply to every installed UWP package.
        #[arg(long, conflicts_with = "target")]
        all: bool,
        /// Remove the exemption instead of adding it.
        #[arg(long)]
        remove: bool,
        #[command(flatten)]
        out: JsonOut,
    },
    /// Restore defaults by clearing the loopback exemption list.
    Clear(JsonOut),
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
        Cmd::Autostart { cmd } => match cmd {
            AutostartCmd::Status(out) => Plan {
                json: top_json || out.json,
                tool: "autostart",
                action: "status",
                args: Value::Object(map),
            },
            AutostartCmd::Set { mode, out } => {
                map.insert("mode".into(), json!(mode.as_str()));
                Plan {
                    json: top_json || out.json,
                    tool: "autostart",
                    action: "set",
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
        Cmd::Settings { cmd } => match cmd {
            SettingsCmd::List(out) => Plan {
                json: top_json || out.json,
                tool: "settings",
                action: "list",
                args: Value::Object(map),
            },
            SettingsCmd::Get { key, out } => {
                map.insert("key".into(), json!(key));
                Plan {
                    json: top_json || out.json,
                    tool: "settings",
                    action: "get",
                    args: Value::Object(map),
                }
            }
            SettingsCmd::Set { key, value, out } => {
                map.insert("key".into(), json!(key));
                map.insert("value".into(), json!(value));
                Plan {
                    json: top_json || out.json,
                    tool: "settings",
                    action: "set",
                    args: Value::Object(map),
                }
            }
        },
        Cmd::Rule { cmd } => match cmd {
            RuleCmd::List { effective, out } => {
                map.insert("effective".into(), json!(effective));
                Plan {
                    json: top_json || out.json,
                    tool: "rule",
                    action: "list",
                    args: Value::Object(map),
                }
            }
            RuleCmd::Add { pos, rule, out } => {
                map.insert("pos".into(), json!(pos.as_str()));
                map.insert("rule".into(), json!(rule));
                Plan {
                    json: top_json || out.json,
                    tool: "rule",
                    action: "add",
                    args: Value::Object(map),
                }
            }
            RuleCmd::Remove { rule, pos, out } => {
                map.insert("rule".into(), json!(rule));
                if let Some(pos) = pos {
                    map.insert("pos".into(), json!(pos.as_str()));
                }
                Plan {
                    json: top_json || out.json,
                    tool: "rule",
                    action: "remove",
                    args: Value::Object(map),
                }
            }
        },
        Cmd::Override { cmd } => match cmd {
            OverrideCmd::Show(out) => Plan {
                json: top_json || out.json,
                tool: "override",
                action: "show",
                args: Value::Object(map),
            },
            OverrideCmd::Diff(out) => Plan {
                json: top_json || out.json,
                tool: "override",
                action: "diff",
                args: Value::Object(map),
            },
            OverrideCmd::Validate { path, out } => {
                optional_str(&mut map, "path", path);
                Plan {
                    json: top_json || out.json,
                    tool: "override",
                    action: "validate",
                    args: Value::Object(map),
                }
            }
            OverrideCmd::Rollback(out) => Plan {
                json: top_json || out.json,
                tool: "override",
                action: "rollback",
                args: Value::Object(map),
            },
            OverrideCmd::Reset(out) => Plan {
                json: top_json || out.json,
                tool: "override",
                action: "reset",
                args: Value::Object(map),
            },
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
        Cmd::Audit { .. } | Cmd::Ai { .. } | Cmd::Uwp { .. } => {
            unreachable!("handled before planning")
        }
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
    let mock = cli.mock;
    match cli.cmd {
        Cmd::Schema => {
            let schema = agent::schema_json();
            println!(
                "{}",
                serde_json::to_string(&schema).unwrap_or_else(|_| "{}".to_string())
            );
            0
        }
        Cmd::Uwp { cmd } => match cmd {
            UwpCmd::List(out) => emit(top_json || out.json, crate::uwp::cli_list(&home, mock)),
            UwpCmd::Exempt {
                target,
                all,
                remove,
                out,
            } => emit(
                top_json || out.json,
                crate::uwp::cli_exempt(&home, target.as_deref(), all, !remove, mock),
            ),
            UwpCmd::Clear(out) => emit(top_json || out.json, crate::uwp::cli_clear(&home, mock)),
        },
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
