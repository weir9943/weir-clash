#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

#[cfg(all(feature = "lang-zh", feature = "lang-en"))]
compile_error!("features `lang-zh` and `lang-en` are mutually exclusive");
#[cfg(not(any(feature = "lang-zh", feature = "lang-en")))]
compile_error!("exactly one of `lang-zh` or `lang-en` must be enabled");

mod about;
mod app;
mod bridge;
mod command;
mod config;
mod console;
mod console_ui;
mod dot_matrix_loader;
mod feedback;
mod live_rates;
mod local_import;
mod mock;
mod motion_polish;
mod node_detail_ui;
mod os_integration;
mod overview;
mod page_layout;
mod prefs;
mod proxies;
mod radial;
mod runtime;
mod settings;
mod sub_ui;
mod theme;
mod traffic;
mod ui_diff;
#[cfg(test)]
mod ui_smoke_tests;
mod update;
mod update_ui;
mod uwp_ui;
mod whitelist_ui;
mod widgets;

pub(crate) static PROCESS_START: std::sync::OnceLock<std::time::Instant> =
    std::sync::OnceLock::new();

pub(crate) fn start_elapsed_ms() -> u128 {
    PROCESS_START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis()
}

use gpui_kit::component::TitleBar;
use gpui_kit::*;

use crate::app::{
    GoOverview, GoProxies, GoSettings, GoTraffic, LaunchOptions, OpenCommandPalette, Page, WeirApp,
};
use crate::theme::apply_theme;

pub(crate) fn fit_initial_window_to_work_area(
    desired: Size<Pixels>,
    minimum: Size<Pixels>,
    work_area: Option<Bounds<Pixels>>,
) -> (Size<Pixels>, Size<Pixels>) {
    let Some(work_area) = work_area else {
        return (desired, minimum);
    };
    let available_width = work_area.size.width.as_f32();
    let available_height = work_area.size.height.as_f32();
    if !available_width.is_finite()
        || !available_height.is_finite()
        || available_width <= 0.0
        || available_height <= 0.0
    {
        return (desired, minimum);
    }
    let fit_dimension = |desired: f32, minimum: f32, available: f32| -> (f32, f32) {
        let desired = if desired.is_finite() && desired > 0.0 {
            desired
        } else {
            available
        };
        let mut minimum = if minimum.is_finite() && minimum > 0.0 {
            minimum
        } else {
            1.0
        };
        minimum = minimum.min(available);
        let fitted = desired.min(available).max(minimum);
        (fitted, minimum)
    };
    let (width, min_width) = fit_dimension(
        desired.width.as_f32(),
        minimum.width.as_f32(),
        available_width,
    );
    let (height, min_height) = fit_dimension(
        desired.height.as_f32(),
        minimum.height.as_f32(),
        available_height,
    );
    (
        size(px(width), px(height)),
        size(px(min_width), px(min_height)),
    )
}

fn parse_page(value: &str) -> Page {
    match value.to_ascii_lowercase().as_str() {
        "proxies" | "nodes" => Page::Proxies,
        "traffic" | "connections" => Page::Traffic,
        "settings" | "preferences" => Page::Settings,
        _ => Page::Overview,
    }
}

struct WeirAssets;

impl gpui_kit::AssetSource for WeirAssets {
    fn load(&self, path: &str) -> gpui_kit::Result<Option<std::borrow::Cow<'static, [u8]>>> {
        if path == "weir.png" {
            return Ok(Some(std::borrow::Cow::Borrowed(include_bytes!(
                "../assets/weir.png"
            ))));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> gpui_kit::Result<Vec<gpui_kit::SharedString>> {
        let mut items = gpui_kit::assets::Assets.list(path)?;
        if "weir.png".starts_with(path) {
            items.push("weir.png".into());
        }
        Ok(items)
    }
}

pub(crate) fn parse_args_from(
    args: impl IntoIterator<Item = String>,
    saved_dark: bool,
) -> LaunchOptions {
    let mut options = LaunchOptions::default();
    let mut theme_override: Option<bool> = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if let Some(value) = arg.strip_prefix("--page=") {
            options.page = parse_page(value);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--theme=") {
            theme_override = Some(matches!(value, "ink" | "dark"));
            continue;
        }
        if let Some(value) = arg.strip_prefix("--size=") {
            options.compact = matches!(value, "compact" | "small");
            continue;
        }
        if let Some(value) = arg.strip_prefix("--node=") {
            options.node_id = value.parse().ok();
            continue;
        }
        if let Some(value) = arg.strip_prefix("--console-sandbox=") {
            options.open_console = true;
            options.console_sandbox = Some(value.to_string());
            continue;
        }
        match arg.as_str() {
            "--open-about" => options.open_about = true,
            "--open-feedback" => options.open_feedback = true,
            "--ink" | "--dark" => theme_override = Some(true),
            "--paper" | "--light" => theme_override = Some(false),
            "--compact" | "--small" => options.compact = true,
            "--main" | "--large" => options.compact = false,
            "--maximized" | "--wide" => options.maximized = true,
            "--open-command" => options.open_command = true,
            "--open-sheet" => options.open_sheet = true,
            "--open-config" => options.open_config = true,
            "--open-advanced" => options.open_advanced = true,
            "--open-subscriptions" => options.open_subscriptions = true,
            "--open-whitelist" => options.open_whitelist = true,
            "--config-error" => options.simulate_config_error = true,
            "--mock" => options.mock = true,
            "--minimized" => options.minimized = true,
            "--autostart" => options.autostart = true,
            "--simulate-update-available" => options.simulate_update_available = true,
            "--console" => options.open_console = true,
            "--console-sandbox" => {
                if let Some(value) = args.next() {
                    options.open_console = true;
                    options.console_sandbox = Some(value);
                }
            }
            "--page" => {
                if let Some(value) = args.next() {
                    options.page = parse_page(&value);
                }
            }
            "--theme" => {
                if let Some(value) = args.next() {
                    theme_override = Some(matches!(value.as_str(), "ink" | "dark"));
                }
            }
            "--size" => {
                if let Some(value) = args.next() {
                    options.compact = matches!(value.as_str(), "compact" | "small");
                }
            }
            "--node" => {
                if let Some(value) = args.next() {
                    options.node_id = value.parse().ok();
                }
            }
            _ => {}
        }
    }
    if options.console_sandbox.is_none()
        && let Ok(value) = std::env::var("WEIR_CONSOLE_SANDBOX")
        && !value.trim().is_empty()
    {
        options.console_sandbox = Some(value.trim().to_string());
    }
    // An explicit CLI theme applies to this launch only; otherwise restore the saved choice.
    options.dark = theme_override.unwrap_or(saved_dark);
    options
}

fn parse_args() -> LaunchOptions {
    let saved_dark = crate::prefs::StoredPrefs::load().dark;
    parse_args_from(std::env::args().skip(1), saved_dark)
}

fn main() {
    // Controlled elevated autostart helper: must run before single-instance
    // acquisition, logging and UI initialization so it also works while the
    // normal shell instance is already running.
    if let Some(code) = weir_contract::autostart::try_run_helper_from_env() {
        std::process::exit(code);
    }
    PROCESS_START.get_or_init(std::time::Instant::now);
    weir_contract::instance::reset_shell_summon_sequence();
    runtime::init_shell_summon_channel();
    let home = weir_contract::resolve_home();
    let exe = std::env::current_exe().unwrap_or_default();
    let version = weir_contract::build_info::DISPLAY_VERSION;
    if !runtime::acquire_single_instance(&home) {
        return;
    }
    runtime::init_logging();
    runtime::clear_stale_quit_marker();
    weir_updater::cleanup_handoff_artifacts(&home);
    let boot = weir_updater::boot_guard::startup_check(&home, &exe, version);
    if matches!(boot, weir_updater::StartupOutcome::RolledBack(_)) {
        tracing::warn!(target: "weir::boot_guard", "rolled back to previous release; relaunching cleanly");
        runtime::relaunch_shell();
        std::process::exit(0);
    }
    let boot_failure_notice = match &boot {
        weir_updater::StartupOutcome::RollbackFailed { reason } => {
            tracing::error!(target: "weir::boot_guard", "rollback failed; keeping failure state and blacklist");
            Some(format!(
                weir_contract::weir_text!(
                    "自动回滚失败：{}。当前版本已加入黑名单，请手动重新安装上一可用版本。",
                    "Automatic rollback failed: {}. This version was blacklisted; reinstall the last working release manually."
                ),
                reason
            ))
        }
        _ => None,
    };
    weir_updater::boot_guard::mark_healthy_after(home.clone(), version.to_string());
    let mut launch = parse_args();
    if let Some(message) = boot_failure_notice {
        launch.rollback_notice = Some(message);
    }
    if let Some(notice) = weir_updater::take_rollback_notice(&home) {
        launch.rollback_notice = Some(format!("v{} → v{}", notice.from_version, notice.to_version));
        tracing::warn!(target: "weir::boot_guard", from = %notice.from_version, to = %notice.to_version, "rollback notice surfaced to shell");
    }
    let clean_home = home.clone();
    let app = gpui_kit::application().with_assets(WeirAssets);

    app.run(move |cx| {
        gpui_kit::init(cx);
        let quit_home = clean_home.clone();
        cx.on_app_quit(move |_| {
            let quit_home = quit_home.clone();
            async move {
                let notify_home = quit_home.clone();
                let _ = smol::unblock(move || {
                    let _ = notify_home;
                    crate::runtime::notify_l1_session_end();
                })
                .await;
                weir_updater::boot_guard::mark_clean_exit(&quit_home);
            }
        })
        .detach();
        // Lock built-in component locale to the compiled language so system
        // locale cannot leak Chinese component labels into an English build.
        gpui_kit::component::set_locale(weir_contract::weir_text!("zh-CN", "en"));
        apply_theme(launch.dark, cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        tracing::info!(target: "weir::shell", "Weir shell starting (contract v1)");
        cx.bind_keys([
            KeyBinding::new("ctrl-k", OpenCommandPalette, None),
            KeyBinding::new("ctrl-shift-p", OpenCommandPalette, None),
            KeyBinding::new("ctrl-1", GoOverview, None),
            KeyBinding::new("ctrl-2", GoProxies, None),
            KeyBinding::new("ctrl-3", GoTraffic, None),
            KeyBinding::new("ctrl-4", GoSettings, None),
        ]);

        let (width, height) = if launch.compact {
            (800., 640.)
        } else {
            (1120., 740.)
        };
        let work_area = cx.primary_display().map(|display| display.visible_bounds());
        let (initial_size, initial_min_size) = fit_initial_window_to_work_area(
            size(px(width), px(height)),
            size(px(800.), px(640.)),
            work_area,
        );
        let window_bounds = if launch.maximized {
            WindowBounds::Maximized(work_area.unwrap_or_else(|| Bounds::maximized(None, cx)))
        } else {
            WindowBounds::centered(None, initial_size, cx)
        };
        let window_options = WindowOptions {
            window_bounds: Some(window_bounds),
            window_min_size: Some(initial_min_size),
            // Created hidden first; WeirApp presents it after a short warm-up
            // (first snapshot or 150 ms) so the first visible frame is complete.
            show: false,
            ..TitleBar::window_options()
        };

        let initial_title = if launch.open_console {
            weir_contract::weir_text!("Weir 控制台", "Weir Console")
        } else {
            "Weir"
        };
        gpui_kit::open_window(window_options, cx, move |window, cx| {
            window.set_window_title(initial_title);

            let mut app_launch = Some(launch.clone());
            let entity = cx.new(|cx| WeirApp::new(window, cx, app_launch.take().expect("launch")));
            let summon_rx = runtime::take_shell_summon_receiver();
            let summon_entity = entity.downgrade();
            window
                .spawn(cx, async move |cx| {
                    let Some(rx) = summon_rx else {
                        return;
                    };
                    loop {
                        if summon_entity
                            .update_in(cx, |app, window, cx| app.poll_shell_summon(window, cx))
                            .is_err()
                        {
                            break;
                        }
                        if rx.recv().await.is_err() {
                            break;
                        }
                    }
                })
                .detach();
            let deferred = entity.clone();
            window.defer(cx, move |window, cx| {
                deferred.update(cx, |app, cx| {
                    // `--autostart` always stays silent in the tray and starts the core in
                    // the background; `--minimized` keeps honoring the saved preference.
                    let start_minimized =
                        launch.autostart || (launch.minimized && app.settings.start_minimized);
                    app.apply_launch_overlay(window, cx);
                    if launch.open_sheet {
                        let id = app.active_node_id;
                        app.open_node_sheet(id, window, cx);
                    }
                    if launch.open_config {
                        app.open_config_sheet(window, cx);
                    }
                    if launch.open_advanced {
                        app.open_advanced_sheet(window, cx);
                    }
                    if launch.open_command {
                        app.open_command_palette(window, cx);
                    }
                    if launch.open_about {
                        app.open_about_dialog(window, cx);
                    }
                    if launch.open_feedback {
                        app.open_feedback_dialog(window, cx);
                    }
                    if launch.open_subscriptions {
                        app.open_subscription_sheet(window, cx);
                    }
                    if launch.open_whitelist {
                        app.open_whitelist_sheet(window, cx);
                    }
                    if start_minimized {
                        app.present_minimized(window, cx);
                    } else {
                        app.begin_presentation(window, cx);
                    }
                });
            });
            entity
        })
        .detach_and_log_err(cx);
    });
}

#[cfg(test)]
mod tests {
    use super::parse_args_from;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn autostart_flag_is_parsed_and_respects_saved_theme() {
        let options = parse_args_from(args(&["--autostart"]), true);
        assert!(options.autostart);
        assert!(!options.minimized);
        assert!(options.dark);
        let light = parse_args_from(args(&["--autostart"]), false);
        assert!(light.autostart);
        assert!(!light.dark);
    }

    #[test]
    fn explicit_cli_theme_still_overrides_saved_theme_for_this_launch() {
        assert!(parse_args_from(args(&["--theme=ink"]), false).dark);
        assert!(!parse_args_from(args(&["--paper"]), true).dark);
        assert!(!parse_args_from(args(&["--light", "--autostart"]), true).dark);
        assert!(parse_args_from(args(&["--ink"]), false).dark);
    }

    #[test]
    fn default_launch_restores_saved_theme() {
        assert!(parse_args_from(args(&[]), true).dark);
        assert!(!parse_args_from(args(&[]), false).dark);
        let autostart = parse_args_from(args(&["--autostart"]), false);
        assert!(autostart.autostart);
        assert!(!autostart.minimized);
    }
}
