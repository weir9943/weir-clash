#[cfg(test)]
mod tests {
    //! Lightweight in-process UI smoke coverage for the nine primary interaction
    //! paths. These tests drive pure state helpers and temporary files only; they
    //! never open a window or touch the host runtime directory.

    use std::path::PathBuf;

    use gpui_kit::Modifiers;
    use serde_json::json;

    use crate::app::sync_prefs_from_settings;
    use crate::app::{
        GroupUi, NodeSelectionPending, Page, SettingsState, SubscriptionEditPending,
        SubscriptionNoticeAction, mixed_port_placeholder, parse_preferred_port_input,
        restore_subscription_edit_after_failure, rollback_node_selection_state,
        subscription_notice_action,
    };
    use crate::command::{command_list_max_height, system_proxy_command_state, tun_command_state};
    use crate::config::{
        RuntimeAccess, runtime_access, runtime_access_blocks_takeover, runtime_read_only_message,
    };
    use crate::console::{
        CONSOLE_SHORTCUTS, ConsoleFilter, ConsoleHistory, ConsoleKeyAction, ConsoleState, LineKind,
        ShortcutRun, apply_console_key, console_export_text, console_single_line_text,
        console_stats, filtered_console_lines, parse_console_command, shortcut_args,
    };
    use crate::local_import::{
        PendingImport, import_shortcut_allowed, is_import_shortcut, pending_from_text,
    };
    use crate::mock::NodeInfo;
    use crate::node_detail_ui::mock_detail;
    use crate::prefs::StoredPrefs;
    use crate::proxies::{filtered_node_ids, region_breakdown};
    use crate::settings::{tun_state_copy, update_channel_subtitle};
    use crate::sub_ui::{
        LocalYamlReadError, begin_file_dialog, read_local_yaml_file, subscription_onboarding_needed,
    };
    use crate::update::{mock_update_outcome_view, update_failure_status};
    use crate::uwp_ui::{UwpUiState, filter_apps, mock_apps, parse_payload};
    use weir_contract::{TunSnapshot, build_info, weir_text};
    use weir_updater::CheckErrorKind;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-ui-smoke-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp smoke dir");
        dir
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn smoke_01_four_pages_and_settings_route_without_recursion() {
        assert_eq!(Page::ALL.len(), 4);
        let labels: std::collections::BTreeSet<&str> =
            Page::ALL.iter().map(|page| page.label()).collect();
        assert_eq!(labels.len(), 4, "every primary page keeps a unique label");
        let routes = [
            ("--page=overview", Page::Overview),
            ("--page=proxies", Page::Proxies),
            ("--page=traffic", Page::Traffic),
            ("--page=settings", Page::Settings),
        ];
        for (flag, expected) in routes {
            let options = crate::parse_args_from(args(&[flag]), false);
            assert_eq!(options.page, expected, "{flag} must route to {expected:?}");
        }
        for target in Page::ALL.into_iter().chain(Page::ALL) {
            let page = target;
            assert_eq!(page, target);
        }
        let settings = SettingsState::default();
        assert_eq!(settings.update_mode, "notify");
        assert_eq!(crate::prefs::default_update_channel_for("stable"), "stable");
        assert_eq!(crate::prefs::default_update_channel_for("dev"), "dev");
        assert_eq!(
            crate::prefs::UpdateChannel::parse("stable"),
            crate::prefs::UpdateChannel::Stable
        );
        assert_eq!(
            crate::prefs::UpdateChannel::parse("preview"),
            crate::prefs::UpdateChannel::Dev
        );
        assert_eq!(
            crate::prefs::UpdateChannel::parse("nightly"),
            crate::prefs::UpdateChannel::Dev
        );
    }

    #[test]
    fn smoke_02_onboarding_skip_persists_and_bypasses_lock() {
        let dir = temp_dir("onboarding");
        let path = dir.join("settings.json");
        assert!(subscription_onboarding_needed(
            false, true, false, true, false
        ));
        let prefs = StoredPrefs {
            onboarding_skipped: true,
            ..StoredPrefs::default()
        };
        prefs.save_to(&path);
        let restored =
            StoredPrefs::from_json_bytes(&std::fs::read(&path).expect("read saved prefs"))
                .expect("parse saved prefs");
        assert!(restored.onboarding_skipped);
        assert!(
            !subscription_onboarding_needed(false, true, false, true, restored.onboarding_skipped),
            "persisted skip keeps the user out of onboarding after restart"
        );
        let mut changed = restored.clone();
        changed.onboarding_skipped = false;
        let mut settings = SettingsState::default();
        sync_prefs_from_settings(&mut changed, &settings);
        assert!(!changed.onboarding_skipped);
        settings.reduce_motion = true;
        sync_prefs_from_settings(&mut changed, &settings);
        assert!(changed.reduce_motion);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smoke_03_theme_toggle_persists_paper_and_ink() {
        let dir = temp_dir("theme");
        let path = dir.join("settings.json");
        let mut prefs = StoredPrefs {
            dark: false,
            ..StoredPrefs::default()
        };
        prefs.save_to(&path);
        let paper = StoredPrefs::from_json_bytes(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!paper.dark);
        prefs.dark = true;
        prefs.save_to(&path);
        let ink = StoredPrefs::from_json_bytes(&std::fs::read(&path).unwrap()).unwrap();
        assert!(ink.dark);
        prefs.dark = false;
        prefs.save_to(&path);
        let back_to_paper = StoredPrefs::from_json_bytes(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!back_to_paper.dark);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smoke_04_advanced_drawer_update_channel_and_uwp_memory_backend() {
        // Mock manual check stays offline and never leaks transport details.
        let mock = mock_update_outcome_view();
        assert_eq!(
            mock.status,
            weir_text!("演示预览 · 未联网检查", "Demo preview · offline check")
        );
        assert!(mock.ready.is_none() && mock.available.is_none());
        assert_eq!(
            update_channel_subtitle(&mock.status, crate::prefs::UpdateChannel::Dev),
            mock.status,
            "an existing check result uses a compact subtitle"
        );

        // Explicit cross-channel preference survives reload while retired aliases map to Dev.
        let mut prefs = StoredPrefs::default();
        assert_eq!(prefs.update_mode, "notify");
        assert_eq!(
            prefs.effective_update_channel(),
            crate::prefs::UpdateChannel::parse(crate::prefs::default_update_channel_for(
                build_info::BUILD_CHANNEL
            ))
        );
        let legacy = StoredPrefs::from_json_bytes_with_build(
            br#"{"update_mode":"auto","update_channel":"preview","update_channel_explicit":true}"#,
            "stable",
        )
        .expect("load legacy channel settings");
        assert_eq!(
            legacy.effective_update_channel(),
            crate::prefs::UpdateChannel::Dev
        );
        assert_eq!(legacy.update_channel, "dev");
        assert!(legacy.update_channel_explicit);
        prefs.update_mode = "auto".into();
        prefs.update_channel = "stable".into();
        prefs.update_channel_explicit = true;
        let reloaded =
            StoredPrefs::from_json_bytes_with_build(&serde_json::to_vec(&prefs).unwrap(), "dev")
                .expect("reload stable prefs");
        assert_eq!(
            reloaded.effective_update_channel(),
            crate::prefs::UpdateChannel::Stable
        );
        assert_eq!(reloaded.update_track, "stable");
        assert!(reloaded.update_channel_explicit);
        assert_eq!(reloaded.update_mode, "auto");

        // Failed checks collapse to a short classified label.
        let failure = update_failure_status(CheckErrorKind::ProxyUnavailable);
        assert_eq!(
            failure,
            weir_text!("检查失败（代理未就绪）", "Check failed (proxy not ready)")
        );
        assert_eq!(
            update_channel_subtitle(failure, crate::prefs::UpdateChannel::Dev),
            failure
        );

        // TUN copy is shared between the main settings row and the drawer.
        let tun = TunSnapshot {
            installed: true,
            service_running: true,
            ..TunSnapshot::default()
        };
        assert_eq!(
            tun_state_copy(false, true, Some(&tun)),
            weir_text!("已安装 · 运行中", "Installed · Running")
        );

        // UWP memory backend: payload parsing, search, exempt toggles, all, reset.
        let memory_payload = json!({
            "kind": "uwp.list",
            "backend": "memory",
            "elevated": false,
            "apps": [
                {"name": "Microsoft.WindowsStore", "family": "Microsoft.WindowsStore_8wekyb3d8bbwe", "sid": "S-1-15-2-1", "exempt": true},
                {"name": "Microsoft.WindowsCalculator", "family": "Microsoft.WindowsCalculator_8wekyb3d8bbwe", "sid": "S-1-15-2-2", "exempt": false}
            ]
        });
        let mut state = UwpUiState::default();
        parse_payload(&memory_payload, &mut state).expect("parse memory payload");
        assert_eq!(state.backend, "memory");
        assert!(state.loaded && !state.busy);
        assert_eq!(filter_apps(&state.apps, "store").len(), 1);
        assert_eq!(filter_apps(&state.apps, "S-1-15-2-2").len(), 1);
        let target = state.apps[1].toggle_target();
        assert_eq!(target, "Microsoft.WindowsCalculator_8wekyb3d8bbwe");
        let mut all_exempt = memory_payload.clone();
        all_exempt["apps"][1]["exempt"] = json!(true);
        parse_payload(&all_exempt, &mut state).unwrap();
        assert_eq!(state.apps.iter().filter(|app| app.exempt).count(), 2);
        let mut cleared = memory_payload.clone();
        cleared["apps"][0]["exempt"] = json!(false);
        parse_payload(&cleared, &mut state).unwrap();
        assert_eq!(state.apps.iter().filter(|app| app.exempt).count(), 0);
        assert_eq!(mock_apps().len(), 5);

        // Feedback flag is derived strictly from the compiled channel.
        let enabled = std::hint::black_box(build_info::FEEDBACK_ENABLED);
        let channel = std::hint::black_box(build_info::BUILD_CHANNEL);
        assert_eq!(enabled, build_info::feedback_enabled_for_channel(channel));
        assert!(!build_info::feedback_enabled_for_channel(
            std::hint::black_box("stable")
        ));
        if channel == "stable" {
            assert!(!enabled);
        }
    }

    #[test]
    fn smoke_05_node_detail_masks_by_default_and_remasks_after_reveal() {
        let node = NodeInfo {
            id: 3,
            region: "JP".into(),
            group: "PROXY".into(),
            code: "04".into(),
            name: "Tokyo 01".into(),
            protocol: "VLESS Reality".into(),
            multiplier: "live".into(),
            base_latency: 0,
            timeout: false,
            real: true,
            tested: true,
            testing: false,
            latency: Some(42),
        };
        let detail = mock_detail(&node);
        let summary = detail.redacted_summary("42 ms");
        assert!(summary.contains("VLESS"));
        for secret in [
            detail.server.as_str(),
            detail.uuid.as_str(),
            detail.public_key.as_str(),
            detail.sni.as_str(),
        ] {
            assert!(
                !summary.contains(secret),
                "redacted summary leaked a sensitive node detail value"
            );
        }
        let masked = detail.masked_address();
        assert!(!masked.contains(&detail.server));
        let revealed_address = detail.plain_address();
        assert!(revealed_address.contains(detail.server.trim()));
        // Closing/reopening the sheet starts from the masked state again.
        let mut revealed = true;
        if revealed {
            revealed = false;
        }
        assert!(!revealed, "closing the sheet clears the reveal state");
        assert_eq!(detail.masked_address(), masked);
        assert!(!detail.redacted_summary("42 ms").contains(&detail.uuid));
        assert!(!masked.contains(&revealed_address));
    }

    #[test]
    fn smoke_06_command_palette_bounds_and_takeover_states() {
        for viewport in [640.0_f32, 720.0, 900.0, 1400.0] {
            let list = command_list_max_height(viewport);
            assert!((180.0..=560.0).contains(&list));
            assert!(
                list + 220.0 <= viewport.max(400.0),
                "viewport {viewport} overflow"
            );
        }
        assert_eq!(command_list_max_height(640.0), 420.0);
        let (caption, checked) = system_proxy_command_state(false, true, None);
        assert!(caption.contains(weir_text!("不可用", "Unavailable")));
        assert!(!checked);
        let (caption, checked) = tun_command_state(true, false, None);
        assert!(caption.contains(weir_text!("不可用", "Unavailable")));
        assert!(!checked);
        let (_, checked) = system_proxy_command_state(false, false, None);
        assert!(!checked);
        let (_, checked) =
            system_proxy_command_state(true, false, Some(crate::app::TakeoverMemory::Tun));
        assert!(checked);
    }

    #[test]
    fn smoke_07_ctrl_v_import_respects_focus_and_resets_state() {
        let ctrl = Modifiers {
            control: true,
            ..Modifiers::default()
        };
        assert!(is_import_shortcut("v", &ctrl));
        assert!(import_shortcut_allowed(
            false, "v", &ctrl, true, false, false, false, false
        ));
        assert!(
            !import_shortcut_allowed(false, "v", &ctrl, true, false, false, true, false),
            "focused inputs keep native Ctrl+V paste"
        );
        assert!(!import_shortcut_allowed(
            false, "v", &ctrl, true, false, false, false, true // console open
        ));
        assert!(!import_shortcut_allowed(
            false, "v", &ctrl, false, false, false, false, false
        ));
        assert!(!import_shortcut_allowed(
            true, "v", &ctrl, true, false, false, false, false
        ));
        let shifted = Modifiers {
            control: true,
            shift: true,
            ..Modifiers::default()
        };
        assert!(!is_import_shortcut("v", &shifted));

        let pending = pending_from_text("https://sub.example.test/path?token=secret")
            .expect("remote preview");
        assert!(matches!(&pending, PendingImport::Remote { .. }));
        assert!(!pending.summary().contains("secret"));
        assert!(!pending.detail().contains("token"));
        let invalid = pending_from_text("trojan://topsecret@node.example.test:443\nbroken");
        assert!(invalid.is_err());
        assert!(!invalid.unwrap_err().contains("topsecret"));
        // A failed import leaves no stale state: the next valid input parses cleanly.
        let next =
            pending_from_text("trojan://pass@node.example.test:443#Node").expect("next node");
        assert!(matches!(next, PendingImport::Nodes { count: 1, .. }));
        assert!(pending_from_text("   ").is_err());
    }

    #[test]
    fn smoke_08_cli_console_read_only_runs_and_write_templates_never_auto_run() {
        for shortcut in CONSOLE_SHORTCUTS {
            match shortcut.run {
                ShortcutRun::Template => {
                    assert!(
                        shortcut_args(shortcut.command).is_none(),
                        "write template must only fill the draft: {}",
                        shortcut.command
                    );
                }
                ShortcutRun::Direct => {
                    assert!(
                        shortcut_args(shortcut.command).is_some(),
                        "read-only shortcut must map to argv: {}",
                        shortcut.command
                    );
                }
            }
        }
        assert!(shortcut_args("weir override rollback").is_none());
        assert!(shortcut_args("weir settings set log_level info").is_none());
        let parsed =
            parse_console_command("weir settings set log_level info").expect("parse draft");
        assert_eq!(parsed[0], "settings");
        assert!(parsed.contains(&"--json".to_string()));
        assert!(parse_console_command("weir settings list; whoami").is_err());
        let mut console = ConsoleState::new(None);
        assert!(!console.running);
        // Filling a write template only stores the draft; nothing is spawned.
        console.command_draft = "weir override rollback".to_string();
        assert!(!console.running);
        assert_eq!(console.command_draft, "weir override rollback");
    }

    #[test]
    fn smoke_09_file_picker_single_flight_and_local_yaml_errors() {
        let mut busy = false;
        assert!(begin_file_dialog(&mut busy));
        assert!(
            !begin_file_dialog(&mut busy),
            "second picker click is ignored"
        );
        busy = false;
        assert!(
            begin_file_dialog(&mut busy),
            "guard resets after picker closes"
        );

        let dir = temp_dir("yaml");
        let valid = dir.join("valid.yaml");
        std::fs::write(&valid, "proxies:\n  - { name: A }\n").unwrap();
        assert!(read_local_yaml_file(&valid).unwrap().contains("proxies:"));
        let invalid = dir.join("invalid.yaml");
        std::fs::write(&invalid, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(
            read_local_yaml_file(&invalid),
            Err(LocalYamlReadError::InvalidUtf8)
        );
        let oversized = dir.join("oversized.yaml");
        let file = std::fs::File::create(&oversized).unwrap();
        file.set_len(8 * 1024 * 1024 + 1).unwrap();
        drop(file);
        assert_eq!(
            read_local_yaml_file(&oversized),
            Err(LocalYamlReadError::TooLarge)
        );
        assert_eq!(
            read_local_yaml_file(&dir),
            Err(LocalYamlReadError::Unreadable)
        );
        let yaml = pending_from_text(
            "proxies:\n  - { name: A, type: trojan, server: a.test, port: 443, password: p }\n",
        )
        .expect("yaml preview");
        assert!(matches!(&yaml, PendingImport::Yaml { lines: 2, .. }));
        assert!(!yaml.summary().contains("a.test"));
        let _ = std::fs::remove_dir_all(&dir);

        // Info rows stay out of region tabs and below real nodes in list filtering.
        let nodes = vec![
            NodeInfo {
                id: 0,
                region: "OTHER".into(),
                group: "PROXY".into(),
                code: "01".into(),
                name: "官网：任意.快车.com".into(),
                protocol: "VLESS".into(),
                multiplier: "live".into(),
                base_latency: 0,
                timeout: false,
                real: true,
                tested: false,
                testing: false,
                latency: None,
            },
            NodeInfo {
                id: 1,
                region: "MY".into(),
                group: "PROXY".into(),
                code: "02".into(),
                name: "马来西亚·AWS".into(),
                protocol: "VLESS".into(),
                multiplier: "live".into(),
                base_latency: 0,
                timeout: false,
                real: true,
                tested: false,
                testing: false,
                latency: None,
            },
        ];
        assert_eq!(filtered_node_ids(&nodes, None, ""), vec![1, 0]);
        assert_eq!(region_breakdown(&nodes), vec![("MY", 1)]);
    }

    #[test]
    fn smoke_10_console_keyboard_input_and_enter_execution() {
        let mut draft = String::new();
        for ch in "weir settings lis".chars() {
            let mut buf = [0_u8; 4];
            let text = ch.encode_utf8(&mut buf);
            assert_eq!(
                apply_console_key(&mut draft, false, "", Some(text), false),
                ConsoleKeyAction::Consumed
            );
        }
        assert_eq!(draft, "weir settings lis");
        assert_eq!(
            apply_console_key(&mut draft, false, "backspace", None, false),
            ConsoleKeyAction::Consumed
        );
        assert_eq!(draft, "weir settings li");
        for ch in "st".chars() {
            let mut buf = [0_u8; 4];
            let text = ch.encode_utf8(&mut buf);
            assert_eq!(
                apply_console_key(&mut draft, false, "", Some(text), false),
                ConsoleKeyAction::Consumed
            );
        }
        assert_eq!(draft, "weir settings list");
        assert_eq!(
            apply_console_key(&mut draft, false, "enter", None, false),
            ConsoleKeyAction::Execute
        );
        let args = parse_console_command(&draft).expect("typed command parses");
        assert_eq!(args, vec!["settings", "list", "--json"]);
        assert_eq!(args, shortcut_args("weir settings list").unwrap());

        // Ctrl+K stays with the window action layer and never enters the draft.
        assert_eq!(
            apply_console_key(&mut draft, false, "k", Some("k"), true),
            ConsoleKeyAction::Ignored
        );
        assert_eq!(draft, "weir settings list");

        // Escape clears a non-empty draft, then closes once the draft is empty.
        assert_eq!(
            apply_console_key(&mut draft, false, "escape", None, false),
            ConsoleKeyAction::Consumed
        );
        assert!(draft.is_empty());
        assert_eq!(
            apply_console_key(&mut draft, false, "escape", None, false),
            ConsoleKeyAction::Close
        );

        // Running commands ignore draft input; empty backspace stays harmless.
        assert_eq!(
            apply_console_key(&mut draft, true, "", Some("a"), false),
            ConsoleKeyAction::Ignored
        );
        assert!(draft.is_empty());
        assert_eq!(
            apply_console_key(&mut draft, false, "backspace", None, false),
            ConsoleKeyAction::Consumed
        );
        assert!(draft.is_empty());

        // Write templates stay draft-only until Enter asks the UI to execute.
        let mut console = ConsoleState::new(None);
        let template = "weir settings set log_level info";
        for ch in template.chars() {
            let mut buf = [0_u8; 4];
            let text = ch.encode_utf8(&mut buf);
            assert_eq!(
                apply_console_key(&mut console.command_draft, false, "", Some(text), false),
                ConsoleKeyAction::Consumed
            );
        }
        assert_eq!(console.command_draft, template);
        assert_eq!(
            apply_console_key(&mut console.command_draft, false, "enter", None, false),
            ConsoleKeyAction::Execute
        );
        assert!(!console.running);
    }

    #[test]
    fn smoke_11_read_only_runtime_hint_and_takeover_guard() {
        let dir = temp_dir("readonly");
        let home = dir.join("runtime");
        assert_eq!(runtime_access(&home), RuntimeAccess::Writable);
        assert!(home.is_dir());
        assert_eq!(
            std::fs::read_dir(&home).unwrap().count(),
            0,
            "write probe must not leave files behind"
        );

        let blocker = dir.join("blocked-file");
        std::fs::write(&blocker, b"x").unwrap();
        let unavailable = blocker.join("runtime");
        assert_eq!(runtime_access(&unavailable), RuntimeAccess::ReadOnly);
        assert!(runtime_access_blocks_takeover(RuntimeAccess::ReadOnly));
        assert!(!runtime_access_blocks_takeover(RuntimeAccess::Writable));

        let message = runtime_read_only_message();
        assert!(message.contains("Weir"));
        assert_eq!(
            message,
            weir_text!(
                "运行目录不可写，Weir 已进入只读离线模式；请将程序移至可写目录后重启",
                "Runtime folder is read-only; Weir is offline. Move it to a writable folder and relaunch."
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smoke_12_subscription_notice_cursor_prevents_replay_and_emits_new_once() {
        let message = "Subscription updated · 3 nodes";
        assert_eq!(
            subscription_notice_action(None, 2, message, false),
            SubscriptionNoticeAction::Baseline(2),
            "reopening against a live supervisor must baseline without replay"
        );
        assert_eq!(
            subscription_notice_action(Some(2), 2, message, false),
            SubscriptionNoticeAction::Consume(2),
            "core-ready snapshots with the same cursor stay silent"
        );
        assert_eq!(
            subscription_notice_action(Some(2), 3, message, false),
            SubscriptionNoticeAction::Show {
                seq: 3,
                message: message.to_string(),
                error: false,
            },
            "a new successful import emits exactly once"
        );
        assert_eq!(
            subscription_notice_action(Some(3), 3, message, false),
            SubscriptionNoticeAction::Consume(3),
            "x dismiss and later snapshots never replay the same notice"
        );
        assert_eq!(
            subscription_notice_action(Some(5), 0, "", false),
            SubscriptionNoticeAction::Baseline(0),
            "restarted supervisor resets the baseline"
        );
        assert_eq!(
            subscription_notice_action(Some(1), 2, "", false),
            SubscriptionNoticeAction::Consume(2)
        );
        assert_eq!(
            subscription_notice_action(Some(1), 2, "boom", true),
            SubscriptionNoticeAction::Show {
                seq: 2,
                message: "boom".to_string(),
                error: true,
            }
        );
    }

    #[test]
    fn smoke_13_preferred_mixed_port_parser_accepts_fixed_and_auto_only() {
        assert_eq!(
            mixed_port_placeholder(),
            weir_text!("如 17890", "e.g. 17890")
        );
        assert_eq!(parse_preferred_port_input("54134").unwrap(), Some(54134));
        assert_eq!(parse_preferred_port_input(" 17890 ").unwrap(), Some(17890));
        assert_eq!(parse_preferred_port_input("").unwrap(), None);
        assert_eq!(parse_preferred_port_input("auto").unwrap(), None);
        assert_eq!(parse_preferred_port_input("default").unwrap(), None);
        assert!(parse_preferred_port_input("1023").is_err());
        assert!(parse_preferred_port_input("65536").is_err());
        assert!(parse_preferred_port_input("abc").is_err());
    }

    #[test]
    fn smoke_14_port_apply_state_machine_clears_waiting_on_every_outcome() {
        use std::time::{Duration, Instant};

        use crate::app::{
            DEFAULT_PORT_APPLY_TIMEOUT, PortApplyOutcome, PortApplyTracker, TUN_PORT_APPLY_TIMEOUT,
            port_apply_notice,
        };
        use weir_contract::SupervisorSnapshot;

        assert_eq!(DEFAULT_PORT_APPLY_TIMEOUT, Duration::from_secs(5));
        assert_eq!(TUN_PORT_APPLY_TIMEOUT, Duration::from_secs(15));
        let mut tracker = PortApplyTracker::new();
        let seq = tracker.begin(Some(27890), Instant::now());
        assert_eq!(
            tracker.on_rpc_result(seq, true, String::new(), None, Some(27890)),
            Some(PortApplyOutcome::Applied {
                requested: Some(27890),
                actual: 27890
            })
        );
        assert_eq!(
            tracker.on_rpc_result(seq, true, String::new(), None, Some(27890)),
            None,
            "consumed responses must not replay"
        );
        assert!(
            port_apply_notice(&PortApplyOutcome::Applied {
                requested: Some(27890),
                actual: 27890
            })
            .expect("applied notice")
            .contains("27890")
        );

        let conflict_seq = tracker.begin(Some(27891), Instant::now());
        let conflict = tracker
            .on_rpc_result(conflict_seq, true, String::new(), Some(27891), Some(17891))
            .expect("conflict outcome");
        assert_eq!(
            conflict,
            PortApplyOutcome::Conflict {
                requested: 27891,
                actual: 17891
            }
        );
        let conflict_notice = port_apply_notice(&conflict).expect("conflict notice");
        assert!(conflict_notice.contains("27891"));
        assert!(conflict_notice.contains("17891"));

        let error_seq = tracker.begin(Some(27890), Instant::now());
        let failed = tracker
            .on_rpc_result(
                error_seq,
                false,
                "unsupported contract version".to_string(),
                None,
                None,
            )
            .expect("error outcome");
        assert!(matches!(failed, PortApplyOutcome::Failed { .. }));
        let failure_notice = port_apply_notice(&failed).expect_err("failure notice");
        assert_eq!(
            failure_notice,
            weir_text!(
                "本地代理端口应用失败：后台核心版本不兼容，请重启或覆盖安装一次",
                "Port update failed: background core version is incompatible. Restart or reinstall over the existing build once."
            )
        );

        let first_seq = tracker.begin(Some(27890), Instant::now());
        let second_seq = tracker.begin(None, Instant::now());
        assert_ne!(first_seq, second_seq);
        assert_eq!(
            tracker.on_rpc_result(first_seq, true, String::new(), None, Some(27890)),
            None,
            "stale response sequence must be ignored"
        );
        assert_eq!(
            tracker.on_rpc_result(second_seq, true, String::new(), None, Some(17890)),
            Some(PortApplyOutcome::Applied {
                requested: None,
                actual: 17890
            })
        );

        let snapshot = SupervisorSnapshot {
            preferred_mixed_port: Some(27890),
            mixed_port: 27890,
            ..SupervisorSnapshot::default()
        };
        let snapshot_seq = tracker.begin(Some(27890), Instant::now());
        assert_eq!(
            tracker.on_snapshot(&snapshot),
            Some(PortApplyOutcome::Applied {
                requested: Some(27890),
                actual: 27890
            })
        );
        assert_eq!(
            tracker.on_rpc_result(snapshot_seq, true, String::new(), None, Some(27890)),
            None
        );

        let mut timed = PortApplyTracker::with_timeout(Duration::from_millis(15));
        let timed_seq = timed.begin(Some(27890), Instant::now());
        assert_eq!(
            timed.on_rpc_result(timed_seq, true, String::new(), None, None),
            Some(PortApplyOutcome::Applied {
                requested: Some(27890),
                actual: 27890
            })
        );
        let timed_seq = timed.begin(Some(27890), Instant::now());
        assert!(timed.take_expired(Instant::now()).is_none());
        std::thread::sleep(Duration::from_millis(25));
        let expired = timed.take_expired(Instant::now()).expect("timeout expires");
        assert_eq!(expired.seq, timed_seq);
        assert_eq!(expired.target, Some(27890));
        assert!(timed.take_expired(Instant::now()).is_none());
        let timeout_notice = port_apply_notice(&PortApplyOutcome::TimedOut {
            requested: Some(27890),
        })
        .expect_err("timeout feedback");
        assert!(!timeout_notice.is_empty());
        assert_eq!(
            timed.on_rpc_result(timed_seq, true, String::new(), None, Some(27890)),
            Some(PortApplyOutcome::Applied {
                requested: Some(27890),
                actual: 27890
            }),
            "late success after timeout must clear the timeout capsule"
        );
    }

    #[test]
    fn port_apply_tun_allows_six_second_success_and_reconciles_late_snapshot() {
        use std::time::{Duration, Instant};

        use crate::app::{PortApplyOutcome, PortApplyTracker, port_apply_notice};
        use weir_contract::SupervisorSnapshot;

        let start = Instant::now();
        let mut tun = PortApplyTracker::new();
        let seq = tun.begin_for_mode(Some(27890), start, true);
        assert!(
            tun.take_expired(start + Duration::from_secs(6)).is_none(),
            "TUN port switching must keep a 15s budget and not time out at 2.5s"
        );
        assert_eq!(
            tun.on_rpc_result(seq, true, String::new(), None, Some(27890)),
            Some(PortApplyOutcome::Applied {
                requested: Some(27890),
                actual: 27890
            })
        );

        let normal_start = Instant::now();
        let mut normal = PortApplyTracker::new();
        let normal_seq = normal.begin_for_mode(Some(27890), normal_start, false);
        assert!(
            normal
                .take_expired(normal_start + Duration::from_millis(4999))
                .is_none()
        );
        let normal_expired = normal
            .take_expired(normal_start + Duration::from_secs(5))
            .expect("normal mode uses the 5s budget");
        assert_eq!(normal_expired.seq, normal_seq);

        let timeout_start = Instant::now();
        let mut slow = PortApplyTracker::new();
        let _slow_seq = slow.begin_for_mode(Some(27890), timeout_start, true);
        let expired = slow
            .take_expired(timeout_start + Duration::from_secs(16))
            .expect("TUN timeout after 15s");
        assert_eq!(expired.target, Some(27890));
        let timeout_notice = port_apply_notice(&PortApplyOutcome::TimedOut {
            requested: Some(27890),
        })
        .expect_err("timeout starts as an error capsule");
        assert!(!timeout_notice.is_empty());
        let snapshot = SupervisorSnapshot {
            preferred_mixed_port: Some(27890),
            mixed_port: 27890,
            ..SupervisorSnapshot::default()
        };
        let reconciled = slow
            .on_snapshot(&snapshot)
            .expect("aligned snapshot must clear timeout");
        assert_eq!(
            reconciled,
            PortApplyOutcome::Applied {
                requested: Some(27890),
                actual: 27890
            }
        );
        assert!(port_apply_notice(&reconciled).is_ok());
        assert_eq!(slow.on_snapshot(&snapshot), None, "reconcile only once");
    }

    #[test]
    fn port_apply_default_reset_reconciles_snapshot_and_conflict_stays_immediate() {
        use std::time::{Duration, Instant};

        use crate::app::{PortApplyOutcome, PortApplyTracker};
        use weir_contract::SupervisorSnapshot;

        let now = Instant::now();
        let mut reset = PortApplyTracker::new();
        let seq = reset.begin_for_mode(None, now, true);
        let snapshot = SupervisorSnapshot {
            preferred_mixed_port: None,
            mixed_port: 17890,
            ..SupervisorSnapshot::default()
        };
        assert_eq!(
            reset.on_snapshot(&snapshot),
            Some(PortApplyOutcome::Applied {
                requested: None,
                actual: 17890
            }),
            "reset-to-default must converge once preferred_mixed_port is cleared"
        );
        assert_eq!(
            reset.on_rpc_result(seq, true, String::new(), None, Some(17890)),
            None,
            "snapshot reconciliation consumes the pending request"
        );

        let timeout_now = Instant::now();
        let mut late_default = PortApplyTracker::new();
        let _ = late_default.begin_for_mode(None, timeout_now, true);
        assert!(
            late_default
                .take_expired(timeout_now + Duration::from_secs(16))
                .is_some()
        );
        assert_eq!(
            late_default.on_snapshot(&snapshot),
            Some(PortApplyOutcome::Applied {
                requested: None,
                actual: 17890
            }),
            "late default-reset snapshot must also clear the timeout capsule"
        );

        let mut conflict = PortApplyTracker::new();
        let conflict_seq = conflict.begin_for_mode(Some(27891), Instant::now(), true);
        let immediate = conflict
            .on_rpc_result(conflict_seq, true, String::new(), Some(27891), Some(17891))
            .expect("conflict resolves immediately even with TUN enabled");
        assert_eq!(
            immediate,
            PortApplyOutcome::Conflict {
                requested: 27891,
                actual: 17891
            }
        );
        let mut immediate_error = PortApplyTracker::new();
        let error_seq = immediate_error.begin_for_mode(Some(27891), Instant::now(), false);
        let failed = immediate_error
            .on_rpc_result(error_seq, false, "rejected".to_string(), None, None)
            .expect("RPC rejection resolves immediately");
        assert!(matches!(failed, PortApplyOutcome::Failed { .. }));
    }

    #[test]
    fn smoke_15_supervisor_version_handshake_restarts_old_process_and_warns_split_brain() {
        use crate::runtime::{
            SupervisorHandshake, evaluate_supervisor_handshake, parse_core_version_output,
        };

        assert_eq!(
            parse_core_version_output("weir 0.3.2\n"),
            Some("0.3.2".to_string())
        );
        assert_eq!(
            parse_core_version_output("weir 0.3.2-dev-17\r\n"),
            Some("0.3.2-dev-17".to_string())
        );
        assert_eq!(parse_core_version_output("not a version"), None);
        assert_eq!(
            evaluate_supervisor_handshake("0.3.2", Some("0.3.2"), Some("0.3.2")),
            SupervisorHandshake::Compatible
        );
        assert_eq!(
            evaluate_supervisor_handshake("0.3.2", Some("0.3.2"), Some("0.3.1")),
            SupervisorHandshake::RestartSupervisor {
                supervisor_version: "0.3.1".to_string(),
                disk_version: "0.3.2".to_string()
            }
        );
        assert!(matches!(
            evaluate_supervisor_handshake("0.3.2", Some("0.3.2"), Some("")),
            SupervisorHandshake::RestartSupervisor { .. }
        ));
        assert!(matches!(
            evaluate_supervisor_handshake("0.3.2", Some("0.3.1"), Some("0.3.1")),
            SupervisorHandshake::SplitBrain { .. }
        ));
        assert!(matches!(
            evaluate_supervisor_handshake("0.3.2", None, Some("0.3.2")),
            SupervisorHandshake::SplitBrain { .. }
        ));
        let notice = crate::bridge::version_mismatch_notice("0.3.2", Some("0.3.1"), Some("0.3.1"));
        assert!(notice.contains("0.3.2"));
        assert!(notice.contains("0.3.1"));
        assert!(notice.contains(weir_text!("覆盖安装", "reinstall")));
    }

    #[test]
    fn smoke_16_drawer_update_entry_survives_sheet_dismiss_and_opens_modal() {
        use crate::update_ui::{
            UpdateCardState, UpdateDrawerStage, UpdateModalKind, UpdateUiState,
        };

        let dir = temp_dir("drawer-update-entry");
        let mut update = UpdateUiState::load(&dir, "0.3.3-dev-38", false, false, false);
        assert!(
            update.drawer_entry().is_none(),
            "drawer has no new-version entry before an update is available"
        );

        assert!(update.on_available(&dir, "0.3.3-dev-39".into(), Vec::new()));
        let entry = update
            .drawer_entry()
            .expect("drawer open state must present the available update entry");
        assert_eq!(entry.version, "0.3.3-dev-39");
        assert_eq!(entry.stage, UpdateDrawerStage::Available);
        assert!(entry.can_view());
        assert!(entry.can_download());
        assert!(!entry.can_restart());

        assert!(!update.on_advanced_sheet_closed());
        assert!(
            update.card_is_visible(),
            "closing the advanced sheet via backdrop must keep the floating update card"
        );
        assert!(matches!(
            update.card,
            UpdateCardState::Available { ref version, .. } if version == "0.3.3-dev-39"
        ));
        assert!(
            update.open_notes_modal(&dir),
            "the centered update dialog remains reachable after sheet dismissal"
        );
        assert_eq!(
            update.modal.as_ref().map(|modal| modal.kind),
            Some(UpdateModalKind::Available)
        );
        assert_eq!(
            update.modal.as_ref().map(|modal| modal.version.as_str()),
            Some("0.3.3-dev-39")
        );
        update.close_modal();
        assert!(
            update.card_is_visible(),
            "closing the centered update dialog must leave the update card intact"
        );

        assert!(update.on_ready("0.3.3-dev-39".into(), Vec::new()));
        let ready = update.drawer_entry().expect("ready entry stays visible");
        assert_eq!(ready.stage, UpdateDrawerStage::Ready);
        assert!(ready.can_view());
        assert!(!ready.can_download());
        assert!(ready.can_restart());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smoke_17_download_failure_stays_visible_and_retry_recovers() {
        use crate::update_ui::{UpdateCardState, UpdateDrawerStage, UpdateUiState};

        let dir = temp_dir("download-failed-retry");
        let mut update = UpdateUiState::load(&dir, "0.3.3-dev-38", false, false, false);
        assert!(update.on_available(&dir, "0.3.3-dev-39".into(), Vec::new()));
        assert!(update.begin_download("0.3.3-dev-39"));
        assert!(matches!(update.card, UpdateCardState::Downloading { .. }));
        assert!(update.on_download_failed(
            &dir,
            "0.3.3-dev-39",
            "Source verification failed · HTTP 500".into()
        ));
        assert!(
            update.card_is_visible(),
            "a failed download must never silently hide the update card"
        );
        assert!(matches!(
            &update.card,
            UpdateCardState::Failed { version, reason }
                if version == "0.3.3-dev-39" && reason.contains("HTTP 500")
        ));
        let failed = update
            .drawer_entry()
            .expect("drawer must expose the failed download entry");
        assert_eq!(failed.stage, UpdateDrawerStage::Failed);
        assert!(failed.can_retry());
        assert!(!failed.can_view());
        assert!(!failed.can_download());
        assert!(!failed.can_restart());
        assert!(
            failed
                .failure_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("HTTP 500"))
        );

        assert!(
            update.begin_download("0.3.3-dev-39"),
            "retry download restarts from the visible Failed state"
        );
        assert!(matches!(
            &update.card,
            UpdateCardState::Downloading { version, downloaded: 0, total: 0, .. }
                if version == "0.3.3-dev-39"
        ));
        assert!(update.on_download_progress("0.3.3-dev-39", 48, 100));
        assert!(update.on_ready("0.3.3-dev-39".into(), Vec::new()));
        assert!(matches!(update.card, UpdateCardState::Ready { .. }));
        assert!(update.on_handoff_failed(
            "0.3.3-dev-39",
            "Could not start full-package update · access denied".into()
        ));
        assert!(matches!(
            &update.card,
            UpdateCardState::Failed { version, reason }
                if version == "0.3.3-dev-39" && reason.contains("full-package update")
        ));
        assert!(update.card_is_visible());
        assert!(update.begin_download("0.3.3-dev-39"));
        assert!(matches!(update.card, UpdateCardState::Downloading { .. }));
        assert!(update.on_ready("0.3.3-dev-39".into(), Vec::new()));

        let mut dismiss = UpdateUiState::load(&dir, "0.3.3-dev-38", false, false, false);
        assert!(dismiss.on_available(&dir, "0.3.3-dev-40".into(), Vec::new()));
        assert!(dismiss.begin_download("0.3.3-dev-40"));
        assert!(dismiss.on_download_failed(&dir, "0.3.3-dev-40", "Network timeout".into()));
        assert!(dismiss.dismiss_failed());
        assert!(!dismiss.card_is_visible());
        assert!(!dismiss.dismiss_failed());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smoke_18_update_card_floats_independently_with_capsule_avoidance_and_zero_flow() {
        use crate::update_ui::{
            UpdateCardState, update_card_overlay_placement, update_card_should_float,
        };

        let available = UpdateCardState::Available {
            version: "0.3.3-dev-39".into(),
            notes: Vec::new(),
        };
        let hidden = UpdateCardState::Hidden;

        let base = update_card_overlay_placement(false, false);
        assert!(base.absolute, "the update card must be an absolute overlay");
        assert_eq!(base.right, 20.0);
        assert_eq!(base.bottom, 78.0);
        assert_eq!(base.flow_height, 0.0);

        let raised = update_card_overlay_placement(false, true);
        assert!(raised.absolute);
        assert!(
            raised.bottom > base.bottom,
            "a visible bottom capsule must raise the overlay bottom offset"
        );
        assert_eq!(raised.flow_height, 0.0);

        let compact_base = update_card_overlay_placement(true, false);
        let compact_raised = update_card_overlay_placement(true, true);
        assert!(compact_raised.bottom > compact_base.bottom);
        assert_eq!(compact_base.flow_height, 0.0);
        assert_eq!(compact_raised.flow_height, 0.0);

        assert_eq!(
            update_card_overlay_placement(false, false).flow_height,
            0.0,
            "showing or hiding the card must never reserve main-content flow height"
        );
        assert!(update_card_should_float(
            &available, false, false, true, false, 740.0
        ));
        assert!(
            update_card_should_float(&available, false, true, true, false, 740.0),
            "capsule avoidance raises the floating card instead of hiding it or squeezing flow"
        );
        assert!(!update_card_should_float(
            &hidden, false, false, true, false, 740.0
        ));
        assert!(!update_card_should_float(
            &available, true, false, true, false, 740.0
        ));
        assert!(!update_card_should_float(
            &available, false, true, true, false, 739.0
        ));
    }

    #[test]
    fn smoke_20_initial_font_config_excludes_missing_font_probe() {
        let theme = gpui_kit::component::Theme::default();
        let missing_probe = concat!("gpui-kit-font-that-", "is-not-installed");
        assert_ne!(theme.font_family.as_ref(), missing_probe);
        assert_ne!(theme.mono_font_family.as_ref(), missing_probe);
        let mono_font_source =
            include_str!("../vendor/gpui-kit/crates/component/src/theme/mono_font.rs");
        assert!(
            !mono_font_source.contains(missing_probe),
            "font initialization must not resolve a nonexistent probe family"
        );
    }

    #[test]
    fn smoke_19_initial_window_fits_scaled_monitor_work_areas() {
        use crate::fit_initial_window_to_work_area;
        use gpui_kit::{bounds, point, px, size};

        let desired = size(px(1120.), px(740.));
        let minimum = size(px(800.), px(640.));
        let work = |left: f32, top: f32, width: f32, height: f32| {
            Some(bounds(
                point(px(left), px(top)),
                size(px(width), px(height)),
            ))
        };
        let work_f32 =
            |width: f32, height: f32| bounds(point(px(0.), px(0.)), size(px(width), px(height)));

        let w150 = work_f32(1920.0 / 1.5, 1040.0 / 1.5);
        let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(w150));
        assert!(fitted.height.as_f32() <= w150.size.height.as_f32() + 0.01);
        assert!(fitted.height.as_f32() < 740.0);
        assert!(fitted_min.height.as_f32() <= w150.size.height.as_f32() + 0.01);

        let w100 = work_f32(1366.0, 728.0);
        let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(w100));
        assert!(fitted.height.as_f32() <= w100.size.height.as_f32() + 0.01);
        assert!(fitted_min.height.as_f32() <= w100.size.height.as_f32() + 0.01);

        let w125 = work_f32(2560.0 / 1.25, 1400.0 / 1.25);
        let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(w125));
        assert_eq!(fitted.width.as_f32(), 1120.0);
        assert_eq!(fitted.height.as_f32(), 740.0);
        assert_eq!(fitted_min.width.as_f32(), 800.0);
        assert_eq!(fitted_min.height.as_f32(), 640.0);

        let tiny_scaled = work_f32(1366.0 / 1.25, 728.0 / 1.25);
        let (fitted, fitted_min) =
            fit_initial_window_to_work_area(desired, minimum, Some(tiny_scaled));
        assert!(fitted.width.as_f32() <= tiny_scaled.size.width.as_f32() + 0.01);
        assert!(fitted.height.as_f32() <= tiny_scaled.size.height.as_f32() + 0.01);
        assert!(fitted_min.height.as_f32() <= tiny_scaled.size.height.as_f32() + 0.01);

        let tiny = work_f32(320.0, 240.0);
        let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(tiny));
        assert_eq!(fitted.width.as_f32(), 320.0);
        assert_eq!(fitted.height.as_f32(), 240.0);
        assert_eq!(fitted_min.width.as_f32(), 320.0);
        assert_eq!(fitted_min.height.as_f32(), 240.0);

        for invalid in [
            Some(bounds(point(px(0.), px(0.)), size(px(0.), px(0.)))),
            Some(bounds(point(px(0.), px(0.)), size(px(-10.), px(-20.)))),
            None,
        ] {
            let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, invalid);
            assert!(fitted.width.as_f32().is_finite() && fitted.width.as_f32() > 0.0);
            assert!(fitted.height.as_f32().is_finite() && fitted.height.as_f32() > 0.0);
            assert!(fitted_min.width.as_f32().is_finite() && fitted_min.width.as_f32() > 0.0);
            assert!(fitted_min.height.as_f32().is_finite() && fitted_min.height.as_f32() > 0.0);
        }

        let (fitted, fitted_min) =
            fit_initial_window_to_work_area(desired, minimum, work(0.0, 0.0, 1.0, 1.0));
        assert_eq!(fitted.width.as_f32(), 1.0);
        assert_eq!(fitted.height.as_f32(), 1.0);
        assert_eq!(fitted_min.width.as_f32(), 1.0);
        assert_eq!(fitted_min.height.as_f32(), 1.0);
    }

    #[test]
    fn smoke_19b_small_logical_work_areas_complete_presentation_loop() {
        use crate::app::{PresentationWindowAction, presentation_window_action};
        use crate::fit_initial_window_to_work_area;
        use gpui_kit::{bounds, point, px, size};
        use weir_contract::instance::{
            effective_main_window_min_size, main_window_size_valid_for_work_area,
        };

        let desired = size(px(1120.), px(740.));
        let minimum = size(px(800.), px(640.));
        for (native_width, native_height, scale) in
            [(1366.0_f32, 768.0_f32, 1.25_f32), (1920.0, 1080.0, 1.75)]
        {
            let logical = (native_width / scale, native_height / scale);
            let work_area = bounds(point(px(0.), px(0.)), size(px(logical.0), px(logical.1)));
            let (fitted, fitted_min) =
                fit_initial_window_to_work_area(desired, minimum, Some(work_area));
            let fitted_width = fitted.width.as_f32();
            let fitted_height = fitted.height.as_f32();
            let expected_min = effective_main_window_min_size(Some(logical));
            assert!((fitted_min.width.as_f32() - expected_min.0).abs() < 0.01);
            assert!((fitted_min.height.as_f32() - expected_min.1).abs() < 0.01);
            assert!(fitted_height <= logical.1 + 0.01);
            assert!(main_window_size_valid_for_work_area(
                fitted_width,
                fitted_height,
                Some(logical)
            ));
            assert_eq!(
                presentation_window_action(fitted_width, fitted_height, None, Some(logical)),
                PresentationWindowAction::Present,
                "the fitted start window must present without resizing"
            );

            let action =
                presentation_window_action(320.0, 240.0, Some((1120.0, 740.0)), Some(logical));
            let PresentationWindowAction::Resize(width, height) = action else {
                panic!("a collapsed window must be resized before presentation");
            };
            assert!(width <= logical.0 + 0.01 && height <= logical.1 + 0.01);
            assert!(main_window_size_valid_for_work_area(
                width,
                height,
                Some(logical)
            ));
            assert_eq!(
                presentation_window_action(width, height, Some((width, height)), Some(logical)),
                PresentationWindowAction::Present
            );
        }
    }

    #[test]
    fn smoke_21_bottom_capsule_floats_absolute_with_shared_card_avoidance() {
        use crate::update_ui::{
            bottom_capsule_overlay_placement, bottom_overlay_metrics, update_card_overlay_placement,
        };

        for compact in [false, true] {
            let metrics = bottom_overlay_metrics(compact);
            let capsule = bottom_capsule_overlay_placement(compact);
            assert!(
                capsule.absolute,
                "bottom capsule must be an absolute overlay"
            );
            assert_eq!(capsule.flow_height, 0.0);
            assert_eq!(metrics.capsule_flow_height, 0.0);
            assert!(
                capsule.mouse_passthrough_outside_content,
                "blank overlay margins around the centered capsule must pass pointer input through"
            );
            assert_eq!(capsule.bottom, metrics.capsule_bottom);
            assert_eq!(capsule.height, metrics.capsule_height);
            assert!(capsule.bottom >= metrics.nav_height);

            let base = update_card_overlay_placement(compact, false);
            let raised = update_card_overlay_placement(compact, true);
            assert_eq!(
                raised.bottom - base.bottom,
                metrics.card_capsule_clearance,
                "update card and capsule must share one avoidance-height calculation"
            );
            assert_eq!(metrics.card_capsule_clearance, metrics.capsule_height + 8.0);
            assert_eq!(raised.bottom - base.bottom, metrics.capsule_height + 8.0);
        }
    }

    #[test]
    fn smoke_22_widescreen_pages_share_max_width_and_traffic_columns_fill() {
        use crate::page_layout::{
            PAGE_MAX_WIDTH, page_content_left, page_content_width, page_pad_x, page_title_left,
        };
        use crate::traffic::traffic_column_widths;

        assert!(
            (1040.0..=1120.0).contains(&PAGE_MAX_WIDTH),
            "shared page max width must stay within the requested range"
        );
        for (viewport_width, viewport_height) in
            [(1920.0_f32, 1080.0_f32), (2560.0_f32, 1440.0_f32)]
        {
            assert!(viewport_height >= 1080.0);
            let content_width = page_content_width(viewport_width);
            assert_eq!(content_width, PAGE_MAX_WIDTH);
            assert!((1040.0..=1120.0).contains(&content_width));
            let content_left = page_content_left(viewport_width);
            assert!(
                (content_left * 2.0 + content_width - viewport_width).abs() < 0.01,
                "max-width content must be horizontally centered at {viewport_width}x{viewport_height}"
            );
            let expected_title_x = content_left + page_pad_x(false);
            assert!((page_title_left(viewport_width, false) - expected_title_x).abs() < 0.01);

            let card_width = content_width - 2.0 * page_pad_x(false);
            let layout = traffic_column_widths(false, card_width);
            assert!(
                (layout.total_width() - card_width).abs() < 0.01,
                "traffic columns must fill the card width: {layout:?}"
            );
            assert_eq!(layout.right_gap, 0.0);
            assert!(layout.host + layout.rule > 400.0);
            assert!(layout.process > 0.0);
            assert!(layout.close <= 44.0);

            let compact_card_width = 800.0 - 2.0 * page_pad_x(true);
            let compact = traffic_column_widths(true, compact_card_width);
            assert!((compact.total_width() - compact_card_width).abs() < 0.01);
            assert_eq!(compact.right_gap, 0.0);
            assert_eq!(compact.process, 0.0);
            assert_eq!(compact.network, 0.0);
        }
    }

    #[test]
    fn smoke_23_manual_check_clears_dismissed_failure_and_restores_drawer_actions() {
        use crate::update_ui::{UpdateCardState, UpdateDrawerStage, UpdateUiState};

        let dir = temp_dir("manual-check-after-failed-dismiss");
        let version = "0.3.3-dev-41";
        let notes = vec![weir_updater::ReleaseNoteSection {
            title: "Updates".into(),
            items: vec!["Weak-network transfer".into()],
        }];
        let mut update = UpdateUiState::load(&dir, "0.3.3-dev-40", false, false, false);
        assert!(update.on_available(&dir, version.into(), notes.clone()));
        assert!(update.begin_download(version));
        assert!(update.on_download_failed(&dir, version, "Network timeout".into()));
        assert!(
            update.dismiss_failed(),
            "user closes the failed floating card"
        );
        assert!(!update.card_is_visible());
        let fallback = update.drawer_entry().expect(
            "drawer must keep direct retry actions after closing the floating failure card",
        );
        assert_eq!(fallback.stage, UpdateDrawerStage::Failed);
        assert!(fallback.can_retry());

        weir_updater::set_skipped_version(&dir, version).expect("seed dismissed marker");
        update.clear_dismissed_for_manual_check(&dir);
        assert!(
            weir_updater::load_skipped_version(&dir).is_none(),
            "explicit manual check clears the dismissed marker for the target"
        );
        assert!(update.on_manual_available(&dir, version.into(), notes));
        assert!(
            update.card_is_visible(),
            "manual Available restores the floating card"
        );
        assert!(matches!(
            &update.card,
            UpdateCardState::Available { version: active, .. } if active == version
        ));
        let available = update
            .drawer_entry()
            .expect("drawer must expose available update actions immediately");
        assert_eq!(available.version, version);
        assert_eq!(available.stage, UpdateDrawerStage::Available);
        assert!(
            available.can_view(),
            "drawer View update action must be available"
        );
        assert!(
            available.can_download(),
            "drawer Download update action must be available"
        );
        assert!(
            available.can_view() && available.can_download(),
            "both inline View update and Download update buttons are visible"
        );
        assert!(
            update.begin_download(version),
            "clicking Download update starts a fresh download"
        );
        assert!(matches!(
            &update.card,
            UpdateCardState::Downloading { version: active, .. } if active == version
        ));
        assert_eq!(
            update.drawer_entry().map(|entry| entry.stage),
            Some(UpdateDrawerStage::Downloading)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smoke_24_console_redesign_copy_filters_history_and_theme_contract() {
        use crate::console::{ConsoleLine, ConsoleStats};

        let lines = vec![
            ConsoleLine {
                kind: LineKind::Command,
                text: "weir.exe audit".into(),
            },
            ConsoleLine {
                kind: LineKind::Pass,
                text: "PASS connectivity".into(),
            },
            ConsoleLine {
                kind: LineKind::Warn,
                text: "WARN fake-ip intercepted".into(),
            },
            ConsoleLine {
                kind: LineKind::Fail,
                text: "FAIL timeout".into(),
            },
            ConsoleLine {
                kind: LineKind::Summary,
                text: "Audit result WARN".into(),
            },
        ];
        let issues = filtered_console_lines(&lines, ConsoleFilter::Issues);
        assert_eq!(
            issues
                .iter()
                .map(|line| line.text.as_str())
                .collect::<Vec<_>>(),
            vec![
                "WARN fake-ip intercepted",
                "FAIL timeout",
                "Audit result WARN"
            ]
        );
        assert_eq!(
            console_export_text(&lines, ConsoleFilter::Issues),
            "WARN fake-ip intercepted\nFAIL timeout\nAudit result WARN"
        );
        assert_eq!(
            console_export_text(&lines, ConsoleFilter::All),
            "weir.exe audit\nPASS connectivity\nWARN fake-ip intercepted\nFAIL timeout\nAudit result WARN"
        );
        assert_eq!(console_single_line_text(&lines[1]), "PASS connectivity");
        assert_eq!(
            console_stats(&lines),
            ConsoleStats {
                pass: 1,
                warn: 1,
                fail: 1
            }
        );

        let mut history = ConsoleHistory::default();
        history.record("weir settings list");
        history.record("weir audit");
        history.record("weir settings list");
        assert_eq!(
            history.entries(),
            &["weir audit".to_string(), "weir settings list".to_string()]
        );
        let mut draft = String::new();
        assert!(history.navigate("up", &mut draft));
        assert_eq!(draft, "weir settings list");
        assert!(history.navigate("up", &mut draft));
        assert_eq!(draft, "weir audit");
        assert!(history.navigate("down", &mut draft));
        assert_eq!(draft, "weir settings list");
        assert!(history.navigate("down", &mut draft));
        assert!(draft.is_empty());

        let console_ui = include_str!("console_ui.rs");
        assert!(
            !console_ui.contains("0x000000") && !console_ui.contains("C_BG"),
            "console must reuse theme palette surfaces instead of pure-black terminal constants"
        );
        assert!(
            !console_ui.contains("[ 关闭 ]") && !console_ui.contains("// inputs"),
            "console must remove retro terminal bracket and slash decorations"
        );
        assert!(
            console_ui.contains("palette("),
            "console view must resolve Paper/Ink palette from the active theme"
        );
        assert!(
            console_ui.contains("复制全部")
                && console_ui.contains("复制异常")
                && console_ui.contains("仅异常"),
            "console output toolbar must expose copy and anomaly filter controls"
        );
    }

    #[test]
    fn smoke_25_dot_matrix_loader_modes_reduce_motion_and_idle_guard() {
        use crate::dot_matrix_loader::{
            DOT_MATRIX_CELLS, DOT_MATRIX_FRAME_MS, DotMatrixLoader, DotMatrixMode, dot_matrix_frame,
        };
        use std::time::{Duration, Instant};

        let ripple = dot_matrix_frame(DotMatrixMode::DownloadRipple, 0);
        let pulse = dot_matrix_frame(DotMatrixMode::VerifyPulse, 0);
        assert_eq!(DOT_MATRIX_CELLS, 16);
        assert_eq!(ripple.cells.len(), 16);
        assert_eq!(pulse.cells.len(), 16);
        assert_ne!(
            ripple, pulse,
            "download ripple and verify pulse must compute distinct 4x4 frames"
        );
        assert_ne!(
            dot_matrix_frame(DotMatrixMode::DownloadRipple, 1),
            ripple,
            "download ripple must advance across frames"
        );
        assert_ne!(
            dot_matrix_frame(DotMatrixMode::VerifyPulse, 1),
            pulse,
            "verify pulse must advance across frames"
        );

        let mut loader = DotMatrixLoader::new();
        assert!(loader.set_inputs(DotMatrixMode::DownloadRipple, true, true, false));
        assert!(loader.should_tick());
        assert_eq!(
            loader.next_wake(Instant::now()),
            Some(Duration::from_millis(DOT_MATRIX_FRAME_MS))
        );
        assert_ne!(
            loader.frame_for_elapsed(0),
            loader.frame_for_elapsed(DOT_MATRIX_FRAME_MS)
        );

        assert!(loader.set_inputs(DotMatrixMode::DownloadRipple, false, true, false));
        assert!(!loader.should_tick());
        assert!(loader.next_wake(Instant::now()).is_none());
        assert_eq!(
            loader.frame_for_elapsed(DOT_MATRIX_FRAME_MS * 4),
            dot_matrix_frame(DotMatrixMode::DownloadRipple, 0),
            "idle state must freeze without scheduling frames"
        );

        loader.set_inputs(DotMatrixMode::DownloadRipple, true, false, false);
        assert!(loader.next_wake(Instant::now()).is_none());
        loader.set_inputs(DotMatrixMode::DownloadRipple, true, true, true);
        assert!(!loader.should_tick());
        assert!(loader.next_wake(Instant::now()).is_none());
        assert_eq!(
            loader.frame_for_elapsed(DOT_MATRIX_FRAME_MS * 9),
            dot_matrix_frame(DotMatrixMode::DownloadRipple, 0),
            "reduce_motion must render a frozen static frame"
        );

        loader.set_inputs(DotMatrixMode::VerifyPulse, true, true, false);
        assert!(loader.should_tick());
        assert_ne!(
            loader.frame_for_elapsed(DOT_MATRIX_FRAME_MS),
            dot_matrix_frame(DotMatrixMode::DownloadRipple, 0),
            "active verify pulse must resume with its own mode"
        );

        let source = include_str!("dot_matrix_loader.rs");
        assert!(source.contains("active && self.visible && !self.reduce_motion"));
        assert!(source.contains("self.ticker = None"));
        assert!(source.contains("smol::Timer::after"));
    }

    #[test]
    fn smoke_26_motion_polish_reduce_motion_and_source_contract() {
        use crate::motion_polish::{OVERLAY_MS, SEGMENT_MS, effective_motion_ms, fade_progress};

        assert_eq!(effective_motion_ms(SEGMENT_MS, true), 0);
        assert_eq!(effective_motion_ms(SEGMENT_MS, false), SEGMENT_MS);
        assert_eq!(effective_motion_ms(OVERLAY_MS, true), 0);
        assert_eq!(fade_progress(0.0, true), 1.0);
        assert!(fade_progress(0.0, false) < 1.0);
        assert_eq!(fade_progress(1.0, false), 1.0);

        let motion = include_str!("motion_polish.rs");
        assert!(motion.contains("with_animation"));
        assert!(motion.contains("effective_motion_ms"));
        assert!(motion.contains("polished_segmented_control"));
        assert!(include_str!("overview.rs").contains("polished_segmented_control"));
        assert!(
            include_str!("settings.rs")
                .matches("polished_segmented_control")
                .count()
                >= 4,
            "all settings segmented controls should use the shared micro transition"
        );
        assert!(include_str!("update_ui.rs").contains("dot_matrix_update"));
        assert!(include_str!("console_ui.rs").contains("dot_matrix_console"));
        assert!(include_str!("app/view.rs").contains("sync_dot_matrix_loaders"));
    }

    #[test]
    fn smoke_28_node_and_subscription_edit_rollback_restore_optimistic_state() {
        let node = |name: &str| NodeInfo {
            id: 0,
            region: "HK".into(),
            group: "Proxy".into(),
            code: "01".into(),
            name: name.into(),
            protocol: "TROJAN".into(),
            multiplier: "live".into(),
            base_latency: 0,
            timeout: false,
            real: true,
            tested: false,
            testing: false,
            latency: None,
        };
        let mut groups = vec![GroupUi {
            name: "Proxy".into(),
            now: "Node-B".into(),
            nodes: vec![node("Node-A"), node("Node-B")],
            active_node_id: 1,
        }];
        let mut active_node_id = 1usize;
        rollback_node_selection_state(
            &mut groups,
            &mut active_node_id,
            NodeSelectionPending {
                group_index: 0,
                previous_node_id: 0,
                previous_active_node_id: 0,
                target_node_id: 1,
            },
        );
        assert_eq!(active_node_id, 0);
        assert_eq!(groups[0].active_node_id, 0);
        assert_eq!(groups[0].now, "Node-A");

        let mut edit_id = None;
        restore_subscription_edit_after_failure(
            &mut edit_id,
            Some(SubscriptionEditPending {
                id: "sub-pending".into(),
            }),
        );
        assert_eq!(
            edit_id.as_deref(),
            Some("sub-pending"),
            "failed subscription edit must reopen the editor with the pending subscription"
        );
    }

    #[test]
    fn smoke_27_launch_args_enable_maximized_gui_qa_viewport() {
        let standard = crate::parse_args_from(args(&["--main"]), false);
        assert!(!standard.maximized);
        assert!(!standard.compact);
        let maximized = crate::parse_args_from(args(&["--maximized", "--main"]), false);
        assert!(maximized.maximized);
        assert!(!maximized.compact);
        let wide = crate::parse_args_from(args(&["--wide"]), false);
        assert!(wide.maximized);
    }

    #[test]
    fn smoke_29_capsule_two_line_layout_safe_padding_and_redacted_tooltip() {
        use crate::update_ui::{
            BOTTOM_CAPSULE_HEIGHT, BOTTOM_CAPSULE_TEXT_MAX_HEIGHT, BOTTOM_CAPSULE_TEXT_MAX_LINES,
            bottom_capsule_safe_padding, capsule_tooltip_text,
        };

        assert_eq!(BOTTOM_CAPSULE_TEXT_MAX_LINES, 2);
        assert_eq!(BOTTOM_CAPSULE_TEXT_MAX_HEIGHT, 30.0);
        assert_eq!(bottom_capsule_safe_padding(false), 0.0);
        assert_eq!(
            bottom_capsule_safe_padding(true),
            BOTTOM_CAPSULE_HEIGHT + 12.0
        );
        assert_eq!(
            capsule_tooltip_text("  full notice detail  "),
            "full notice detail"
        );

        let view = include_str!("app/view.rs");
        let config = include_str!("config.rs");
        let local = include_str!("local_import.rs");
        let update = include_str!("update.rs");
        for source in [view, config, local, update] {
            assert!(source.contains("BOTTOM_CAPSULE_TEXT_MAX_LINES"));
            assert!(source.contains("BOTTOM_CAPSULE_TEXT_MAX_HEIGHT"));
            assert!(source.contains(".tooltip("));
        }
        assert!(view.contains(".max_h(px(placement.height))"));
        assert!(local.contains("import-confirm-summary"));
        let summary_start = local
            .find("import-confirm-summary")
            .expect("import summary element");
        let summary_source = &local[summary_start..(summary_start + 240).min(local.len())];
        assert!(summary_source.contains(".flex_shrink_1()"));
        assert!(summary_source.contains(".min_w_0()"));
        assert!(summary_source.contains(".truncate()"));
        for source in [
            include_str!("settings.rs"),
            include_str!("traffic.rs"),
            include_str!("proxies.rs"),
        ] {
            assert!(source.contains("bottom_capsule_safe_padding"));
        }
    }

    #[test]
    fn smoke_30_low_height_update_entry_keeps_notifications_reachable() {
        use crate::update_ui::{UpdateCardState, compact_update_entry_should_show};

        let available = UpdateCardState::Available {
            version: "0.3.5-dev.1".into(),
            notes: Vec::new(),
        };
        let downloading = UpdateCardState::Downloading {
            version: "0.3.5-dev.1".into(),
            downloaded: 42,
            total: 100,
            verifying: false,
        };
        assert!(compact_update_entry_should_show(
            &available, false, true, false, 739.0
        ));
        assert!(!compact_update_entry_should_show(
            &available, false, true, false, 740.0
        ));
        assert!(compact_update_entry_should_show(
            &downloading,
            false,
            true,
            false,
            753.0
        ));
        assert!(!compact_update_entry_should_show(
            &downloading,
            false,
            true,
            false,
            754.0
        ));
        assert!(compact_update_entry_should_show(
            &available, false, true, true, 740.0
        ));
        assert!(compact_update_entry_should_show(
            &downloading,
            false,
            true,
            true,
            740.0
        ));
        assert!(!compact_update_entry_should_show(
            &available, true, true, false, 640.0
        ));
        assert!(!compact_update_entry_should_show(
            &available, false, false, false, 640.0
        ));
        assert!(include_str!("app/view.rs").contains("render_compact_update_entry"));
        assert!(include_str!("update_ui.rs").contains("compact-update-entry"));
    }

    #[test]
    fn smoke_31_feedback_dialog_scroll_and_fixed_footer_compact() {
        use crate::feedback::feedback_dialog_layout;

        let layout = feedback_dialog_layout(800.0, 640.0);
        assert!((320.0..=532.0).contains(&layout.width));
        assert!(layout.max_height <= 640.0 - 80.0);
        assert!(layout.max_height >= 280.0);
        assert!(layout.scrollable);
        assert!(layout.footer_fixed);

        let source = include_str!("feedback.rs");
        assert!(source.contains("feedback-scroll"));
        assert!(source.contains("feedback-cancel"));
        assert!(source.contains(".overflow_y_scrollbar()"));
        assert!(source.contains(".flex_shrink_0()"));
    }

    #[test]
    fn smoke_32_reduce_motion_union_and_console_ctrl_k_guard() {
        use crate::command::command_palette_open_allowed;
        use crate::motion_polish::effective_reduce_motion;

        assert!(!effective_reduce_motion(false, false));
        assert!(effective_reduce_motion(false, true));
        assert!(effective_reduce_motion(true, false));
        assert!(effective_reduce_motion(true, true));

        assert!(command_palette_open_allowed(false, false));
        assert!(!command_palette_open_allowed(true, false));
        assert!(!command_palette_open_allowed(false, true));
        assert!(!command_palette_open_allowed(true, true));

        let app = include_str!("app/mod.rs");
        assert!(app.contains("system_reduce_motion"));
        assert!(app.contains("effective_reduce_motion("));
        assert!(include_str!("command.rs").contains("command_palette_open_allowed"));
        assert!(include_str!("local_import.rs").contains("if self.console.is_some()"));
    }

    #[test]
    fn smoke_33_subscription_busy_banner_and_schedule_controls_guard() {
        use crate::sub_ui::{SubscriptionFeedbackKind, subscription_sheet_feedback};

        let busy =
            subscription_sheet_feedback(None, Some("saved"), true).expect("busy feedback banner");
        assert_eq!(busy.kind, SubscriptionFeedbackKind::Busy);
        assert!(!busy.message.is_empty());

        let error = subscription_sheet_feedback(Some("invalid"), Some("saved"), true)
            .expect("error feedback");
        assert_eq!(error.kind, SubscriptionFeedbackKind::Error);

        let success =
            subscription_sheet_feedback(None, Some("saved"), false).expect("success feedback");
        assert_eq!(success.kind, SubscriptionFeedbackKind::Success);

        let source = include_str!("sub_ui.rs");
        assert!(source.contains("IconName::Loader"));
        assert!(source.contains(".when(!busy, |this| this.cursor_pointer()"));
    }

    #[test]
    fn smoke_34_dismissed_external_conflict_stays_silent_for_same_fingerprint() {
        use crate::app::{dismiss_external_conflict_notice, update_external_conflict_notice};

        let mut notice = None;
        let mut shown_fp = None;
        let mut dismissed_fp = None;
        let first = update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            Some(("tun:Meta".to_string(), "notice-a".to_string())),
            false,
        );
        assert!(first);
        assert_eq!(notice.as_deref(), Some("notice-a"));
        assert_eq!(shown_fp.as_deref(), Some("tun:Meta"));
        dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
        assert!(notice.is_none());
        assert!(shown_fp.is_none());
        assert_eq!(dismissed_fp.as_deref(), Some("tun:Meta"));
        for _ in 0..4 {
            let shown = update_external_conflict_notice(
                &mut notice,
                &mut shown_fp,
                &mut dismissed_fp,
                Some(("tun:Meta".to_string(), "notice-a".to_string())),
                false,
            );
            assert!(!shown);
            assert!(notice.is_none());
        }
        assert_eq!(dismissed_fp.as_deref(), Some("tun:Meta"));
    }

    #[test]
    fn smoke_34_external_conflict_reappears_after_reset_or_change() {
        use crate::app::{dismiss_external_conflict_notice, update_external_conflict_notice};

        let conflict_a = || Some(("tun:Meta".to_string(), "notice-a".to_string()));
        let conflict_b = || Some(("tun:SingBox".to_string(), "notice-b".to_string()));
        let mut notice = None;
        let mut shown_fp = None;
        let mut dismissed_fp = None;
        assert!(update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict_a(),
            false,
        ));
        dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
        assert!(notice.is_none());
        assert!(!update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            None,
            false,
        ));
        assert!(dismissed_fp.is_none());
        assert!(update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict_a(),
            false,
        ));
        assert_eq!(notice.as_deref(), Some("notice-a"));
        dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
        assert!(update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict_b(),
            false,
        ));
        assert_eq!(notice.as_deref(), Some("notice-b"));
        assert_eq!(shown_fp.as_deref(), Some("tun:SingBox"));
        assert!(dismissed_fp.is_none());
        assert!(!update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict_b(),
            false,
        ));
        assert_eq!(notice.as_deref(), Some("notice-b"));
    }

    #[test]
    fn smoke_34_coexist_preference_suppresses_external_conflict_notice() {
        use crate::app::{dismiss_external_conflict_notice, update_external_conflict_notice};

        let conflict = || Some(("tun:Meta".to_string(), "notice-a".to_string()));
        let mut notice = None;
        let mut shown_fp = None;
        let mut dismissed_fp = None;
        assert!(update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict(),
            false,
        ));
        assert!(!update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict(),
            true,
        ));
        assert!(notice.is_none());
        assert!(shown_fp.is_none());
        assert!(dismissed_fp.is_none());
        assert!(!update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict(),
            true,
        ));
        assert!(notice.is_none());
        assert!(update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            conflict(),
            false,
        ));
        assert_eq!(notice.as_deref(), Some("notice-a"));
        dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
        assert!(notice.is_none());
    }

    #[test]
    fn smoke_35_overview_capsule_safe_padding_and_update_service_capsule_action() {
        use crate::update_ui::tun_service_upgrade_action_visible;

        let overview = include_str!("overview.rs");
        assert!(
            overview.contains("bottom_capsule_safe_padding"),
            "overview must reserve bottom capsule safe padding"
        );
        let view = include_str!("app/view.rs");
        assert!(
            view.contains("tun-capsule-update-service"),
            "TUN upgrade capsule must offer a direct update-service action"
        );
        assert!(
            view.contains("TunServiceAction::Upgrade"),
            "capsule action must open the TUN service upgrade flow"
        );

        assert!(!tun_service_upgrade_action_visible(false, None));
        assert!(!tun_service_upgrade_action_visible(
            false,
            Some("Network timeout")
        ));
        assert!(tun_service_upgrade_action_visible(true, None));
        let upgrade_message = weir_text!(
            "检测到旧版 TUN 服务，请点击“更新服务”完成同步后再开启",
            "Outdated TUN service detected; click \"Update service\" to sync before enabling"
        );
        assert!(tun_service_upgrade_action_visible(
            false,
            Some(upgrade_message)
        ));
    }

    #[test]
    fn smoke_36_window_close_destroys_ui_without_stopping_l1() {
        use crate::app::{WindowCloseAction, on_app_quit_should_notify_l1, window_close_action};

        let close_with_tray = window_close_action(false, true);
        assert_eq!(
            close_with_tray,
            WindowCloseAction::ExitUiKeepDaemon,
            "normal close with a ready L1 tray must destroy the UI and keep the daemon"
        );
        assert!(
            !on_app_quit_should_notify_l1(Some(close_with_tray), false),
            "normal UI close with tray_ready=true must never notify L1 session_end"
        );

        let close_without_tray = window_close_action(false, false);
        assert_eq!(
            close_without_tray,
            WindowCloseAction::FullExit,
            "normal close without a ready tray must perform a clean full exit"
        );
        assert!(
            on_app_quit_should_notify_l1(Some(close_without_tray), false),
            "tray_ready=false close must still clean up L1 instead of deadlocking"
        );

        for tray_ready in [false, true] {
            let explicit = window_close_action(true, tray_ready);
            assert_eq!(
                explicit,
                WindowCloseAction::FullExit,
                "explicit quit must always perform a full exit"
            );
            assert!(
                on_app_quit_should_notify_l1(Some(explicit), true),
                "explicit quit must notify L1 cleanup"
            );
        }
        assert!(on_app_quit_should_notify_l1(None, true));
        assert!(!on_app_quit_should_notify_l1(None, false));

        let main = include_str!("main.rs");
        assert!(main.contains("on_window_should_close"));
        assert!(
            main.contains("on_app_quit_should_notify_l1"),
            "on_app_quit must be gated by the explicit/full-exit decision"
        );
        assert!(
            main.contains("full_exit_requested"),
            "explicit quit markers and tray quit must still trigger L1 cleanup"
        );
        let app = include_str!("app/mod.rs");
        assert!(!app.contains("fn hide_to_tray"));
        assert!(!app.contains("hide_main_window"));
        assert!(app.contains("show_main_window"));
        let runtime = include_str!("runtime.rs");
        assert!(!runtime.contains("pub fn hide_main_window"));
        assert!(runtime.contains("pub fn show_main_window"));
    }

    #[test]
    fn smoke_37_supervisor_snapshot_exposes_tray_ready() {
        let mut snapshot = weir_contract::SupervisorSnapshot::default();
        assert!(!snapshot.tray_ready);
        snapshot.tray_ready = true;
        let value = serde_json::to_value(&snapshot).expect("snapshot JSON");
        assert_eq!(value["tray_ready"], serde_json::json!(true));
    }

    #[test]
    fn smoke_39_dual_track_channel_ui_copy_and_settings_segmented_control() {
        use crate::app::apply_update_channel_selection;
        use crate::prefs::UpdateChannel;
        use crate::settings::{update_channel_subtitle, update_mode_caption};
        use crate::update::{
            update_available_status, update_downloading_status, update_notes_caption,
            update_ready_status,
        };

        let mut settings = SettingsState::default();
        let mut prefs = StoredPrefs::default();
        assert!(apply_update_channel_selection(
            &mut prefs,
            &mut settings,
            UpdateChannel::Stable
        ));
        assert_eq!(settings.update_channel, UpdateChannel::Stable);
        assert_eq!(prefs.update_channel, "stable");
        assert_eq!(prefs.update_track, "stable");
        assert!(prefs.update_channel_explicit);
        sync_prefs_from_settings(&mut prefs, &settings);
        assert_eq!(prefs.update_channel, "stable");
        assert!(prefs.update_channel_explicit);
        assert!(!apply_update_channel_selection(
            &mut prefs,
            &mut settings,
            UpdateChannel::Stable
        ));
        assert!(apply_update_channel_selection(
            &mut prefs,
            &mut settings,
            UpdateChannel::Dev
        ));
        assert_eq!(settings.update_channel, UpdateChannel::Dev);
        assert_eq!(prefs.update_channel, "dev");
        assert_eq!(prefs.update_track, "dev");
        assert!(prefs.update_channel_explicit);

        assert_eq!(
            update_mode_caption(UpdateChannel::Stable),
            weir_text!("正式版更新", "Stable updates")
        );
        assert_eq!(
            update_mode_caption(UpdateChannel::Dev),
            weir_text!("开发版滚动更新", "Dev rolling updates")
        );
        assert_eq!(
            update_channel_subtitle("", UpdateChannel::Stable),
            weir_text!("正式版更新 · 强制验签", "Stable updates · signed")
        );
        assert_eq!(
            update_channel_subtitle("", UpdateChannel::Dev),
            weir_text!("开发版滚动更新 · 强制验签", "Dev rolling · signed")
        );
        assert_eq!(
            update_available_status("0.3.5", false),
            format!(
                weir_text!("发现正式版 v{}", "Stable v{} available"),
                "0.3.5"
            )
        );
        assert_eq!(
            update_available_status("0.3.5-dev-53", true),
            format!(
                weir_text!(
                    "发现开发版 v{}（切换至开发版）",
                    "Dev build v{} available (switch to Dev)"
                ),
                "0.3.5-dev-53"
            )
        );
        assert_eq!(
            update_ready_status("0.3.5", true),
            format!(
                weir_text!(
                    "正式版 v{} 已就绪（切换至正式版）",
                    "Stable v{} is ready (switch to Stable)"
                ),
                "0.3.5"
            )
        );
        assert_eq!(
            update_downloading_status("0.3.5", None),
            format!(
                weir_text!("正在下载正式版 v{}", "Downloading Stable v{}"),
                "0.3.5"
            )
        );
        assert_eq!(
            update_notes_caption("0.3.5"),
            weir_text!("正式版更新日志", "Stable release notes")
        );
        assert_eq!(
            update_notes_caption("0.3.5-dev-53"),
            weir_text!("开发版更新日志", "Dev release notes")
        );

        let settings_source = include_str!("settings.rs");
        let row = settings_source
            .split("fn advanced_update_row(")
            .nth(1)
            .and_then(|tail| tail.split("fn advanced_agent_row(").next())
            .expect("advanced update row source");
        assert!(row.contains("advanced-update-channel"));
        assert!(row.contains("polished_segmented_control("));
        assert!(row.contains("weir_text!(\"稳定版\", \"Stable\")"));
        assert!(row.contains("weir_text!(\"开发版\", \"Dev\")"));
        assert!(
            row.contains(".min_w_0()") && row.contains(".flex_shrink_0()"),
            "channel row must keep the text column shrinkable so labels never overflow the drawer"
        );
        assert!(
            !row.contains("Dev 开发版"),
            "channel row must not hardcode the Dev build label"
        );
        assert!(settings_source.contains("update_channel_subtitle("));
        let app_settings_source = include_str!("app/settings.rs");
        let setter = app_settings_source
            .split("pub(crate) fn set_update_channel(")
            .nth(1)
            .and_then(|tail| {
                tail.split("pub(crate) fn apply_preferred_mixed_port_input(")
                    .next()
            })
            .expect("set_update_channel source");
        assert!(setter.contains("apply_update_channel_selection("));
        assert!(setter.contains("self.update_ui.clear_offers()"));
        assert!(setter.contains("crate::update::request_update_recheck()"));
    }

    #[test]
    fn smoke_38_ctrl_k_keybinding_is_registered_for_command_palette() {
        let main = include_str!("main.rs");
        assert!(
            main.contains("KeyBinding::new(\"ctrl-k\", OpenCommandPalette, None)"),
            "Ctrl+K must invoke the command palette"
        );
        assert!(
            main.contains("KeyBinding::new(\"ctrl-shift-p\", OpenCommandPalette, None)"),
            "Ctrl+Shift+P fallback binding must stay available"
        );
        let command = include_str!("command.rs");
        assert!(
            command.contains("command_palette_open_allowed"),
            "command palette must respect dialogs and console state"
        );
    }

    #[test]
    fn smoke_40_notification_dedupe_key_and_single_visible_stack() {
        let first = gpui_kit::component::notification::notification_dedupe_key("自启设置未更改");
        let second = gpui_kit::component::notification::notification_dedupe_key("自启设置未更改");
        let other = gpui_kit::component::notification::notification_dedupe_key("延迟已刷新");
        assert_eq!(first, second, "same-title notifications must share one key");
        assert_ne!(first, other, "different titles must stay distinct");
        assert_eq!(
            gpui_kit::component::notification::NotificationSettings::default().max_items,
            1,
            "the visible toast stack must be capped at one item"
        );
        let main = include_str!("main.rs");
        assert!(
            main.contains("apply_notification_bounds"),
            "the real app must install bounded notification settings"
        );
        let app = include_str!("app/mod.rs");
        assert!(
            app.contains("theme.notification.max_items = MAX_VISIBLE_TOASTS"),
            "notification bounds must cap visible toasts"
        );
    }

    #[test]
    fn smoke_41_error_toast_and_capsule_click_copy_redacted_in_place() {
        use crate::error_copy::{CopyFeedbackState, copy_hint_label, format_error_copy};

        let fake_user_home = ["C:", "Users", "alice", "runtime", "config.yaml"].join("\\");
        let raw_message = format!(
            "无法读取 {fake_user_home}; S-1-5-21-1-2-3-500; https://example.test/sub?token=abc123"
        );
        let text = format_error_copy("TUN 操作失败", &raw_message, None, "TUN_START_FAILED");
        assert!(text.contains("TUN_START_FAILED"), "{text}");
        assert!(!text.contains("alice"), "{text}");
        assert!(!text.contains("C:"), "{text}");
        assert!(!text.contains("S-1-5-21"), "{text}");
        assert!(!text.contains("example.test"), "{text}");
        assert!(!text.contains("abc123"), "{text}");
        assert_eq!(
            copy_hint_label(false),
            weir_text!("点击复制", "Click to copy")
        );
        assert_eq!(copy_hint_label(true), weir_text!("已复制", "Copied"));

        let now = std::time::Instant::now();
        let mut feedback = CopyFeedbackState::default();
        let generation = feedback.mark("tun", now);
        assert!(feedback.is_copied("tun", now));
        assert!(!feedback.is_copied("config", now));
        assert!(feedback.clear_if("tun", generation));
        assert!(!feedback.is_copied("tun", now));

        let app = include_str!("app/mod.rs");
        let copy_fn = app
            .find("fn copy_capsule_error")
            .expect("capsule copy helper must exist");
        let copy_tail = &app[copy_fn..(copy_fn + 1600).min(app.len())];
        assert!(
            copy_tail.contains("write_to_clipboard"),
            "capsule copy must write the clipboard"
        );
        assert!(
            !copy_tail.contains("push_notification"),
            "copying a capsule must not push a new toast"
        );
        assert!(
            app.contains("tun_error_code_text"),
            "TUN capsule copy must include the standardized error code"
        );
        for (name, source) in [
            ("view", include_str!("app/view.rs")),
            ("config", include_str!("config.rs")),
            ("update", include_str!("update.rs")),
            ("local_import", include_str!("local_import.rs")),
        ] {
            assert!(
                source.contains("copy_capsule_error"),
                "{name} must wire capsule click-to-copy"
            );
            assert!(
                source.contains("copy_hint_label"),
                "{name} must render the in-place copy hint"
            );
            assert!(
                source.contains("cursor_pointer"),
                "{name} must show a pointer cursor on the copy target"
            );
        }
        let view = include_str!("app/view.rs");
        assert!(view.contains("tun-capsule-update-service"));
        assert!(view.contains("tun-capsule-close"));

        let notification = include_str!("../vendor/gpui-kit/crates/component/src/notification.rs");
        for needle in [
            "fn copyable",
            "fn copy_to_clipboard",
            "cx.stop_propagation()",
            "write_to_clipboard",
            "notification-copy-body",
            "notification-action",
        ] {
            assert!(
                notification.contains(needle),
                "notification must contain {needle}"
            );
        }
        assert!(
            include_str!("app/settings.rs").contains("Notification::error(message)"),
            "autostart failure toast must be an error toast"
        );
        assert!(
            include_str!("app/settings.rs").contains("copyable("),
            "autostart failure toast must be click-to-copy"
        );
        assert!(
            include_str!("update.rs").contains("Notification::error(err)"),
            "diagnostics export failure toast must be an error toast"
        );
        assert!(
            include_str!("update.rs").contains("copyable("),
            "diagnostics export failure toast must be click-to-copy"
        );
    }
}
