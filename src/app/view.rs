use super::*;

impl WeirApp {
    fn render_titlebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(self.dark);
        TitleBar::new()
            .h(px(TITLEBAR_H))
            .bg(p.bg)
            .border_color(p.border)
            .pl(px(18.))
            .pr(px(0.))
            .child(
                h_flex()
                    .flex_1()
                    .h_full()
                    .items_center()
                    .justify_between()
                    .child(
                        h_flex().items_center().gap(px(9.)).child(
                            div()
                                .id("titlebar-brand")
                                .role(Role::Button)
                                .aria_label(weir_text!("返回概览", "Back to overview"))
                                .cursor_pointer()
                                .tooltip(tip(weir_text!("返回概览", "Back to overview")))
                                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.go_to_page(Page::Overview, window, cx);
                                }))
                                .rounded(px(6.))
                                .hover(move |style| style.text_color(p.muted))
                                .font_family(SERIF_FAMILY)
                                .text_size(px(21.))
                                .text_color(p.fg)
                                .child("Weir"),
                        ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap(px(4.))
                            .mr(px(8.))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(
                                h_flex()
                                    .id("titlebar-command")
                                    .role(Role::Button)
                                    .aria_label(weir_text!("打开命令面板", "Open command palette"))
                                    .cursor_pointer()
                                    .h(px(26.))
                                    .px(px(9.))
                                    .gap(px(6.))
                                    .items_center()
                                    .rounded_full()
                                    .border_1()
                                    .border_color(p.border)
                                    .bg(p.bg)
                                    .text_color(p.muted)
                                    .hover(move |style| style.bg(p.hover).text_color(p.fg))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_command_palette(window, cx);
                                    }))
                                    .child(
                                        div().text_size(px(12.)).child(Icon::new(IconName::Search)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .child(weir_text!("命令", "Commands")),
                                    )
                                    .child(
                                        div()
                                            .font_family(crate::theme::MONO_FAMILY)
                                            .text_size(px(10.))
                                            .text_color(p.faint)
                                            .child("Ctrl K"),
                                    ),
                            )
                            .child(
                                Button::new("theme-toggle")
                                    .ghost()
                                    .small()
                                    .icon(if self.dark {
                                        IconName::Sun
                                    } else {
                                        IconName::Moon
                                    })
                                    .tooltip(if self.dark {
                                        weir_text!("切换到纸白外观", "Switch to Paper theme")
                                    } else {
                                        weir_text!("切换到墨黑外观", "Switch to Ink theme")
                                    })
                                    .accessibility_label(weir_text!(
                                        "切换明暗外观",
                                        "Toggle light/dark theme"
                                    ))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.toggle_theme(window, cx);
                                    })),
                            ),
                    ),
            )
    }

    fn render_nav(&self, compact: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let p = palette(self.dark);
        let weak = cx.weak_entity();
        let show_dev_feedback = crate::feedback::feedback_button_visible(
            weir_contract::build_info::FEEDBACK_ENABLED,
            self.settings.show_dev_bug_button,
        );
        let weak_feedback = cx.weak_entity();
        let center = h_flex().h_full().items_center().gap(px(4.)).children(
            Page::ALL.into_iter().enumerate().map(|(ix, page)| {
                let active = self.page == page;
                let weak = weak.clone();
                v_flex()
                    .id(("nav-item", ix))
                    .role(Role::Button)
                    .aria_label(page.label())
                    .cursor_pointer()
                    .w(px(if compact { 104. } else { 128. }))
                    .h_full()
                    .items_center()
                    .justify_center()
                    .gap(px(4.))
                    .rounded(px(8.))
                    .text_color(if active { p.fg } else { p.muted })
                    .hover(move |style| style.bg(p.hover).text_color(p.fg))
                    .active(|style| style.opacity(0.82))
                    .on_click(move |_, window, cx| {
                        let _ = weak.update(cx, |app, cx| app.go_to_page(page, window, cx));
                    })
                    .child(
                        h_flex().w_full().justify_center().child(
                            v_flex()
                                .items_center()
                                .gap(px(4.))
                                .child(
                                    h_flex()
                                        .items_center()
                                        .gap(px(7.))
                                        .child(
                                            div().text_size(px(16.)).child(Icon::new(page.icon())),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(12.5))
                                                .font_weight(if active {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .child(page.label()),
                                        ),
                                )
                                .child(div().w(px(18.)).h(px(1.5)).rounded_full().bg(if active {
                                    p.fg
                                } else {
                                    p.bg.opacity(0.0)
                                })),
                        ),
                    )
            }),
        );
        let right_slot = div()
            .flex_1()
            .h_full()
            .flex()
            .items_center()
            .justify_end()
            .pr(px(if compact { 12. } else { 18. }))
            .when(show_dev_feedback, |this| {
                this.child(
                    Button::new("dev-bug-feedback")
                        .ghost()
                        .small()
                        .rounded_full()
                        .w(px(30.))
                        .h(px(30.))
                        .px(px(0.))
                        .border_1()
                        .border_color(p.border)
                        .bg(p.bg)
                        .text_color(p.muted)
                        .text_size(px(14.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .label("!")
                        .tooltip(weir_text!("反馈开发版问题", "Report a dev build issue"))
                        .accessibility_label(weir_text!(
                            "反馈开发版问题",
                            "Report a dev build issue"
                        ))
                        .on_click(move |_, window, cx| {
                            let _ = weak_feedback.update(cx, |app, cx| {
                                app.open_feedback_dialog(window, cx);
                            });
                        }),
                )
            });
        h_flex()
            .w_full()
            .flex_shrink_0()
            .h(px(crate::update_ui::bottom_nav_height(compact)))
            .border_t_1()
            .border_color(p.border)
            .bg(p.bg)
            .items_center()
            .child(div().flex_1().h_full())
            .child(center)
            .child(right_slot)
    }

    /// Bottom capsule for core/takeover transitions, warnings and errors.
    fn render_tun_capsule(&self, compact: bool, cx: &mut Context<Self>) -> Option<AnyElement> {
        let p = palette(self.dark);
        if self.runtime_read_only {
            let text = crate::config::runtime_read_only_message();
            return Some(
                h_flex()
                    .id("runtime-readonly-capsule")
                    .max_w(px(if compact { 700. } else { 860. }))
                    .w_full()
                    .h(px(36.))
                    .px(px(14.))
                    .gap(px(10.))
                    .items_center()
                    .rounded_full()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(15.))
                            .text_color(p.amber)
                            .child(Icon::new(IconName::TriangleAlert)),
                    )
                    .child(
                        div()
                            .flex_shrink_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.fg)
                            .child(text),
                    )
                    .into_any_element(),
            );
        }
        let (text, is_error) = if let Some(notice) = self.version_notice.as_ref() {
            (notice.clone(), true)
        } else if let Some(error) = self.tun_error.as_ref() {
            (error.clone(), true)
        } else if let Some(notice) = self.takeover_notice.as_ref() {
            (notice.clone(), false)
        } else {
            let notice = self
                .tun_notice
                .clone()
                .or_else(|| self.external_notice.clone())?;
            (notice, false)
        };
        let weak_close = cx.weak_entity();
        Some(
            h_flex()
                .max_w(px(if compact { 700. } else { 860. }))
                .w_full()
                .h(px(36.))
                .px(px(14.))
                .gap(px(10.))
                .items_center()
                .rounded_full()
                .border_1()
                .border_color(p.border)
                .bg(p.bg)
                .child(if is_error {
                    div()
                        .flex_shrink_0()
                        .text_size(px(15.))
                        .text_color(p.red)
                        .child(Icon::new(IconName::TriangleAlert))
                        .into_any_element()
                } else {
                    gpui_kit::component::badge::Badge::new()
                        .dot()
                        .color(p.amber)
                        .child(div().size(px(5.5)))
                        .into_any_element()
                })
                .child(
                    div()
                        .flex_shrink_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(p.fg)
                        .child(text),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .id("tun-capsule-close")
                        .role(Role::Button)
                        .aria_label(weir_text!("关闭提示", "Dismiss notice"))
                        .cursor_pointer()
                        .flex_shrink_0()
                        .size(px(24.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(7.))
                        .text_color(p.muted)
                        .hover(move |style| style.bg(p.hover).text_color(p.fg))
                        .on_click(move |_, _window, cx| {
                            let _ = weak_close.update(cx, |app, cx| app.dismiss_status_capsule(cx));
                        })
                        .child(div().text_size(px(14.)).child(Icon::new(IconName::Close))),
                )
                .into_any_element(),
        )
    }
}

impl Render for WeirApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.first_frame_rendered {
            self.first_frame_rendered = true;
            self.first_frame_at = Some(Instant::now());
            tracing::info!(
                target: "weir::shell",
                elapsed_ms = crate::start_elapsed_ms(),
                snapshot_ready = self.first_snapshot_at.is_some(),
                "shell first frame rendered"
            );
        }
        self.stats_root_renders = self.stats_root_renders.wrapping_add(1);
        self.sync_dot_matrix_loaders(window, cx);
        if self.console.is_some() {
            return self.render_console(window, cx);
        }
        let p = palette(self.dark);
        let compact = is_compact(window);
        let capsule = self
            .render_import_capsule(compact, cx)
            .or_else(|| self.render_config_capsule(compact, cx))
            .or_else(|| self.render_tun_capsule(compact, cx))
            .or_else(|| self.render_update_capsule(compact, cx));
        let capsule_present = capsule.is_some();
        if capsule_present && !self.capsule_last_visible {
            self.capsule_motion_seq = self.capsule_motion_seq.wrapping_add(1);
        }
        self.capsule_last_visible = capsule_present;
        let capsule_sequence = self.capsule_motion_seq;
        let reduce_motion = self.settings.reduce_motion;
        let float_update_card = self.floating_update_card_allowed(
            capsule_present,
            self.page == Page::Overview,
            window.viewport_size().height.as_f32(),
        );
        let content = match self.page {
            Page::Overview => self.render_overview(window, cx),
            Page::Proxies => self.render_proxies(window, cx),
            Page::Traffic => self.render_traffic(window, cx),
            Page::Settings => self.render_settings(window, cx),
        };
        let content: AnyElement = if self.page_fade_seq > 0 {
            div()
                .size_full()
                .child(content)
                .with_animation(
                    ("weir-page-fade", self.page_fade_seq),
                    Animation::new(Duration::from_millis(130))
                        .with_easing(|t| 1.0 - (1.0 - t).powi(3)),
                    |this, delta| this.opacity(0.84 + 0.16 * delta),
                )
                .into_any_element()
        } else {
            content
        };
        let update_card = if float_update_card {
            self.render_update_card(compact, capsule_present, cx)
        } else {
            None
        };
        let content_region = v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .child(div().flex_1().min_h_0().w_full().child(content));
        v_flex()
            .relative()
            .size_full()
            .track_focus(&self.focus_handle)
            .bg(p.bg)
            .text_color(p.fg)
            .font_family(SANS_FAMILY)
            .text_size(px(13.))
            .on_key_down(cx.listener(Self::on_global_key_down))
            .on_action(cx.listener(Self::on_open_command_action))
            .on_action(cx.listener(Self::on_go_overview))
            .on_action(cx.listener(Self::on_go_proxies))
            .on_action(cx.listener(Self::on_go_traffic))
            .on_action(cx.listener(Self::on_go_settings))
            .child(self.render_titlebar(cx))
            .child(content_region)
            .child(self.render_nav(compact, cx))
            .when_some(capsule, move |this, capsule| {
                let placement = crate::update_ui::bottom_capsule_overlay_placement(compact);
                debug_assert!(placement.absolute);
                debug_assert_eq!(placement.flow_height, 0.0);
                debug_assert!(placement.mouse_passthrough_outside_content);
                let overlay = h_flex()
                    .absolute()
                    .left_0()
                    .right_0()
                    .bottom(px(placement.bottom))
                    .h(px(placement.height))
                    .w_full()
                    .justify_center()
                    .px(px(if compact { 16. } else { 32. }))
                    .child(capsule);
                this.child(crate::motion_polish::settle_div(
                    overlay,
                    ("weir-capsule-enter", capsule_sequence),
                    crate::motion_polish::OVERLAY_MS,
                    reduce_motion,
                ))
            })
            .when_some(update_card, |this, card| this.child(card))
            .into_any_element()
    }
}
