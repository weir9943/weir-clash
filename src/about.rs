//! Darkline-inspired centered "About Weir" dialog and offline license /
//! third-party crate acknowledgements views.

use gpui_kit::component::{
    Sizable as _, WindowExt as _, button::Button, dialog::DialogEntrance, h_flex,
    scroll::ScrollableElement as _, v_flex,
};
use gpui_kit::*;
use weir_contract::{build_info, weir_text};

use crate::app::WeirApp;
use crate::theme::{MONO_FAMILY, Palette, SERIF_FAMILY, palette};
use crate::widgets::sans_title;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LegalView {
    License,
    Notices,
}

fn about_link(
    id: (&'static str, usize),
    label: &'static str,
    p: Palette,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .role(Role::Button)
        .aria_label(label)
        .cursor_pointer()
        .rounded(px(6.))
        .px(px(4.))
        .py(px(2.))
        .text_size(px(11.5))
        .text_color(p.muted)
        .hover(move |style| style.text_color(p.fg).bg(p.hover))
        .on_click(on_click)
        .child(label)
}

fn dot_separator(p: Palette) -> impl IntoElement {
    div().text_size(px(11.)).text_color(p.faint).child("·")
}

impl WeirApp {
    pub(crate) fn open_about_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.about_copied = false;
        let weak = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let weak_dialog = weak.clone();
            let dialog_w = 460.0_f32.min(window.viewport_size().width.as_f32() - 48.0).max(320.0);
            dialog
                .close_button(true)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .content(move |content, _window, cx| {
                    let Some(entity) = weak_dialog.upgrade() else {
                        return content;
                    };
                    let app = entity.read(cx);
                    let p = palette(app.dark);
                    let copied = app.about_copied;

                    let weak_copy = weak_dialog.clone();
                    let weak_source = weak_dialog.clone();
                    let weak_feedback = weak_dialog.clone();
                    let weak_license = weak_dialog.clone();
                    let weak_notices = weak_dialog.clone();

                    let copy_label = if copied {
                        weir_text!("已复制版本号 ✓", "Version copied ✓")
                    } else {
                        weir_text!("拷贝版本号", "Copy version")
                    };

                    content.child(
                        v_flex()
                            .w_full()
                            .items_center()
                            .gap(px(4.))
                            .px(px(8.))
                            .pt(px(10.))
                            .pb(px(8.))
                            .child(
                                div()
                                    .size(px(72.))
                                    .rounded(px(18.))
                                    .overflow_hidden()
                                    .border_1()
                                    .border_color(p.border)
                                    .child(img("weir.png").w(px(72.)).h(px(72.))),
                            )
                            .child(
                                div()
                                    .pt(px(8.))
                                    .font_family(SERIF_FAMILY)
                                    .text_size(px(28.))
                                    .text_color(p.fg)
                                    .child("Weir"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(p.muted)
                                    .child(weir_text!(
                                        "轻快、克制的原生代理客户端。",
                                        "A fast, restrained native proxy client."
                                    )),
                            )
                            .child(
                                v_flex()
                                    .w_full()
                                    .items_center()
                                    .gap(px(3.))
                                    .pt(px(18.))
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(12.))
                                            .line_height(px(18.))
                                            .text_color(p.muted)
                                            .child(format!(
                                                weir_text!("版本 {}", "Version {}"),
                                                build_info::DISPLAY_VERSION
                                            )),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(11.))
                                            .line_height(px(17.))
                                            .text_color(p.faint)
                                            .child(build_info::COMMIT_LABEL),
                                    )
                                    .child(
                                        div()
                                            .font_family(MONO_FAMILY)
                                            .text_size(px(11.))
                                            .line_height(px(17.))
                                            .text_color(p.faint)
                                            .child(build_info::BUILD_DATE),
                                    )
                                    .child(
                                        div().pt(px(8.)).child(
                                            Button::new("about-copy-version")
                                                .outline()
                                                .small()
                                                .h(px(28.))
                                                .px(px(14.))
                                                .rounded(px(999.))
                                                .label(copy_label)
                                                .on_click(move |_, _window, cx| {
                                                    let _ = weak_copy.update(cx, |app, cx| {
                                                        cx.write_to_clipboard(
                                                            ClipboardItem::new_string(
                                                                build_info::standard_version_string(
                                                                ),
                                                            ),
                                                        );
                                                        app.about_copied = true;
                                                        tracing::info!(
                                                            target: "weir::about",
                                                            "standard version string copied"
                                                        );
                                                        cx.notify();
                                                    });
                                                }),
                                        ),
                                    ),
                            )
                            .child(
                                div()
                                    .pt(px(18.))
                                    .text_size(px(12.))
                                    .line_height(px(19.))
                                    .text_center()
                                    .text_color(p.muted)
                                    .child(format!(
                                        weir_text!(
                                            "基于 mihomo、GPUI、gpui-kit 及其他 {} 个开源 crate 构建。",
                                            "Built with mihomo, GPUI, gpui-kit and {} other open-source crates."
                                        ),
                                        build_info::THIRD_PARTY_OTHER_COUNT
                                    )),
                            )
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_center()
                                    .flex_wrap()
                                    .gap(px(2.))
                                    .pt(px(14.))
                                    .child(about_link(
                                        ("about-link-source", 0),
                                        weir_text!("源代码 ↗", "Source ↗"),
                                        p,
                                        move |_, _window, _cx| {
                                            let _ = &weak_source;
                                            crate::runtime::open_url(build_info::REPO_URL);
                                        },
                                    ))
                                    .child(dot_separator(p))
                                    .child(about_link(
                                        ("about-link-feedback", 1),
                                        weir_text!("反馈问题 ↗", "Report issue ↗"),
                                        p,
                                        move |_, window, cx| {
                                            let _ = weak_feedback.update(cx, |app, cx| {
                                                app.open_feedback_dialog(window, cx);
                                            });
                                        },
                                    ))
                                    .child(dot_separator(p))
                                    .child(about_link(
                                        ("about-link-license", 2),
                                        weir_text!("许可证", "License"),
                                        p,
                                        move |_, window, cx| {
                                            let _ = weak_license.update(cx, |app, cx| {
                                                app.open_legal_dialog(
                                                    window,
                                                    cx,
                                                    LegalView::License,
                                                );
                                            });
                                        },
                                    ))
                                    .child(dot_separator(p))
                                    .child(about_link(
                                        ("about-link-notices", 3),
                                        weir_text!("开源致谢", "Open-source notices"),
                                        p,
                                        move |_, window, cx| {
                                            let _ = weak_notices.update(cx, |app, cx| {
                                                app.open_legal_dialog(
                                                    window,
                                                    cx,
                                                    LegalView::Notices,
                                                );
                                            });
                                        },
                                    )),
                            )
                            .child(
                                div().w_full().pt(px(18.)).flex().justify_center().child(
                                    div()
                                        .font_family(SERIF_FAMILY)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(11.))
                                        .text_color(p.faint)
                                        .child("WEIR"),
                                ),
                            ),
                    )
                })
        });
        cx.notify();
    }

    pub(crate) fn open_legal_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        view: LegalView,
    ) {
        let weak = cx.weak_entity();
        window.open_dialog(cx, move |dialog, window, _| {
            let weak_dialog = weak.clone();
            let dialog_w = 600.0_f32.min(window.viewport_size().width.as_f32() - 48.0).max(320.0);
            let title = match view {
                LegalView::License => {
                    weir_text!("许可证 · GPL-3.0 摘要", "License · GPL-3.0 summary")
                }
                LegalView::Notices => weir_text!("开源致谢", "Open-source notices"),
            };
            dialog
                .close_button(true)
                .w(px(dialog_w))
                .centered()
                .entrance(DialogEntrance::FadeSlide)
                .overlay_closable(true)
                .content(move |content, _window, cx| {
                    let Some(entity) = weak_dialog.upgrade() else {
                        return content;
                    };
                    let app = entity.read(cx);
                    let p = palette(app.dark);
                    let body = match view {
                        LegalView::License => {
                            let weak_notices = weak_dialog.clone();
                            v_flex()
                                .w_full()
                                .gap(px(10.))
                                .px(px(6.))
                                .child(sans_title(title, 20., p.fg))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .text_color(p.muted)
                                        .child(weir_text!(
                                            "Weir 以 GNU General Public License v3.0（GPL-3.0-only）开源发布，本页为离线摘要，不构成法律意见。",
                                            "Weir is released under the GNU General Public License v3.0 (GPL-3.0-only). This page is an offline summary, not legal advice."
                                        )),
                                )
                                .child(
                                    v_flex()
                                        .w_full()
                                        .gap(px(8.))
                                        .rounded(px(10.))
                                        .border_1()
                                        .border_color(p.border)
                                        .bg(p.surface)
                                        .p(px(12.))
                                        .children(
                                            [
                                                weir_text!(
                                                    "你可以自由使用、研究、修改与再分发本软件，包括商业用途。",
                                                    "You may freely use, study, modify and redistribute this software, including for commercial purposes."
                                                ),
                                                weir_text!(
                                                    "分发本软件或修改后的衍生作品时，必须保留版权与许可声明，并以 GPL-3.0 兼容许可公开对应源码。",
                                                    "When distributing this software or derivative works, you must keep copyright and license notices and make the corresponding source available under a GPL-3.0-compatible license."
                                                ),
                                                weir_text!(
                                                    "本软件按“现状”提供，不附带任何明示或默示担保；作者不对使用后果承担责任。",
                                                    "This software is provided \"as is\", without warranty of any kind, express or implied; the authors are not liable for any consequences of use."
                                                ),
                                                weir_text!(
                                                    "内置或配套使用的 MetaCubeX/mihomo 内核同样遵循 GPL-3.0；第三方 crate 的许可与版权归各自作者所有。",
                                                    "The bundled MetaCubeX/mihomo core is also licensed under GPL-3.0; third-party crates remain under their respective authors' licenses and copyright."
                                                ),
                                                weir_text!(
                                                    "完整协议文本随源码仓库的 LICENSE 文件提供；点击「开源致谢」可离线查看本二进制包含的全部第三方 crate。",
                                                    "The full license text is in the LICENSE file of the source repository; open \"Open-source notices\" to browse every third-party crate in this binary offline."
                                                ),
                                            ]
                                            .into_iter()
                                            .enumerate()
                                            .map(|(ix, line)| {
                                                div()
                                                    .w_full()
                                                    .text_size(px(12.))
                                                    .line_height(px(19.))
                                                    .text_color(p.fg)
                                                    .child(format!("{}. {line}", ix + 1))
                                            }),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .w_full()
                                        .items_center()
                                        .justify_between()
                                        .pt(px(2.))
                                        .child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(p.faint)
                                                .child(weir_text!(
                                                    "源代码仓库 LICENSE 文件为完整协议文本",
                                                    "The repository LICENSE file holds the full license text"
                                                )),
                                        )
                                        .child(
                                            div()
                                                .id("legal-open-notices")
                                                .role(Role::Button)
                                                .aria_label(weir_text!(
                                                    "查看开源致谢",
                                                    "View open-source notices"
                                                ))
                                                .cursor_pointer()
                                                .text_size(px(11.5))
                                                .text_color(p.muted)
                                                .hover(move |style| style.text_color(p.fg))
                                                .on_click(move |_, window, cx| {
                                                    let _ = weak_notices.update(cx, |app, cx| {
                                                        app.open_legal_dialog(
                                                            window,
                                                            cx,
                                                            LegalView::Notices,
                                                        );
                                                    });
                                                })
                                                .child(weir_text!(
                                                    "查看编译期第三方依赖致谢 →",
                                                    "View compile-time third-party notices →"
                                                )),
                                        ),
                                )
                                .into_any_element()
                        }
                        LegalView::Notices => {
                            let count = build_info::THIRD_PARTY_CRATE_COUNT;
                            v_flex()
                                .w_full()
                                .gap(px(10.))
                                .px(px(6.))
                                .child(sans_title(title, 20., p.fg))
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .line_height(px(18.))
                                        .text_color(p.muted)
                                        .child(format!(
                                            weir_text!(
                                                "以下 {} 个第三方开源 crate 随 Weir 一同分发，可离线查阅，无需联网。mihomo 内核与第三方 crate 的版权归各自作者所有；Weir 自身以 GPL-3.0-only 发布。",
                                                "The following {} third-party open-source crates ship with Weir and can be browsed offline. The mihomo core and third-party crates remain the property of their authors; Weir itself is released under GPL-3.0-only."
                                            ),
                                            count
                                        )),
                                )
                                .child(
                                    div()
                                        .id("about-notices-scroll")
                                        .w_full()
                                        .h(px(430.))
                                        .rounded(px(10.))
                                        .border_1()
                                        .border_color(p.border)
                                        .bg(p.surface)
                                        .px(px(12.))
                                        .py(px(10.))
                                        .overflow_y_scrollbar()
                                        .font_family(MONO_FAMILY)
                                        .text_size(px(10.5))
                                        .line_height(px(16.))
                                        .text_color(p.muted)
                                        .child(build_info::THIRD_PARTY_NOTICES),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(p.faint)
                                        .child(format!(
                                            weir_text!(
                                                "Weir {} · {} · 完整 GPL-3.0 文本见仓库 LICENSE",
                                                "Weir {} · {} · full GPL-3.0 text in the repository LICENSE"
                                            ),
                                            build_info::DISPLAY_VERSION,
                                            build_info::BUILD_DATE
                                        )),
                                )
                                .into_any_element()
                        }
                    };
                    content.child(body)
                })
        });
        cx.notify();
    }
}
