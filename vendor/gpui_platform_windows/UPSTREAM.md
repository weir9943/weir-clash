# Upstream notice

Vendored copy of `gpui_platform_windows` 0.3.0 (Apache-2.0, from the GPUI 0.3.0
release) with Weir patches:

- `src/platform.rs`, `src/events.rs`: the vsync thread parks on a condition
  variable while every window is hidden, minimized or cloaked and is woken by
  window create/destroy, `WM_SIZE`, `WM_SHOWWINDOW` and GPU detach. `DwmFlush`
  otherwise wakes at every vblank for the whole minimized period, which breaks
  the strict 0 Hz idle state. The first presentable frame still redraws through
  the existing presentability-transition message.

- `src/platform.rs`, `src/window.rs`, `src/events.rs`: on-demand redraw replaces
  the previous unconditional per-vblank `RedrawWindow(RDW_INVALIDATE)` for
  visible windows. A shared `redraw_dirty` flag is set by GPUI's platform frame
  waker (`frame_waker`/`schedule_frame`, covering entity invalidation,
  animations, radial pulses, update progress and modal/card state), keyboard,
  mouse, wheel, IME, resize, DPI, activation and visibility transitions; the
  vsync thread only invalidates presentable windows whose flag is set and
  records the vsync signal for that frame. Re-entrant paints mark the flag
  again so deferred frames retry on the next tick. Idle visible windows now
  stay at 0 Hz and keep the 5 Hz snapshot/2.5 Hz pulse timing intact.

- `src/platform.rs`: the vsync thread no longer calls
  `RedrawWindow(..., RDW_INVALIDATE)` for windows that are not presentable
  (hidden, minimized, cloaked). Upstream did this unconditionally, which woke
  the UI thread at ~60 Hz (≈1 % of one core) even when the window was minimized
  and no frame could be presented. The presentability transition message and
  the first frame after restoring still redraw the window normally.
- `src/window.rs`: the window class is registered with `WNDCLASSEXW` and loads
  the embedded icon resource (ordinal 1) at `SM_CXSMICON` as `hIconSm`, so the
  title bar / alt-tab glyph uses the 16–24 px frame from `assets/weir.ico`
  instead of scaling the 32 px class icon.
- `src/window.rs`, `src/events.rs`: hidden initial windows now seed their
  logical bounds from `WindowParams::bounds` instead of the `CW_USEDEFAULT`
  creation rect. Restores from hidden/minimized/show validate the client size
  against the configured minimum (`800×640` for the main window), recover the
  last valid or minimum size when collapsed, and force a redraw.
- `src/platform.rs`: the hidden system-broadcast window uses
  `WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE`, has no title, and ignores
  `WM_SHOWWINDOW` so single-instance logic can never wake or match it.
- `src/window.rs`, `src/events.rs`: initial window bounds are fitted to the
  target monitor's logical work area (`MONITORINFO.rcWork` divided by the
  monitor scale), and the requested minimum size is capped to that work area so
  scaled small screens never launch under the taskbar or clip the title/footer.
  `WM_DPICHANGED` refreshes the display identity, marks the window dirty before
  and after resizing, and runs collapse recovery; `WM_MOVE` compares the actual
  monitor handle instead of stale center bounds.

Everything else is byte-for-byte upstream. Applied via `[patch.crates-io]` in the
workspace `Cargo.toml`.
