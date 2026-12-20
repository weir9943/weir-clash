# Upstream notice

Vendored copy of `gpui_platform_windows` 0.3.0 (Apache-2.0, from the GPUI 0.3.0
release) with three small Weir patches:

- `src/platform.rs`, `src/events.rs`: the vsync thread parks on a condition
  variable while every window is hidden, minimized or cloaked and is woken by
  window create/destroy, `WM_SIZE`, `WM_SHOWWINDOW` and GPU detach. `DwmFlush`
  otherwise wakes at every vblank for the whole minimized period, which breaks
  the strict 0 Hz idle state. The first presentable frame still redraws through
  the existing presentability-transition message.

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

Everything else is byte-for-byte upstream. Applied via `[patch.crates-io]` in the
workspace `Cargo.toml`.
