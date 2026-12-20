//! Strictly mutually exclusive takeover state: the Windows system proxy and the
//! virtual NIC (TUN) can never be active at the same time. Every entry point
//! (L1 RPC, CLI, MCP, tray, command palette, overview card) derives its
//! behaviour from this single state machine.

use weir_contract::weir_text;

pub const TAKEOVER_CONFLICT: &str = "TAKEOVER_CONFLICT";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeoverMode {
    None,
    SystemProxy,
    Tun,
}

impl TakeoverMode {
    pub fn from_flags(system_proxy_enabled: bool, tun_enabled: bool) -> Self {
        match (system_proxy_enabled, tun_enabled) {
            (_, true) => Self::Tun,
            (true, false) => Self::SystemProxy,
            (false, false) => Self::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SystemProxy => "system_proxy",
            Self::Tun => "tun",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeoverConflict {
    SystemProxyBlocksTun,
    TunBlocksSystemProxy,
}

impl TakeoverConflict {
    pub fn code(self) -> &'static str {
        TAKEOVER_CONFLICT
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::TunBlocksSystemProxy => weir_text!(
                "虚拟网卡 (TUN) 已开启；系统代理与 TUN 互斥，请先关闭虚拟网卡 (TUN) 再开启系统代理",
                "Virtual adapter (TUN) is on; the system proxy and TUN are mutually exclusive. Turn off the virtual adapter (TUN) before enabling the system proxy"
            ),
            Self::SystemProxyBlocksTun => weir_text!(
                "系统代理已开启；系统代理与虚拟网卡 (TUN) 互斥，请先关闭系统代理再开启虚拟网卡 (TUN)",
                "System proxy is on; the system proxy and the virtual adapter (TUN) are mutually exclusive. Turn off the system proxy before enabling the virtual adapter (TUN)"
            ),
        }
    }
}

/// Guard for enabling the system proxy. Returns a conflict whenever TUN is active.
pub fn guard_enable_system_proxy(tun_enabled: bool) -> Result<(), TakeoverConflict> {
    if tun_enabled {
        Err(TakeoverConflict::TunBlocksSystemProxy)
    } else {
        Ok(())
    }
}

/// Guard for enabling TUN. Returns a conflict whenever the system proxy is active.
pub fn guard_enable_tun(system_proxy_enabled: bool) -> Result<(), TakeoverConflict> {
    if system_proxy_enabled {
        Err(TakeoverConflict::SystemProxyBlocksTun)
    } else {
        Ok(())
    }
}

/// Validates a requested transition of the takeover state machine.
pub fn transition(
    system_proxy_enabled: bool,
    tun_enabled: bool,
    enable_system_proxy: bool,
    enable_tun: bool,
) -> Result<TakeoverMode, TakeoverConflict> {
    if enable_system_proxy && enable_tun {
        return Err(TakeoverConflict::SystemProxyBlocksTun);
    }
    if enable_system_proxy {
        guard_enable_system_proxy(tun_enabled)?;
        Ok(TakeoverMode::SystemProxy)
    } else if enable_tun {
        guard_enable_tun(system_proxy_enabled)?;
        Ok(TakeoverMode::Tun)
    } else {
        Ok(TakeoverMode::None)
    }
}

/// L1 memory for the master-switch pause: remembers which takeover mode was
/// active so a second click can restore it in one step. The memory never
/// survives an explicit takeover change, "change mode", or a failed auto-resume
/// (the core stays ready with dual selection).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PauseTakeoverMemory {
    remembered: Option<TakeoverMode>,
}

impl PauseTakeoverMemory {
    pub fn remembered(&self) -> Option<TakeoverMode> {
        self.remembered.filter(|mode| *mode != TakeoverMode::None)
    }

    /// Records the takeover mode that was active when the master switch paused.
    /// A dual (no takeover) pause clears any stale memory.
    pub fn remember_on_pause(&mut self, active: TakeoverMode) -> Option<TakeoverMode> {
        self.remembered = match active {
            TakeoverMode::None => None,
            mode => Some(mode),
        };
        self.remembered
    }

    /// Consumes the remembered mode for a one-click resume. Whether the
    /// takeover re-enable succeeds or fails, the memory is gone: a failure
    /// falls back to the core-ready dual state.
    pub fn take_for_resume(&mut self) -> Option<TakeoverMode> {
        self.remembered
            .take()
            .filter(|mode| *mode != TakeoverMode::None)
    }

    /// Explicit takeover enable/disable or "change mode" clears the memory.
    pub fn clear(&mut self) -> Option<TakeoverMode> {
        self.remembered
            .take()
            .filter(|mode| *mode != TakeoverMode::None)
    }
}

/// Canonical invariant: both modes must never be enabled simultaneously.
pub fn invariant_holds(system_proxy_enabled: bool, tun_enabled: bool) -> bool {
    !(system_proxy_enabled && tun_enabled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use weir_contract::weir_text;

    #[test]
    fn both_off_allows_either_mode() {
        assert_eq!(TakeoverMode::from_flags(false, false), TakeoverMode::None);
        assert!(guard_enable_system_proxy(false).is_ok());
        assert!(guard_enable_tun(false).is_ok());
        assert_eq!(
            transition(false, false, true, false).unwrap(),
            TakeoverMode::SystemProxy
        );
        assert_eq!(
            transition(false, false, false, true).unwrap(),
            TakeoverMode::Tun
        );
    }

    #[test]
    fn tun_blocks_system_proxy_with_explicit_code() {
        let err = guard_enable_system_proxy(true).unwrap_err();
        assert_eq!(err.code(), "TAKEOVER_CONFLICT");
        assert!(
            err.message()
                .contains(weir_text!("请先关闭", "before enabling"))
        );
        assert_eq!(
            transition(false, true, true, false),
            Err(TakeoverConflict::TunBlocksSystemProxy)
        );
        assert!(!invariant_holds(true, true));
    }

    #[test]
    fn system_proxy_blocks_tun_with_explicit_code() {
        let err = guard_enable_tun(true).unwrap_err();
        assert_eq!(err.code(), "TAKEOVER_CONFLICT");
        assert!(err.message().contains(weir_text!(
            "请先关闭系统代理",
            "before enabling the virtual adapter"
        )));
        assert_eq!(
            transition(true, false, false, true),
            Err(TakeoverConflict::SystemProxyBlocksTun)
        );
    }

    #[test]
    fn disabling_active_mode_returns_to_none_then_other_can_enable() {
        // System proxy on -> turn off -> TUN can be enabled.
        assert_eq!(
            transition(true, false, false, false).unwrap(),
            TakeoverMode::None
        );
        assert!(guard_enable_tun(false).is_ok());
        // TUN on -> turn off -> system proxy can be enabled.
        assert!(guard_enable_system_proxy(false).is_ok());
        assert_eq!(
            TakeoverMode::from_flags(false, true).as_str(),
            "tun",
            "active TUN is reported as the single takeover mode"
        );
        assert_eq!(
            TakeoverMode::from_flags(true, false).as_str(),
            "system_proxy"
        );
        assert_eq!(TakeoverMode::from_flags(false, false).as_str(), "none");
    }

    #[test]
    fn simultaneous_enable_is_always_rejected() {
        assert_eq!(
            transition(false, false, true, true),
            Err(TakeoverConflict::SystemProxyBlocksTun)
        );
    }

    #[test]
    fn pause_memory_records_tun_or_system_proxy_for_one_click_resume() {
        let mut memory = PauseTakeoverMemory::default();
        assert_eq!(memory.remembered(), None);

        assert_eq!(
            memory.remember_on_pause(TakeoverMode::Tun),
            Some(TakeoverMode::Tun)
        );
        assert_eq!(memory.remembered(), Some(TakeoverMode::Tun));
        assert_eq!(memory.take_for_resume(), Some(TakeoverMode::Tun));
        assert_eq!(memory.remembered(), None, "resume consumes the memory");

        assert_eq!(
            memory.remember_on_pause(TakeoverMode::SystemProxy),
            Some(TakeoverMode::SystemProxy)
        );
        assert_eq!(memory.take_for_resume(), Some(TakeoverMode::SystemProxy));
        assert_eq!(memory.remembered(), None);
    }

    #[test]
    fn dual_pause_never_invents_a_takeover_memory() {
        let mut memory = PauseTakeoverMemory::default();
        memory.remember_on_pause(TakeoverMode::Tun);
        assert_eq!(memory.remember_on_pause(TakeoverMode::None), None);
        assert_eq!(memory.remembered(), None);
        assert_eq!(memory.take_for_resume(), None);
    }

    #[test]
    fn failed_auto_resume_falls_back_to_dual_without_retry_memory() {
        let mut memory = PauseTakeoverMemory::default();
        memory.remember_on_pause(TakeoverMode::Tun);
        // L1 consumes the memory before attempting to re-enable TUN. If the
        // attempt fails, the core remains ready and the next master click
        // pauses/resumes without silently retrying TUN in a loop.
        assert_eq!(memory.take_for_resume(), Some(TakeoverMode::Tun));
        assert_eq!(memory.remembered(), None);
        assert_eq!(memory.remembered(), None, "fallback state stays dual");
    }

    #[test]
    fn explicit_mode_change_or_replace_mode_clears_pause_memory() {
        let mut memory = PauseTakeoverMemory::default();
        memory.remember_on_pause(TakeoverMode::Tun);
        assert_eq!(memory.clear(), Some(TakeoverMode::Tun));
        assert_eq!(memory.remembered(), None);

        memory.remember_on_pause(TakeoverMode::SystemProxy);
        // Explicitly enabling a different takeover mode (tray/CLI/command
        // palette) calls clear() before switching, never keeping stale memory.
        assert_eq!(memory.clear(), Some(TakeoverMode::SystemProxy));
        assert_eq!(memory.remembered(), None);
    }
}
