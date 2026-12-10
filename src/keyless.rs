use embassy_time::{Duration, Instant};
use crate::storage::{IrkDevice, PassiveKey, SystemSettings, MAX_IRK_DEVICES, MAX_PASSIVE_KEYS};

/// Resolve a 6-byte BLE Resolvable Private Address (little-endian `addr`) against a 16-byte IRK
/// using Bluetooth Core Spec Vol 3, Part H, Section 2.2.2 `ah(k, r)`.
pub fn resolve_rpa(irk_le: &[u8; 16], addr: &[u8; 6]) -> bool {
    if (addr[5] & 0xC0) != 0x40 {
        return false;
    }
    let irk = trouble_host::IdentityResolvingKey::new(u128::from_le_bytes(*irk_le));
    irk.resolve_address(&bt_hci::param::BdAddr::new(*addr))
}


/// Resolve a connected BLE peer address (identity or RPA) to an active IRK slot index.
pub fn resolve_irk_slot(
    addr: &[u8; 6],
    irks: &[IrkDevice; MAX_IRK_DEVICES],
) -> Option<usize> {
    for (idx, dev) in irks.iter().enumerate() {
        if dev.active && (dev.identity_addr == *addr || resolve_rpa(&dev.irk, addr)) {
            return Some(idx);
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayAction {
    None,
    Unlock,
    Lock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    Locked,
    Unlocked,
}

pub struct KeylessEngine {
    pub state: LockState,
    pub last_seen: Option<Instant>,
    pub last_activity: Instant,
    pub last_rssi: i8,
    pub weak_scans: u8,
    pub strong_hits: u8,
    pub last_strong_at: Option<Instant>,
    pub seen_in_window: bool,
    pub last_action_at: Option<Instant>,
    rpa_neg_cache: [([u8; 6], Instant); 16],
    rpa_neg_idx: usize,
}

impl KeylessEngine {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            state: LockState::Locked,
            last_seen: None,
            last_activity: now,
            last_rssi: -127,
            weak_scans: 0,
            strong_hits: 0,
            last_strong_at: None,
            seen_in_window: false,
            last_action_at: None,
            rpa_neg_cache: [([0u8; 6], now); 16],
            rpa_neg_idx: 0,
        }
    }

    /// Stateless address matcher kept compatible with portal BLE preview scans.
    pub fn match_device<'a>(
        addr: &[u8; 6],
        irks: &'a [IrkDevice; MAX_IRK_DEVICES],
        passive_keys: &'a [PassiveKey; MAX_PASSIVE_KEYS],
    ) -> Option<&'a str> {
        for pk in passive_keys.iter() {
            if pk.active && pk.enabled && pk.mac == *addr {
                return Some(pk.name_str());
            }
        }
        for dev in irks.iter() {
            if dev.active && dev.enabled && (dev.identity_addr == *addr || resolve_rpa(&dev.irk, addr)) {
                return Some(dev.name_str());
            }
        }
        None
    }

    /// Cached matcher for continuous PKE scanning: skips non-RPA random MACs and caches negative RPAs for 5s.
    pub fn match_device_cached<'a>(
        &mut self,
        addr: &[u8; 6],
        irks: &'a [IrkDevice; MAX_IRK_DEVICES],
        passive_keys: &'a [PassiveKey; MAX_PASSIVE_KEYS],
    ) -> Option<(&'a str, bool)> {
        for pk in passive_keys.iter() {
            if pk.active && pk.enabled && pk.mac == *addr {
                return Some((pk.name_str(), true));
            }
        }
        for dev in irks.iter() {
            if dev.active && dev.enabled && dev.identity_addr == *addr {
                return Some((dev.name_str(), false));
            }
        }
        if (addr[5] & 0xC0) != 0x40 {
            return None;
        }
        let now = Instant::now();
        for (cached_addr, ts) in self.rpa_neg_cache.iter() {
            if cached_addr == addr && now.duration_since(*ts) < Duration::from_secs(5) {
                return None;
            }
        }
        for dev in irks.iter() {
            if dev.active && dev.enabled && resolve_rpa(&dev.irk, addr) {
                return Some((dev.name_str(), false));
            }
        }
        self.rpa_neg_cache[self.rpa_neg_idx] = (*addr, now);
        self.rpa_neg_idx = (self.rpa_neg_idx + 1) % self.rpa_neg_cache.len();
        None
    }

    /// Feed a matched authorized device advertisement with its RSSI into the PKE state machine.
    pub fn on_authorized_seen(
        &mut self,
        rssi: i8,
        is_passive: bool,
        settings: &SystemSettings,
    ) -> RelayAction {
        let now = Instant::now();
        self.last_rssi = rssi;
        self.seen_in_window = true;

        // Enforce at least 5 dB deadband between unlock and lock thresholds
        let effective_lock_rssi = settings.lock_rssi.min(settings.unlock_rssi.saturating_sub(5));
        // Require 2 consecutive strong packets for IRK phones, 3 for unencrypted static MAC fobs
        let required_hits = if is_passive { 3 } else { 2 };

        if rssi >= -90 {
            self.last_activity = now;
        }

        if rssi >= settings.unlock_rssi {
            self.last_seen = Some(now);
            self.weak_scans = 0;

            if let Some(last_strong) = self.last_strong_at {
                if now.duration_since(last_strong) <= Duration::from_secs(3) {
                    self.strong_hits = self.strong_hits.saturating_add(1);
                } else {
                    self.strong_hits = 1;
                }
            } else {
                self.strong_hits = 1;
            }
            self.last_strong_at = Some(now);

            if self.strong_hits < required_hits {
                return RelayAction::None;
            }

            if let Some(prev) = self.last_action_at {
                if now.duration_since(prev) < Duration::from_secs(2) {
                    return RelayAction::None;
                }
            }

            if self.state == LockState::Locked {
                self.state = LockState::Unlocked;
                self.strong_hits = 0;
                self.last_action_at = Some(now);
                self.last_activity = now;
                return RelayAction::Unlock;
            }
        } else if rssi <= effective_lock_rssi {
            self.strong_hits = 0;
        } else {
            // Hysteresis deadband: still nearby, reset weak count
            self.last_seen = Some(now);
            self.weak_scans = 0;
            if let Some(last_strong) = self.last_strong_at {
                if now.duration_since(last_strong) > Duration::from_secs(3) {
                    self.strong_hits = 0;
                }
            }
        }

        RelayAction::None
    }

    /// 1-second periodic evaluation: counts weak/missing windows and triggers auto-lock.
    pub fn tick(&mut self, settings: &SystemSettings) -> RelayAction {
        let now = Instant::now();
        let effective_lock_rssi = settings.lock_rssi.min(settings.unlock_rssi.saturating_sub(5));

        if !self.seen_in_window {
            self.weak_scans = self.weak_scans.saturating_add(1);
        } else if self.last_rssi <= effective_lock_rssi {
            self.weak_scans = self.weak_scans.saturating_add(1);
        }
        self.seen_in_window = false;

        if !settings.auto_lock_enabled || self.state != LockState::Unlocked {
            return RelayAction::None;
        }

        if let Some(prev) = self.last_action_at {
            if now.duration_since(prev) < Duration::from_secs(2) {
                return RelayAction::None;
            }
        }

        let away_timed_out = match self.last_seen {
            Some(seen) => {
                now.duration_since(seen) >= Duration::from_secs(settings.lock_delay_sec as u64)
            }
            None => true,
        };

        if self.weak_scans >= settings.weak_scan_limit && away_timed_out {
            self.state = LockState::Locked;
            self.weak_scans = 0;
            self.strong_hits = 0;
            self.last_action_at = Some(now);
            self.last_activity = now;
            return RelayAction::Lock;
        }

        RelayAction::None
    }

    /// Returns true when unlocked or within 2 minutes of key/relay activity (fast scan vs eco scan).
    pub fn wants_fast_scan(&self) -> bool {
        self.state == LockState::Unlocked
            || Instant::now().duration_since(self.last_activity) < Duration::from_secs(120)
    }
}
