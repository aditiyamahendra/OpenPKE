use embassy_time::{Duration, Instant};
use crate::storage::{IrkDevice, PassiveKey, SystemSettings, MAX_IRK_DEVICES, MAX_PASSIVE_KEYS};

/// Resolve a 6-byte BLE Resolvable Private Address (little-endian `addr`) against a 16-byte IRK
/// using Bluetooth Core Spec Vol 3, Part H, Section 2.2.2 `ah(k, r)`.
pub fn resolve_rpa(irk_le: &[u8; 16], addr: &[u8; 6]) -> bool {
    let irk = trouble_host::IdentityResolvingKey::new(u128::from_le_bytes(*irk_le));
    irk.resolve_address(&bt_hci::param::BdAddr::new(*addr))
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
    pub last_rssi: i8,
    pub weak_scans: u8,
    pub last_action_at: Option<Instant>,
}

impl KeylessEngine {
    pub const fn new() -> Self {
        Self {
            state: LockState::Locked,
            last_seen: None,
            last_rssi: -127,
            weak_scans: 0,
            last_action_at: None,
        }
    }

    /// Match an incoming advertisement address against stored IRKs (RPA) and static Passive Keys.
    pub fn match_device<'a>(
        addr: &[u8; 6],
        irks: &'a [IrkDevice; MAX_IRK_DEVICES],
        passive_keys: &'a [PassiveKey; MAX_PASSIVE_KEYS],
    ) -> Option<&'a str> {
        for dev in irks.iter() {
            if dev.active && (dev.identity_addr == *addr || resolve_rpa(&dev.irk, addr)) {
                return Some(dev.name_str());
            }
        }
        for pk in passive_keys.iter() {
            if pk.active && pk.mac == *addr {
                return Some(
                    core::str::from_utf8(&pk.name[..pk.name_len as usize]).unwrap_or("KeyFob"),
                );
            }
        }
        None
    }

    /// Feed a matched authorized device advertisement with its RSSI into the PKE state machine.
    pub fn on_authorized_seen(&mut self, rssi: i8, settings: &SystemSettings) -> RelayAction {
        let now = Instant::now();
        self.last_seen = Some(now);
        self.last_rssi = rssi;

        // 2-second cooldown prevents relay chatter
        if let Some(prev) = self.last_action_at {
            if now.duration_since(prev) < Duration::from_secs(2) {
                return RelayAction::None;
            }
        }

        if rssi >= settings.unlock_rssi {
            self.weak_scans = 0;
            if self.state == LockState::Locked {
                self.state = LockState::Unlocked;
                self.last_action_at = Some(now);
                return RelayAction::Unlock;
            }
        } else if rssi < settings.lock_rssi {
            self.weak_scans = self.weak_scans.saturating_add(1);
        }

        RelayAction::None
    }

    /// Periodic 250 ms housekeeping tick to evaluate away-timeout & weak-RSSI auto-lock hysteresis.
    pub fn tick(&mut self, settings: &SystemSettings) -> RelayAction {
        if !settings.auto_lock_enabled || self.state != LockState::Unlocked {
            return RelayAction::None;
        }

        let now = Instant::now();
        if let Some(prev) = self.last_action_at {
            if now.duration_since(prev) < Duration::from_secs(2) {
                return RelayAction::None;
            }
        }

        let away_timed_out = match self.last_seen {
            Some(seen) => {
                now.duration_since(seen) >= Duration::from_secs(settings.lock_delay_sec as u64)
            }
            None => false,
        };

        let weak_exceeded = self.weak_scans >= settings.weak_scan_limit && away_timed_out;

        if away_timed_out || weak_exceeded {
            self.state = LockState::Locked;
            self.weak_scans = 0;
            self.last_action_at = Some(now);
            return RelayAction::Lock;
        }

        RelayAction::None
    }
}
