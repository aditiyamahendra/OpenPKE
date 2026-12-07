#![no_std]
#![no_main]

include!(concat!(env!("OUT_DIR"), "/version_marker.rs"));
pub mod keyless;
pub mod ota_pubkey;
pub mod storage;
pub mod wifi_portal;

use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, Ordering};
static PAIRING_ACTIVE: AtomicBool = AtomicBool::new(false);
static FAST_SCAN_ACTIVE: AtomicBool = AtomicBool::new(true);

struct RelayHardware {
    alarm: OneShotTimer<'static, esp_hal::Blocking>,
    lock_relay: Output<'static>,
    unlock_relay: Output<'static>,
    status_led: Output<'static>,
}

static RELAY_HW: BlockingMutex<CriticalSectionRawMutex, RefCell<Option<RelayHardware>>> =
    BlockingMutex::new(RefCell::new(None));
static RELAY_PULSE_DONE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

#[handler]
fn relay_pulse_isr() {
    RELAY_HW.lock(|cell| {
        if let Some(hw) = cell.borrow_mut().as_mut() {
            hw.alarm.clear_interrupt();
            hw.lock_relay.set_high();
            hw.unlock_relay.set_high();
            hw.status_led.set_high();
        }
    });
    RELAY_PULSE_DONE.signal(());
}
use embassy_executor::Spawner;
use embassy_futures::join::join4;
use embassy_sync::blocking_mutex::raw::{CriticalSectionRawMutex, NoopRawMutex};
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::interrupt::software::SoftwareInterruptControl;
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::handler;
use esp_hal::system::software_reset;
use esp_hal::timer::systimer::SystemTimer;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_hal::timer::OneShotTimer;
use esp_radio::ble::controller::BleConnector;
use esp_storage::FlashStorage;
use keyless::{KeylessEngine, RelayAction};
use log::{info, warn};
use rand_core::RngCore;
use static_cell::StaticCell;
use storage::{
    IrkDevice, OpenPkeStore, PassiveKey, SystemSettings, MAX_IRK_DEVICES, MAX_PASSIVE_KEYS,
};
use trouble_host::prelude::*;

static RADIO_INIT_CELL: StaticCell<esp_radio::Controller<'static>> = StaticCell::new();
static TRNG_SRC_CELL: StaticCell<TrngSource<'static>> = StaticCell::new();
static CACHE_CELL: StaticCell<BlockingMutex<NoopRawMutex, RefCell<PkeRuntimeCache>>> =
    StaticCell::new();
pub(crate) static HOST_RES_CELL: StaticCell<
    HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX>,
> = StaticCell::new();

#[embassy_executor::task]
async fn portal_task(
    radio_init: &'static esp_radio::Controller<'static>,
    wifi: esp_hal::peripherals::WIFI<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    trng: Trng,
    store: OpenPkeStore<'static>,
    mut lock_relay: Output<'static>,
    mut unlock_relay: Output<'static>,
    mut status_led: Output<'static>,
    mode_btn: Input<'static>,
    mut wdt: esp_hal::timer::timg::Wdt<esp_hal::peripherals::TIMG1<'static>>,
) {
    let store_mutex: Mutex<NoopRawMutex, OpenPkeStore<'_>> = Mutex::new(store);
    wifi_portal::run_wifi_portal(
        radio_init,
        wifi,
        bt,
        trng,
        &store_mutex,
        &mut lock_relay,
        &mut unlock_relay,
        &mut status_led,
        &mode_btn,
        &mut wdt,
    )
    .await;
}

esp_bootloader_esp_idf::esp_app_desc!();

#[unsafe(link_section = ".uninit")]
static mut RTC_BOOT_CMD: u32 = 0;

pub fn set_next_boot_cmd(cmd: u8) {
    unsafe {
        RTC_BOOT_CMD = 0x4F50_4B00 | (cmd as u32);
    }
}

pub fn peek_boot_cmd() -> u8 {
    unsafe {
        let val = RTC_BOOT_CMD;
        if (val & 0xFFFF_FF00) == 0x4F50_4B00 {
            (val & 0xFF) as u8
        } else {
            0
        }
    }
}

pub fn take_boot_cmd() -> u8 {
    unsafe {
        let val = RTC_BOOT_CMD;
        RTC_BOOT_CMD = 0;
        if (val & 0xFFFF_FF00) == 0x4F50_4B00 {
            (val & 0xFF) as u8
        } else {
            0
        }
    }
}



#[unsafe(no_mangle)]
extern "C" fn __esp_radio_misc_nvs_init() -> i32 {
    0
}

#[unsafe(no_mangle)]
extern "C" fn __esp_radio_misc_nvs_deinit() {}

const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 2;

#[gatt_server]
struct OpenPkeGattServer {
    _heart_rate: HeartRateService,
}

#[gatt_service(uuid = service::HEART_RATE)]
struct HeartRateService {
    #[characteristic(uuid = characteristic::HEART_RATE_MEASUREMENT, read, notify)]
    measurement: [u8; 2],
}

/// Fast synchronous snapshot of stored keys & thresholds for zero-overhead `on_adv_reports`
struct PkeRuntimeCache {
    irks: [IrkDevice; MAX_IRK_DEVICES],
    passive_keys: [PassiveKey; MAX_PASSIVE_KEYS],
    settings: SystemSettings,
    engine: KeylessEngine,
}

struct PkeScanHandler<'a> {
    cache: &'a BlockingMutex<NoopRawMutex, RefCell<PkeRuntimeCache>>,
    relay_signal: &'a Signal<NoopRawMutex, RelayAction>,
}

impl EventHandler for PkeScanHandler<'_> {
    fn on_adv_reports(&self, mut reports: bt_hci::param::LeAdvReportsIter) {
        self.cache.lock(|cell| {
            let mut rt = cell.borrow_mut();
            while let Some(Ok(report)) = reports.next() {
            let Ok(addr): Result<[u8; 6], _> = report.addr.raw().try_into() else { continue; };
            let rssi = report.rssi;
            let PkeRuntimeCache {
                irks,
                passive_keys,
                settings,
                engine,
            } = &mut *rt;

            #[cfg(feature = "ble-pcap")]
            {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let mut hex_buf = [0u8; 62];
                let dlen = report.data.len().min(31);
                for (i, &b) in report.data[..dlen].iter().enumerate() {
                    hex_buf[i * 2] = HEX[(b >> 4) as usize];
                    hex_buf[i * 2 + 1] = HEX[(b & 0x0F) as usize];
                }
                let adv_hex = core::str::from_utf8(&hex_buf[..dlen * 2]).unwrap_or("");
                let addr_type: u8 =
                    if report.addr_kind == bt_hci::param::AddrKind::PUBLIC { 0 } else { 1 };
                esp_println::println!(
                    "BLE_HCI|{}|{}|{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}|{}|{}",
                    Instant::now().as_millis(),
                    addr_type,
                    addr[0], addr[1], addr[2], addr[3], addr[4], addr[5],
                    rssi,
                    adv_hex
                );
            }

            if let Some((dev_name, is_passive)) =
                engine.match_device_cached(&addr, irks, passive_keys)
            {
                let act = engine.on_authorized_seen(rssi, is_passive, settings);
                FAST_SCAN_ACTIVE.store(engine.wants_fast_scan(), Ordering::Relaxed);
                if act != RelayAction::None {
                    let kind = if is_passive { "passive" } else { "irk" };
                    info!("MATCH -> {:?} | rssi:{} dBm | {} ({})", act, rssi, dev_name, kind);
                    self.relay_signal.signal(act);
                }
            }
            }
        });
    }
}

#[esp_rtos::main]
async fn main(_spawner: Spawner) {
    esp_println::logger::init_logger_from_env();

    // Boot in 80 MHz power-saving mode for BLE PKE; use 160 MHz when entering Wi-Fi Dashboard Mode
    let boot_clk = if peek_boot_cmd() == 1 {
        CpuClock::_160MHz
    } else {
        CpuClock::_80MHz
    };
    let config = esp_hal::Config::default().with_cpu_clock(boot_clk);
    let peripherals = esp_hal::init(config);

    // 112 KB heap for esp-radio controller blobs (+24 KB DRAM freed for main stack)
    esp_alloc::heap_allocator!(size: 112 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int = SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    // Hardware Watchdog on TIMG1 (10-second timeout)
    let timg1 = TimerGroup::new(peripherals.TIMG1);
    let mut wdt = timg1.wdt;
    wdt.set_timeout(MwdtStage::Stage0, esp_hal::time::Duration::from_secs(10));
    wdt.enable();

    // Hardware SYSTIMER Alarm0 for deterministic 400ms relay coil cutoff ISR
    let systimer = SystemTimer::new(peripherals.SYSTIMER);
    let mut relay_alarm = OneShotTimer::new(systimer.alarm0);
    relay_alarm.set_interrupt_handler(relay_pulse_isr);
    relay_alarm.listen();

    // Hardware pins (ESP32-C3 SuperMini)
    let lock_relay = Output::new(peripherals.GPIO4, Level::High, OutputConfig::default());
    let unlock_relay = Output::new(peripherals.GPIO5, Level::High, OutputConfig::default());
    let status_led = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
    let mode_btn = Input::new(peripherals.GPIO9, InputConfig::default().with_pull(Pull::Up));

    info!(
        "OpenPKE v{} booting (Milestone 3: Keyless PKE Engine + Watchdog)",
        env!("CARGO_PKG_VERSION")
    );
    let _ = OPENPKE_VER_MARKER;
    let _ = ota_pubkey::OTA_PUBKEY[0];

    let mut store = OpenPkeStore::new(FlashStorage::new(peripherals.FLASH));
    store.load_all().await;

    // C7: 3-boot OTA rollback guard
    if store.flags.ota_pend {
        store.flags.bt_try = store.flags.bt_try.saturating_add(1);
        if store.flags.bt_try > 3 {
            warn!("OTA trial failed {} boots -> rolling back to previous slot!", store.flags.bt_try);
            let _ = wifi_portal::rollback_ota_slot();
            store.flags.ota_pend = false;
            store.flags.bt_try = 0;
            store.save_flags().await;
            software_reset();
        } else {
            info!("OTA trial boot {}/3 (will confirm after 60s uptime)", store.flags.bt_try);
            store.save_flags().await;
        }
    }

    let _trng_source = TRNG_SRC_CELL.init(TrngSource::new(peripherals.RNG, peripherals.ADC1));
    let mut trng = Trng::try_new().expect("Failed to initialize TRNG");
    let radio_init = RADIO_INIT_CELL.init(
        esp_radio::init().expect("Failed to initialize esp-radio"),
    );

    let boot_cmd = take_boot_cmd();
    if store.flags.wifi_mode {
        store.flags.wifi_mode = false;
        store.save_flags().await;
    }

    if boot_cmd == 1 {
        _spawner.must_spawn(portal_task(
            radio_init,
            peripherals.WIFI,
            peripherals.BT,
            trng,
            store,
            lock_relay,
            unlock_relay,
            status_led,
            mode_btn,
            wdt,
        ));
        return;
    }

    // Open pairing window on boot if requested via dashboard OR if zero keys are stored yet
    let mut initial_pair_window =
        boot_cmd == 2 || store.flags.pair_req || store.total_active_keys() == 0;
    if store.flags.pair_req {
        store.flags.pair_req = false;
        store.save_flags().await;
    }

    let runtime_cache: &'static BlockingMutex<NoopRawMutex, RefCell<PkeRuntimeCache>> =
        CACHE_CELL.init(BlockingMutex::new(RefCell::new(PkeRuntimeCache {
            irks: store.irks,
            passive_keys: store.passive_keys,
            settings: store.settings,
            engine: KeylessEngine::new(),
        })));

    let store_mutex: Mutex<NoopRawMutex, OpenPkeStore<'_>> = Mutex::new(store);
    let relay_signal: Signal<NoopRawMutex, RelayAction> = Signal::new();
    let pair_signal: Signal<NoopRawMutex, ()> = Signal::new();

    if initial_pair_window {
        pair_signal.signal(());
    }

    let connector = BleConnector::new(radio_init, peripherals.BT, Default::default())
        .expect("Failed to initialize BLE connector");
    let controller: ExternalController<_, 20> = ExternalController::new(connector);

    let mut bd_addr_bytes = [0u8; 6];
    trng.fill_bytes(&mut bd_addr_bytes);
    bd_addr_bytes[5] |= 0xC0;
    let address = Address::random(bd_addr_bytes);

    let resources = HOST_RES_CELL.init(HostResources::new());
    let stack = trouble_host::new(controller, resources)
        .set_random_address(address)
        .set_random_generator_seed(&mut trng)
        .set_io_capabilities(IoCapabilities::NoInputNoOutput);

    let Host {
        mut peripheral,
        central,
        mut runner,
        ..
    } = stack.build();

    let server = OpenPkeGattServer::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: "OpenPKE-Keyless",
        appearance: &appearance::heart_rate_sensor::GENERIC_HEART_RATE_SENSOR,
    }))
    .expect("Failed to build GATT server");

    let scan_handler = PkeScanHandler {
        cache: &runtime_cache,
        relay_signal: &relay_signal,
    };

    // Task 1: BLE Host Runner + Adaptive Fast/Eco Passive Scan
    let mut scanner = Scanner::new(central);
    let ble_runner = async {
        let mut fast_cfg = ScanConfig::default();
        fast_cfg.active = false;
        fast_cfg.interval = Duration::from_millis(100);
        fast_cfg.window = Duration::from_millis(95);

        let mut eco_cfg = ScanConfig::default();
        eco_cfg.active = false;
        eco_cfg.interval = Duration::from_millis(500);
        eco_cfg.window = Duration::from_millis(120);

        info!("PKE Observer active — scanning for authorized IRK phones & fobs...");
        let scan_refresher = async {
            loop {
                if PAIRING_ACTIVE.load(Ordering::Relaxed) {
                    Timer::after(Duration::from_millis(100)).await;
                    continue;
                }
                let want_fast = FAST_SCAN_ACTIVE.load(Ordering::Relaxed);
                let cfg = if want_fast { &fast_cfg } else { &eco_cfg };
                {
                    let Ok(_session) = scanner.scan(cfg).await else {
                        Timer::after(Duration::from_millis(100)).await;
                        continue;
                    };
                    let started = Instant::now();
                    while Instant::now().duration_since(started) < Duration::from_millis(1500) {
                        Timer::after(Duration::from_millis(100)).await;
                        if PAIRING_ACTIVE.load(Ordering::Relaxed) {
                            break;
                        }
                        if FAST_SCAN_ACTIVE.load(Ordering::Relaxed) != want_fast {
                            break;
                        }
                    }
                }
                if PAIRING_ACTIVE.load(Ordering::Relaxed) {
                    Timer::after(Duration::from_millis(50)).await;
                }
            }
        };
        let host_loop = async {
            loop {
                if let Err(e) = runner.run_with_handler(&scan_handler).await {
                    warn!("BLE runner error: {:?}", e);
                }
            }
        };
        embassy_futures::join::join(scan_refresher, host_loop).await;
    };

    RELAY_HW.lock(|cell| {
        *cell.borrow_mut() = Some(RelayHardware {
            alarm: relay_alarm,
            lock_relay,
            unlock_relay,
            status_led,
        });
    });

    // Task 2: Hardware-Timed Relay Pulse Actuator (SYSTIMER 400ms ISR cutoff + 150ms dead-time)
    let relay_task = async {
        loop {
            let action = relay_signal.wait().await;
            match action {
                RelayAction::Unlock => {
                    info!("ACTION >>> UNLOCK (GPIO 5 LOW 400ms HW-ISR)");
                    RELAY_PULSE_DONE.reset();
                    RELAY_HW.lock(|cell| {
                        if let Some(hw) = cell.borrow_mut().as_mut() {
                            hw.lock_relay.set_high();
                            hw.unlock_relay.set_low();
                            hw.status_led.set_low();
                            let _ = hw.alarm.schedule(esp_hal::time::Duration::from_millis(400));
                        }
                    });
                    if matches!(
                        embassy_futures::select::select(
                            RELAY_PULSE_DONE.wait(),
                            Timer::after(Duration::from_millis(450)),
                        )
                        .await,
                        embassy_futures::select::Either::Second(_)
                    ) {
                        warn!("SYSTIMER ISR timeout fallback -> forcing relays HIGH");
                        RELAY_HW.lock(|cell| {
                            if let Some(hw) = cell.borrow_mut().as_mut() {
                                let _ = hw.alarm.stop();
                                hw.alarm.clear_interrupt();
                                hw.lock_relay.set_high();
                                hw.unlock_relay.set_high();
                                hw.status_led.set_high();
                            }
                        });
                    }
                    Timer::after(Duration::from_millis(150)).await;
                }
                RelayAction::Lock => {
                    info!("ACTION >>> LOCK (GPIO 4 LOW 400ms HW-ISR)");
                    RELAY_PULSE_DONE.reset();
                    RELAY_HW.lock(|cell| {
                        if let Some(hw) = cell.borrow_mut().as_mut() {
                            hw.unlock_relay.set_high();
                            hw.lock_relay.set_low();
                            hw.status_led.set_low();
                            let _ = hw.alarm.schedule(esp_hal::time::Duration::from_millis(400));
                        }
                    });
                    if matches!(
                        embassy_futures::select::select(
                            RELAY_PULSE_DONE.wait(),
                            Timer::after(Duration::from_millis(450)),
                        )
                        .await,
                        embassy_futures::select::Either::Second(_)
                    ) {
                        warn!("SYSTIMER ISR timeout fallback -> forcing relays HIGH");
                        RELAY_HW.lock(|cell| {
                            if let Some(hw) = cell.borrow_mut().as_mut() {
                                let _ = hw.alarm.stop();
                                hw.alarm.clear_interrupt();
                                hw.lock_relay.set_high();
                                hw.unlock_relay.set_high();
                                hw.status_led.set_high();
                            }
                        });
                    }
                    Timer::after(Duration::from_millis(150)).await;
                }
                RelayAction::None => {}
            }
        }
    };

    // Task 3: On-Demand 30-Second BLE Pairing Window
    let pairing_task = async {
        let mut adv_data = [0u8; 31];
        let adv_len = AdStructure::encode_slice(
            &[
                AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
                AdStructure::ServiceUuids16(&[[0x0D, 0x18]]),
                AdStructure::Unknown {
                    ty: 0x19,
                    data: &[0x40, 0x03],
                },
            ],
            &mut adv_data,
        )
        .expect("Failed to encode ADV data");

        let mut scan_data = [0u8; 31];
        let scan_len = AdStructure::encode_slice(
            &[AdStructure::CompleteLocalName(b"OpenPKE Tracker")],
            &mut scan_data,
        )
        .expect("Failed to encode SCAN_RSP data");

        let mut adv_params = AdvertisementParameters::default();
        adv_params.interval_min = Duration::from_millis(40);
        adv_params.interval_max = Duration::from_millis(60);

        loop {
            if initial_pair_window {
                initial_pair_window = false;
            } else {
                pair_signal.wait().await;
            }
            PAIRING_ACTIVE.store(true, Ordering::Relaxed);
            Timer::after(Duration::from_millis(250)).await;

            let is_virgin_unit = store_mutex.lock().await.total_active_keys() == 0;
            if is_virgin_unit {
                info!("No keys stored — Pairing window OPEN until first device pairs...");
            } else {
                info!("Pairing window OPEN for 30s — tap 'OpenPKE Tracker' in iOS Bluetooth...");
            }

            let adv_and_accept = async {
                let advertiser = peripheral
                    .advertise(
                        &adv_params,
                        Advertisement::ConnectableScannableUndirected {
                            adv_data: &adv_data[..adv_len],
                            scan_data: &scan_data[..scan_len],
                        },
                    )
                    .await
                    .ok()?;
                advertiser.accept().await.ok()
            };

            let accepted = if is_virgin_unit {
                adv_and_accept.await
            } else {
                match embassy_futures::select::select(
                    adv_and_accept,
                    Timer::after(Duration::from_secs(30)),
                )
                .await
                {
                    embassy_futures::select::Either::First(Some(raw_conn)) => Some(raw_conn),
                    _ => {
                        info!("Pairing window closed (30s timeout).");
                        None
                    }
                }
            };

            if let Some(raw_conn) = accepted {
                if let Ok(conn) = raw_conn.with_attribute_server(&server) {
                    info!("Central connected! Requesting Just Works bonding (15s timeout)...");
                    let _ = conn.raw().set_bondable(true);
                    let _ = conn.raw().request_security();
                    let conn_deadline = Instant::now() + Duration::from_secs(15);

                    loop {
                        let now = Instant::now();
                        if now >= conn_deadline {
                            warn!("Pairing connection timed out after 15s.");
                            break;
                        }
                        match embassy_futures::select::select(
                            conn.next(),
                            Timer::after(conn_deadline - now),
                        )
                        .await
                        {
                            embassy_futures::select::Either::Second(_) => {
                                warn!("Pairing connection timed out after 15s.");
                                break;
                            }
                            embassy_futures::select::Either::First(GattConnectionEvent::Disconnected { reason }) => {
                                warn!("Pairing connection closed: {:?}", reason);
                                break;
                            }
                            embassy_futures::select::Either::First(GattConnectionEvent::PairingComplete { security_level, bond }) => {
                                info!("SMP pairing complete (security: {:?}, bonded: {})", security_level, bond.is_some());
                                if let Some(bond_info) = bond {
                                    if let Some(irk) = bond_info.identity.irk {
                                        let irk_bytes = irk.0.to_le_bytes();
                                        let mut dev = IrkDevice::empty();
                                        dev.active = true;
                                        dev.irk = irk_bytes;
                                        dev.identity_addr.copy_from_slice(
                                            bond_info.identity.bd_addr.raw(),
                                        );
                                        dev.addr_type = if bond_info.identity.bd_addr.raw()[5] >= 0xC0 { 1 } else { 0 };
                                        dev.set_name("iPhone");
                                        let mut st = store_mutex.lock().await;
                                        if let Some(slot) = st.upsert_irk(dev).await {
                                            runtime_cache.lock(|cell| {
                                                cell.borrow_mut().irks = st.irks;
                                            });
                                            info!("Saved IRK to flash slot {}!", slot);
                                        }
                                    } else {
                                        warn!("Bonded device provided no IRK (identity: {:?})", bond_info.identity.bd_addr);
                                    }
                                    let _ = stack.remove_bond_information(bond_info.identity);
                                    PAIRING_ACTIVE.store(false, Ordering::Relaxed);
                                    runtime_cache.lock(|cell| {
                                        cell.borrow_mut().engine.last_activity = Instant::now();
                                    });
                                    FAST_SCAN_ACTIVE.store(true, Ordering::Relaxed);
                                    info!("Pairing complete — proximity scan active immediately");
                                    break;
                                }
                            }
                            embassy_futures::select::Either::First(GattConnectionEvent::Gatt { event }) => {
                                if let Ok(reply) = event.accept() {
                                    reply.send().await;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            PAIRING_ACTIVE.store(false, Ordering::Relaxed);
            runtime_cache.lock(|cell| {
                cell.borrow_mut().engine.last_activity = Instant::now();
            });
            FAST_SCAN_ACTIVE.store(true, Ordering::Relaxed);
        }
    };

    // Task 4: Housekeeping (1s Auto-Lock Evaluation, GPIO 9 Button, OTA Confirm, Watchdog)
    let housekeeping_task = async {
        let mut press_start: Option<Instant> = None;
        let mut last_tick = Instant::now();
        let boot_at = Instant::now();
        let mut ota_confirm_pending = store_mutex.lock().await.flags.ota_pend;
        loop {
            Timer::after(Duration::from_millis(50)).await;
            wdt.feed();

            if ota_confirm_pending && Instant::now().duration_since(boot_at) >= Duration::from_secs(60) {
                ota_confirm_pending = false;
                let mut st = store_mutex.lock().await;
                st.flags.ota_pend = false;
                st.flags.bt_try = 0;
                st.save_flags().await;
                info!("OTA firmware confirmed stable after 60s");
            }

            // Check GPIO 9 button (active LOW): hold 1s to enter Wi-Fi Dashboard Mode (matches C++)
            if mode_btn.is_low() {
                let start = *press_start.get_or_insert_with(Instant::now);
                if Instant::now().duration_since(start) >= Duration::from_secs(1) {
                    info!("GPIO 9 held 1s -> Switching to Wi-Fi Dashboard Mode & rebooting...");
                    set_next_boot_cmd(1);
                    software_reset();
                }
            } else {
                press_start = None;
            }

            // 1-second proximity & auto-lock hysteresis evaluation (matches C++ 1s scan loop)
            if Instant::now().duration_since(last_tick) >= Duration::from_secs(1) {
                last_tick = Instant::now();
                if !PAIRING_ACTIVE.load(Ordering::Relaxed) {
                    let lock_act = runtime_cache.lock(|cell| {
                        let mut rt = cell.borrow_mut();
                        let PkeRuntimeCache {
                            settings, engine, ..
                        } = &mut *rt;
                        let act = engine.tick(settings);
                        FAST_SCAN_ACTIVE.store(engine.wants_fast_scan(), Ordering::Relaxed);
                        act
                    });
                    if lock_act != RelayAction::None {
                        relay_signal.signal(lock_act);
                    }
                }
            }
        }
    };

    join4(ble_runner, relay_task, pairing_task, housekeeping_task).await;
}
