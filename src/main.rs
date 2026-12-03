#![no_std]
#![no_main]

include!(concat!(env!("OUT_DIR"), "/version_marker.rs"));
pub mod keyless;
pub mod ota_pubkey;
pub mod storage;
pub mod wifi_portal;

use core::cell::RefCell;
use embassy_executor::Spawner;
use embassy_futures::join::join4;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use esp_alloc as _;
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::interrupt::software::SoftwareInterruptControl;
use esp_hal::rng::{Trng, TrngSource};
use esp_hal::system::software_reset;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_radio::ble::controller::BleConnector;
use esp_storage::FlashStorage;
use keyless::{KeylessEngine, RelayAction};
use log::{info, warn};
use rand_core::RngCore;
use storage::{
    IrkDevice, OpenPkeStore, PassiveKey, SystemSettings, MAX_IRK_DEVICES, MAX_PASSIVE_KEYS,
};
use trouble_host::prelude::*;

esp_bootloader_esp_idf::esp_app_desc!();

#[unsafe(link_section = ".uninit")]
static mut RTC_BOOT_CMD: u32 = 0;

pub fn set_next_boot_cmd(cmd: u8) {
    unsafe {
        RTC_BOOT_CMD = 0x4F50_4B00 | (cmd as u32);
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
    cache: &'a RefCell<PkeRuntimeCache>,
    relay_signal: &'a Signal<NoopRawMutex, RelayAction>,
}

impl EventHandler for PkeScanHandler<'_> {
    fn on_adv_reports(&self, mut reports: bt_hci::param::LeAdvReportsIter) {
        let mut rt = self.cache.borrow_mut();
        while let Some(Ok(report)) = reports.next() {
            let Ok(addr): Result<[u8; 6], _> = report.addr.raw().try_into() else { continue; };
            let rssi = report.rssi;
            let PkeRuntimeCache {
                irks,
                passive_keys,
                settings,
                engine,
            } = &mut *rt;

            if let Some(dev_name) = KeylessEngine::match_device(&addr, irks, passive_keys) {
                let act = engine.on_authorized_seen(rssi, settings);
                if act != RelayAction::None {
                    info!("Matched '{}' (RSSI {} dBm) -> {:?}", dev_name, rssi, act);
                    self.relay_signal.signal(act);
                }
            }
        }
    }
}

#[esp_rtos::main]
async fn main(_spawner: Spawner) {
    esp_println::logger::init_logger(log::LevelFilter::Info);

    // Boot in 80 MHz power-saving mode for BLE keyless operation
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::_160MHz);
    let peripherals = esp_hal::init(config);

    // 72 KB heap reserved for esp-radio controller blobs
    esp_alloc::heap_allocator!(size: 96 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int = SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    // Hardware Watchdog on TIMG1 (10-second timeout)
    let timg1 = TimerGroup::new(peripherals.TIMG1);
    let mut wdt = timg1.wdt;
    wdt.set_timeout(MwdtStage::Stage0, esp_hal::time::Duration::from_secs(10));
    wdt.enable();

    // Hardware pins (ESP32-C3 SuperMini)
    let mut lock_relay = Output::new(peripherals.GPIO4, Level::High, OutputConfig::default());
    let mut unlock_relay = Output::new(peripherals.GPIO5, Level::High, OutputConfig::default());
    let mut status_led = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
    let mode_btn = Input::new(peripherals.GPIO9, InputConfig::default().with_pull(Pull::Up));

    info!(
        "OpenPKE v{} booting (Milestone 3: Keyless PKE Engine + Watchdog)",
        env!("CARGO_PKG_VERSION")
    );
    let _ = OPENPKE_VER_MARKER;
    let _ = ota_pubkey::OTA_PUBKEY[0];

    let mut store = OpenPkeStore::new(FlashStorage::new(peripherals.FLASH));
    store.load_all().await;

    let _trng_source = TrngSource::new(peripherals.RNG, peripherals.ADC1);
    let mut trng = Trng::try_new().expect("Failed to initialize TRNG");
    let radio_init = esp_radio::init().expect("Failed to initialize esp-radio");

    let boot_cmd = take_boot_cmd();
    if store.flags.wifi_mode {
        store.flags.wifi_mode = false;
        store.save_flags().await;
    }

    if boot_cmd == 1 {
        let store_mutex: Mutex<NoopRawMutex, OpenPkeStore<'_>> = Mutex::new(store);
        wifi_portal::run_wifi_portal(
            &radio_init,
            peripherals.WIFI,
            peripherals.BT,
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

    // Open a 30s pairing window on boot ONLY when requested via the web dashboard
    let mut initial_pair_window = boot_cmd == 2 || store.flags.pair_req;
    if store.flags.pair_req {
        store.flags.pair_req = false;
        store.save_flags().await;
    }

    let runtime_cache = RefCell::new(PkeRuntimeCache {
        irks: store.irks,
        passive_keys: store.passive_keys,
        settings: store.settings,
        engine: KeylessEngine::new(),
    });

    let store_mutex: Mutex<NoopRawMutex, OpenPkeStore<'_>> = Mutex::new(store);
    let relay_signal: Signal<NoopRawMutex, RelayAction> = Signal::new();
    let pair_signal: Signal<NoopRawMutex, ()> = Signal::new();

    if initial_pair_window {
        pair_signal.signal(());
    }


    let connector = BleConnector::new(&radio_init, peripherals.BT, Default::default())
        .expect("Failed to initialize BLE connector");
    let controller: ExternalController<_, 20> = ExternalController::new(connector);

    let mut bd_addr_bytes = [0u8; 6];
    trng.fill_bytes(&mut bd_addr_bytes);
    bd_addr_bytes[5] |= 0xC0;
    let address = Address::random(bd_addr_bytes);

    let mut resources: HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let stack = trouble_host::new(controller, &mut resources)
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

    // Task 1: BLE Host Runner + Passive Scan Enable
    let mut scanner = Scanner::new(central);
    let ble_runner = async {
        let mut scan_config = ScanConfig::default();
        scan_config.active = false;
        scan_config.interval = Duration::from_millis(120);
        scan_config.window = Duration::from_millis(80);

        info!("PKE Observer active — scanning for authorized IRK phones & fobs...");
        let scan_refresher = async {
            loop {
                let _session = scanner.scan(&scan_config).await;
                Timer::after(Duration::from_secs(2)).await;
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

    // Task 2: Relay Pulse Actuator (400ms active-LOW pulses on GPIO 4 / GPIO 5)
    let relay_task = async {
        loop {
            let action = relay_signal.wait().await;
            match action {
                RelayAction::Unlock => {
                    info!("ACTION >>> UNLOCK (GPIO 5 LOW 400ms)");
                    unlock_relay.set_low();
                    status_led.set_low();
                    Timer::after(Duration::from_millis(400)).await;
                    unlock_relay.set_high();
                    status_led.set_high();
                }
                RelayAction::Lock => {
                    info!("ACTION >>> LOCK (GPIO 4 LOW 400ms)");
                    lock_relay.set_low();
                    status_led.set_low();
                    Timer::after(Duration::from_millis(400)).await;
                    lock_relay.set_high();
                    status_led.set_high();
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
            &[AdStructure::CompleteLocalName(b"OpenPKE-Keyless")],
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
            info!("Pairing window OPEN for 30s — tap 'OpenPKE-Keyless' in iOS Bluetooth...");

            let adv_fut = peripheral.advertise(
                &adv_params,
                Advertisement::ConnectableScannableUndirected {
                    adv_data: &adv_data[..adv_len],
                    scan_data: &scan_data[..scan_len],
                },
            );

            match embassy_futures::select::select(adv_fut, Timer::after(Duration::from_secs(30)))
                .await
            {
                embassy_futures::select::Either::First(Ok(advertiser)) => {
                    if let Ok(raw_conn) = advertiser.accept().await {
                        if let Ok(conn) = raw_conn.with_attribute_server(&server) {
                            info!("Central connected! Requesting Just Works bonding...");
                            let _ = conn.raw().set_bondable(true);
                            let _ = conn.raw().request_security();

                            loop {
                                match conn.next().await {
                                    GattConnectionEvent::Disconnected { .. } => break,
                                    GattConnectionEvent::PairingComplete { bond, .. } => {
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
                                                    runtime_cache.borrow_mut().irks = st.irks;
                                                    info!("Saved IRK to flash slot {}!", slot);
                                                }
                                            }
                                            let _ = stack.remove_bond_information(bond_info.identity);
                                        }
                                    }
                                    GattConnectionEvent::Gatt { event } => {
                                        if let Ok(reply) = event.accept() {
                                            reply.send().await;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                _ => {
                    info!("Pairing window closed (30s timeout).");
                }
            }
        }
    };

    // Task 4: Housekeeping (Auto-Lock Hysteresis, GPIO 9 Button, Watchdog Feed)
    let housekeeping_task = async {
        let mut press_start: Option<Instant> = None;
        loop {
            Timer::after(Duration::from_millis(50)).await;
            wdt.feed();

            // Check GPIO 9 button (active LOW): hold 3s to enter Wi-Fi Dashboard Mode
            if mode_btn.is_low() {
                let start = *press_start.get_or_insert_with(Instant::now);
                if Instant::now().duration_since(start) >= Duration::from_secs(3) {
                    info!("GPIO 9 held 3s -> Switching to Wi-Fi Dashboard Mode & rebooting...");
                    set_next_boot_cmd(1);
                    software_reset();
                }
            } else {
                press_start = None;
            }

            // Auto-lock hysteresis check
            let lock_act = {
                let mut rt = runtime_cache.borrow_mut();
                let PkeRuntimeCache {
                    settings, engine, ..
                } = &mut *rt;
                engine.tick(settings)
            };
            if lock_act != RelayAction::None {
                relay_signal.signal(lock_act);
            }
        }
    };

    join4(ble_runner, relay_task, pairing_task, housekeeping_task).await;
}
