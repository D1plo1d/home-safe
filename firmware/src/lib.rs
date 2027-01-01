//! Home Secure firmware.
//!
//! Everything a device *does* is in `hs-device`, which is tested on a host.
//! This crate is the hardware under it: memory, the radio, the network
//! stack, flash, the clock, a microphone and speaker, a button and an
//! output pin. Its job is to carry bytes and samples between those and the
//! device core, and to do what the core asks.
//!
//! It is a library so that a product can bring its own [`Product::machine`]
//! and web app: `src/main.rs` is the smallest one, a switch. A product's own
//! `main` starts the chip, takes the pins its machine needs, gives the rest to
//! [`run`] as [`Parts`], and has to call `esp_bootloader_esp_idf::esp_app_desc!`.
//!
//! **This firmware has been built but never run.** Nobody has flashed it to
//! a chip. Treat everything below the device core as a first draft against
//! the manufacturer's documentation.
#![no_std]

extern crate alloc;

#[cfg(feature = "esp32s31")]
pub mod aes;
#[cfg(feature = "bluetooth")]
mod bluetooth;
pub mod board;
#[cfg(feature = "sd-card")]
mod card;
mod clock;
#[cfg(feature = "links")]
pub mod links;
#[cfg(feature = "esp-now")]
mod near;
#[cfg(not(feature = "esp32p4"))]
mod network;
#[cfg(feature = "esp32p4")]
#[path = "cable.rs"]
pub mod network;
mod own_wifi;
mod resolve;
#[cfg(feature = "sensor-camera")]
pub mod sensor;
mod storage;
#[cfg(feature = "tailscale")]
mod tailnet;
#[cfg(feature = "usb-cable")]
mod usb_cable;
#[cfg(feature = "usb-camera")]
pub mod usb_camera;
#[cfg(feature = "webcam")]
mod webcam;
#[cfg(feature = "ethernet")]
pub mod wired;

#[cfg(all(feature = "ethernet", not(feature = "esp32s31")))]
compile_error!("of the chips with a radio, only the ESP32-S31 can have a network cable as well");

#[cfg(all(feature = "ethernet", not(feature = "psram")))]
compile_error!(
    "beside Wi-Fi, a cable's 37 kB leave too little RAM: it needs external RAM (feature `psram`)"
);

#[cfg(all(feature = "sensor-camera", not(feature = "esp32p4")))]
compile_error!("only the ESP32-P4 has a camera port and an encoder");

#[cfg(all(feature = "esp32p4", feature = "bluetooth"))]
compile_error!("the ESP32-P4 has no radio. Build with --no-default-features --features data");

#[cfg(all(feature = "usb-camera", not(feature = "esp32s31")))]
compile_error!("only the ESP32-S31 has a USB port that is quick enough for a camera");

#[cfg(all(feature = "usb-cable", not(feature = "esp32s31")))]
compile_error!("being a network adapter on USB is only set up for the ESP32-S31");

#[cfg(all(feature = "usb-cable", feature = "usb-camera"))]
compile_error!("there is one USB port: for a camera (`usb-camera`) or as an adapter (`usb-cable`)");

#[cfg(all(feature = "links", not(feature = "psram")))]
compile_error!("a machine's connections need external RAM (feature `psram`)");

#[cfg(all(feature = "programs", feature = "flash-4mb"))]
compile_error!(
    "programs need the 8 MB partition table (partitions/8mb.csv): the image does not fit a 1.5 MB slot"
);

#[cfg(all(feature = "bluetooth", feature = "flash-4mb"))]
compile_error!(
    "Bluetooth needs the 8 MB partition table (partitions/8mb.csv): the image does not fit a 1.5 MB slot. Build with --no-default-features"
);

#[cfg(all(feature = "sd-card", feature = "esp32"))]
compile_error!(
    "an SD card holds data for the device's fleet, and the classic ESP32 cannot be in one (README.md)"
);

#[cfg(all(feature = "data", feature = "esp32"))]
compile_error!(
    "data of a device's own is for its fleet, and the classic ESP32 cannot be in one (README.md)"
);

/// The release key this firmware trusts (see `build.rs`).
static RELEASE_KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/release-key.bin"));

use alloc::boxed::Box;
use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either4, select, select3, select4};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpAddress, IpEndpoint, StackResources};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::TrySendError;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant as Clock, Timer, with_timeout};
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{AnyPin, Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::i2s::master::{Channels, DataFormat, I2s, TdmConfig};
use esp_hal::peripherals::{ADC1, FLASH, RNG, TIMG0};
use esp_hal::rng::{Trng, TrngSource};
#[cfg(feature = "sd-card")]
use esp_hal::spi::master::Spi;
use esp_hal::time::Rate;
use esp_hal::timer::timg::TimerGroup;
use esp_hal::{dma_rx_stream_buffer, dma_tx_stream_buffer};
/// A product's name, as its releases say it.
pub use hs_device::Product as ProductName;
use hs_device::{
    AUDIO_RATE, Action, DEFAULT_PORT, Device, Firmware, Instant, Light, Machine, Onboarding,
    Showing, mdns,
};
use static_cell::StaticCell;

use network::Radio;
use storage::{Saved, Slot, Storage, product_slot};

/// The web app of a device that is no more than a switch.
pub static SWITCH_APP: &[u8] = include_bytes!("../../web/device-app/index.html");

/// How many sound samples to move at a time.
const SOUND_CHUNK: usize = 512;

/// Sockets the network stack has room for.
const SOCKETS: usize = 5 + TAILSCALES + MACHINES;
#[cfg(not(feature = "tailscale"))]
const TAILSCALES: usize = 0;
#[cfg(feature = "tailscale")]
const TAILSCALES: usize = 2;
/// Its connections, and one to find somebody by name.
#[cfg(feature = "links")]
const MACHINES: usize = links::LINKS + 1;
#[cfg(not(feature = "links"))]
const MACHINES: usize = 0;

/// How often to look for work when nothing has woken the loop.
const TICK: Duration = Duration::from_millis(20);
/// The same while somebody watches the machine's pictures, of which few go at once.
#[cfg(feature = "pictures")]
const WATCHED_TICK: Duration = Duration::from_millis(2);

/// How long to wait for room for a packet before something else has its turn.
const FULL: Duration = Duration::from_millis(5);

/// Where what a machine keeps goes: two copies of 192 kB, or of 64 kB or 16 kB where the partition
/// table has no room for more.
const KEPT_LARGE: [Slot; 2] = [product_slot(48, 48), product_slot(96, 48)];
const KEPT: [Slot; 2] = [product_slot(16, 16), product_slot(32, 16)];
const KEPT_SMALL: [Slot; 2] = [product_slot(0, 4), product_slot(4, 4)];

fn kept(storage: &mut Storage) -> [Slot; 2] {
    match storage.product_sectors() {
        144.. => KEPT_LARGE,
        48.. => KEPT,
        _ => KEPT_SMALL,
    }
}

/// How often it may be written, as flash wears.
const KEEP_EVERY: Duration = Duration::from_secs(5);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // Restarting is the only recovery a device without a console has.
    esp_hal::system::software_reset()
}

/// Random bytes from the chip's hardware generator.
fn entropy(dest: &mut [u8]) {
    Trng::try_new()
        .expect("a source of entropy: the chip's own at start-up, then the radio")
        .read(dest);
}

fn now() -> Instant {
    Instant::from_micros(Clock::now().as_micros())
}

/// How to start the chip: at full speed. The default is 80 MHz.
pub fn chip_config() -> esp_hal::Config {
    esp_hal::Config::default().with_cpu_clock(CpuClock::max())
}

/// Makes the device core, on the heap. It is 10 kB, and in a function of its
/// own so that only this call has it on the stack: left in `run`, the room
/// for it would lie under everything the device ever does, and the
/// cryptography needs most of the stack.
#[inline(never)]
fn new_device(saved: &Saved, app: &'static [u8]) -> Box<Device<core::net::SocketAddr>> {
    Box::new(Device::new(
        &saved.root,
        saved.state.as_deref(),
        app,
        entropy,
        board::MAX_CONNECTIONS,
    ))
}

/// Sets the status light's three pins.
fn show(pins: &mut [Output<'_>; 3], light: Light) {
    for (pin, on) in pins.iter_mut().zip(light.parts()) {
        pin.set_level(on.into());
    }
}

/// What a Tailscale connection's task has to say, for the device core.
#[cfg(feature = "tailscale")]
fn tailscale_news(
    device: &mut Device<core::net::SocketAddr>,
    links: &mut tailnet::Links,
    conn: hs_device::tailnet::TcpConn,
    generation: u32,
    news: tailnet::News,
) {
    if !links.current(conn, generation, &news) {
        return;
    }
    match news {
        tailnet::News::Connected => device.tcp_connected(now(), conn),
        tailnet::News::Data(bytes) => device.tcp_received(now(), conn, &bytes),
        tailnet::News::Closed => device.tcp_closed(now(), conn),
    }
}

/// Carries what the ways to set the device up have for the device core, and
/// back: packets over its own Wi-Fi, and Bluetooth. Called from the main
/// loop and while a network is being joined, which is when a phone is
/// waiting to hear how that goes.
fn tend_setup(device: &mut Device<core::net::SocketAddr>) {
    while let Ok((from, port, mut packet)) = own_wifi::IN.try_receive() {
        // A phone is on the device's own Wi-Fi. Its connection needs the
        // memory Bluetooth has.
        #[cfg(feature = "bluetooth")]
        bluetooth::OFFER.signal(false);
        device.handle_setup_udp(now(), from.into(), port, &mut packet);
    }
    #[cfg(feature = "bluetooth")]
    {
        if let Ok(value) = bluetooth::WRITTEN.try_receive() {
            bluetooth::VERDICT.signal(device.bluetooth_write(now(), &value));
        }
        while !bluetooth::NOTIFY.is_full()
            && let Some(value) = device.poll_bluetooth()
        {
            let _ = bluetooth::NOTIFY.try_send(value);
        }
    }
}

/// Rung by [`look_now`].
static SOONER: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Has the device ask its machine at once whether there is something to send, and not at the
/// next tick: for what others wait for by the millisecond, such as sound. May be called from
/// either core, and from an interrupt.
pub fn look_now() {
    SOONER.signal(());
}

/// Waits for something that did not come over a network: from a phone on the
/// device's own Wi-Fi, by radio from another device, or from the machine.
async fn direct() {
    #[cfg(feature = "esp-now")]
    let near = near::IN.ready_to_receive();
    #[cfg(not(feature = "esp-now"))]
    let near = core::future::pending::<()>();
    select3(own_wifi::IN.ready_to_receive(), near, SOONER.wait()).await;
}

/// The Wi-Fi network the device makes itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Own {
    None,
    /// To be set up over.
    Setup,
    /// To be reached over while the owner's network is gone.
    Backup,
}

/// Whether to look for the network on every channel now, which takes the radio
/// away from the devices near for seconds. Most often it comes back where it was,
/// so that is where it is listened for while there are some, three times out of
/// four. The same while the device has a Wi-Fi of its own, and never away from there
/// while a phone is connected to it. `listened` is how often in a row it was only
/// that.
#[cfg(feature = "esp-now")]
async fn worth_a_search(
    device: &Device<core::net::SocketAddr>,
    radio: &mut network::Radio,
    network: &hs_device::Network,
    own: Own,
    listened: &mut u8,
) -> bool {
    let guests = device.guests() > 0;
    let alone = device.near(now()) == 0 && own == Own::None;
    if alone || *listened >= 3 && !guests || radio.hears(network).await {
        *listened = 0;
        return true;
    }
    *listened = listened.saturating_add(1);
    false
}
/// The same in a build that cannot listen on one channel only, to save flash.
#[cfg(not(feature = "esp-now"))]
async fn worth_a_search(
    device: &Device<core::net::SocketAddr>,
    _: &mut network::Radio,
    _: &hs_device::Network,
    own: Own,
    listened: &mut u8,
) -> bool {
    // Every minute; every five while a phone is connected, which hears nothing from
    // the device for some seconds then.
    let often = if device.guests() == 0 { 3 } else { 19 };
    if own == Own::None || *listened >= often {
        *listened = 0;
        return true;
    }
    *listened = listened.saturating_add(1);
    false
}

/// Hands the device core what has arrived by radio from other devices.
#[cfg(feature = "esp-now")]
fn tend_near(device: &mut Device<core::net::SocketAddr>) {
    use hs_device::Address;
    while let Ok((mac, mut packet)) = near::IN.try_receive() {
        if let Some(from) = core::net::SocketAddr::from_radio(mac) {
            device.handle_udp(now(), from, &mut packet);
        }
    }
}

/// Sends a packet by radio, or over the device's own Wi-Fi, if that is how it
/// goes.
fn send_nearby(packet: &[u8], to: core::net::SocketAddr) -> bool {
    #[cfg(feature = "esp-now")]
    if let Some(mac) = hs_device::Address::radio(&to) {
        let _ = near::OUT.try_send((mac, packet.to_vec()));
        return true;
    }
    send_setup(packet, to)
}

/// Sends a packet over the device's own Wi-Fi if that is where it goes.
fn send_setup(packet: &[u8], to: core::net::SocketAddr) -> bool {
    match to {
        core::net::SocketAddr::V4(to) if own_wifi::is_own(to.ip().octets()) => {
            let _ = own_wifi::OUT.try_send(((to.ip().octets(), to.port()), packet.to_vec()));
            true
        }
        _ => false,
    }
}

#[embassy_executor::task]
async fn run_network(mut runner: embassy_net::Runner<'static, network::Interface>) -> ! {
    runner.run().await
}

#[cfg(feature = "ethernet")]
#[embassy_executor::task]
async fn run_cable() -> ! {
    wired::carry().await
}

/// What of the chip the Home Secure part uses. See [`board::parts`].
pub struct Parts {
    /// Drives whatever the device switches.
    pub output: AnyPin<'static>,
    /// Pulled low when pressed.
    pub button: AnyPin<'static>,
    /// The status light: red, green and blue, high for on.
    pub light: [AnyPin<'static>; 3],
    /// A microphone and speaker, if the board has them.
    pub sound: Option<Sound>,
    /// Where an SD card may be put, if the board has a holder: for what the
    /// device keeps for others of its fleet, and its machine's files.
    #[cfg(feature = "sd-card")]
    pub card: Option<CardHolder>,
    /// What the device remembers is here.
    pub flash: FLASH<'static>,
    /// Keeps time.
    pub timer: TIMG0<'static>,
    /// The radio.
    #[cfg(not(feature = "esp32p4"))]
    pub wifi: network::Port,
    /// What the network's cable is on.
    #[cfg(feature = "esp32p4")]
    pub cable: network::Port,
    /// A network cable beside the radio, if the board has a socket for one.
    #[cfg(feature = "ethernet")]
    pub cable: Option<wired::Port>,
    /// The USB port, to be a network adapter on, if the product has that.
    #[cfg(feature = "usb-cable")]
    pub usb: Option<esp_hal::peripherals::USB_HS<'static>>,
    /// The radio's other half.
    #[cfg(feature = "bluetooth")]
    pub bluetooth: esp_hal::peripherals::BT<'static>,
    /// For true randomness, which also takes the first converter while the
    /// device starts.
    pub rng: RNG<'static>,
    /// See `rng`.
    pub adc1: ADC1<'static>,
    /// See `rng`: the classic ESP32 needs its first sound unit for it too.
    #[cfg(feature = "esp32")]
    pub i2s0: esp_hal::peripherals::I2S0<'static>,
    /// The chip's own hardware for encryption, if nothing else has it.
    #[cfg(feature = "esp32s31")]
    pub aes: Option<aes::AesParts>,
    /// External RAM, for a machine that needs a lot of it.
    #[cfg(feature = "psram")]
    pub psram: esp_hal::peripherals::PSRAM<'static>,
}

// The classic ESP32 has two sound units, and its source of true randomness at
// start-up runs on the first, so sound is on the second.
#[cfg(not(feature = "esp32"))]
type SoundUnit = esp_hal::peripherals::I2S0<'static>;
#[cfg(not(feature = "esp32"))]
type SoundChannel = esp_hal::peripherals::DMA_CH0<'static>;
#[cfg(feature = "esp32")]
type SoundUnit = esp_hal::peripherals::I2S1<'static>;
#[cfg(feature = "esp32")]
type SoundChannel = esp_hal::peripherals::DMA_I2S1<'static>;

/// An I2S microphone and amplifier, each with its own clocks.
pub struct Sound {
    /// The controller that drives both.
    pub i2s: SoundUnit,
    /// The channel that moves its samples.
    pub dma: SoundChannel,
    /// The microphone's bit clock, word select and data.
    pub microphone: [AnyPin<'static>; 3],
    /// The amplifier's bit clock, word select and data.
    pub speaker: [AnyPin<'static>; 3],
}

/// An SD card holder wired for SPI, or one of which only that is used.
#[cfg(feature = "sd-card")]
pub struct CardHolder {
    /// The controller, which drives nothing else.
    pub spi: esp_hal::peripherals::SPI2<'static>,
    /// The clock.
    pub clock: AnyPin<'static>,
    /// Data to the card.
    pub to: AnyPin<'static>,
    /// Data from the card.
    pub from: AnyPin<'static>,
    /// Low while the card is spoken to.
    pub select: AnyPin<'static>,
}

/// What makes a device a product.
pub struct Product<F> {
    /// What it is called in its releases: the device takes updates of this product
    /// only, so it has to be another for each firmware there is, and to stay.
    pub name: ProductName,
    /// The web app it serves to browsers.
    pub app: &'static [u8],
    /// The ways it can be set up, which its QR code carries.
    pub onboarding: Onboarding,
    /// Starts what the device does, if it is more than a switch. Called once
    /// memory and the scheduler are up.
    pub machine: F,
}

/// Runs the device. Call it first thing in `main`, after `esp_hal::init` with
/// [`chip_config`].
pub async fn run<F>(spawner: Spawner, parts: Parts, product: Product<F>) -> !
where
    F: FnOnce() -> Option<Box<dyn Machine>>,
{
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: board::RECLAIMED_HEAP_BYTES);
    esp_alloc::heap_allocator!(size: board::HEAP_BYTES);
    // Used once internal memory is full, and for what does not fit there.
    #[cfg(feature = "psram")]
    esp_alloc::psram_allocator!(parts.psram, esp_hal::psram);

    #[cfg(feature = "esp32s31")]
    if let Some(parts) = parts.aes {
        aes::start(parts);
    }

    let timers = TimerGroup::new(parts.timer);
    esp_rtos::start(timers.timer0);

    // True randomness needs a source: this one until the radio is about to
    // start, and the radio from then on. Between the two, asking for
    // randomness is a panic, never a guess.
    #[cfg(not(feature = "esp32"))]
    let randomness = TrngSource::new(parts.rng, parts.adc1);
    #[cfg(feature = "esp32")]
    let randomness = TrngSource::new(parts.rng, parts.adc1, parts.i2s0);

    // What the device remembers: its root secret, made on first boot, and
    // its state.
    let mut storage = Storage::new(parts.flash);
    let saved = storage.load(entropy);
    // The device core keeps addresses as standard socket addresses, which
    // it knows how to dial; they are converted at the socket.
    let mut device = new_device(&saved, product.app);
    device.set_onboarding(product.onboarding);
    device.set_room(board::ROOM);
    // Data of its own, which it signs: that takes some memory for a moment,
    // so it waits until there is enough.
    #[cfg(feature = "data")]
    {
        device.set_spare(|| esp_alloc::HEAP.free());
        device.restore_data(&mut storage.own_data());
    }
    // The SD card, if there is one: looked for when the machine or the
    // device core first has a use for it.
    #[cfg(feature = "sd-card")]
    let mut card = match parts.card {
        None => card::Slot::Empty,
        Some(holder) => {
            let bus = Spi::new(holder.spi, card::config(card::START))
                .expect("a valid speed")
                .with_sck(holder.clock)
                .with_mosi(holder.to)
                .with_miso(Input::new(
                    holder.from,
                    InputConfig::default().with_pull(Pull::Up),
                ));
            let select = Output::new(holder.select, Level::High, OutputConfig::default());
            card::Slot::new(bus, select)
        }
    };

    // Pieces of the fleet's files, for whoever they are from.
    #[cfg(all(feature = "sd-card", feature = "files"))]
    if let Some(kept) = card.files(hs_shelf::files::KEPT, device.depot_key(), entropy) {
        device.set_depot(kept, board::DEPOT);
    }

    // What people's browsers leave for each other.
    #[cfg(all(feature = "sd-card", not(feature = "flash-4mb")))]
    if let Some(logs) = card.files(hs_shelf::files::VAULTS, device.vaults_key(), entropy) {
        device.set_vaults(logs, board::VAULTS);
    }

    if let Some(mut machine) = (product.machine)() {
        if machine.wants_files() {
            #[cfg(feature = "sd-card")]
            let files = card.files(hs_shelf::files::MACHINE, device.files_key(), entropy);
            #[cfg(not(feature = "sd-card"))]
            let files = None;
            machine.files(files);
        }
        // What was kept before there was room for more is in the smaller ones.
        let slots = kept(&mut storage);
        let all = [slots, KEPT, KEPT_SMALL];
        if let Some(kept) = all
            .into_iter()
            .find_map(|slots| storage.load_product(slots))
        {
            machine.restore(&kept);
        }
        device.set_machine(machine);
    }
    if let Some(store) = &saved.store {
        device.restore_store(store);
    }
    if let Some(fleet) = &saved.fleet {
        device.restore_fleet(fleet);
    }
    if let Some(revocations) = &saved.revocations {
        device.restore_revocations(revocations);
    }
    if let Some(access) = &saved.access {
        device.restore_access(access);
    }
    if let Some(recovery) = &saved.recovery {
        device.restore_recovery(recovery);
    }
    // Updates over the air: what this firmware is, where updates stood, and
    // whether this boot is a new image on trial.
    device.set_firmware(Firmware {
        chip: board::CHIP,
        product: product.name,
        version: env!("HS_FIRMWARE_VERSION").parse().unwrap_or(0),
        release_key: RELEASE_KEY,
    });
    if let Some(updates) = &saved.updates {
        device.restore_updates(updates);
    }
    let boot = storage.boot();
    device.booted(now(), boot);
    if let Some(unix) = saved.last_known_time {
        // Better than nothing after a power cut: right if the device was
        // off for less than the certificate's three days of tolerance.
        device.set_unix_time(now(), unix);
    }

    let mut output = Output::new(parts.output, Level::Low, OutputConfig::default());
    output.set_level(device.state().output.into());
    let button = Input::new(parts.button, InputConfig::default().with_pull(Pull::Up));
    // The status light: how the device answers a person. See
    // `hs_device::Light` for what it says and how.
    device.set_speaker(board::SPEAKER);
    let mut light = parts
        .light
        .map(|pin| Output::new(pin, Level::Low, OutputConfig::default()));

    // The last randomness needed before the radio runs: for the network
    // stack. The source has to be off before sound and the radio start: they
    // use the same converter and, on the classic ESP32, the same sound unit.
    let mut seed = [0u8; 8];
    entropy(&mut seed);
    #[cfg(not(feature = "esp32p4"))]
    drop(randomness);
    // Without a radio it is the source for good.
    #[cfg(feature = "esp32p4")]
    let _randomness = randomness;

    // The microphone and the speaker, for first contact. Sound is sent as
    // 16-bit stereo frames; the device core works in mono.
    let mut sound = parts.sound.map(|sound| {
        let format = TdmConfig::new_tdm_philips()
            .with_sample_rate(Rate::from_hz(AUDIO_RATE))
            .with_data_format(DataFormat::Data16Channel16)
            .with_channels(Channels::STEREO);
        let i2s = I2s::new(sound.i2s, sound.dma, format).expect("a valid sound format");
        let [clock, select, data] = sound.microphone;
        let microphone = i2s
            .i2s_rx
            .with_bclk(clock)
            .with_ws(select)
            .with_din(data)
            .build();
        let [clock, select, data] = sound.speaker;
        let speaker = i2s
            .i2s_tx
            .with_bclk(clock)
            .with_ws(select)
            .with_dout(data)
            .build();
        let heard = microphone
            .read(dma_rx_stream_buffer!(4092, 1024))
            .expect("the microphone starts");
        let played = speaker
            .write(dma_tx_stream_buffer!(4092, 1024))
            .expect("the speaker starts");
        (heard, played)
    });
    let mut frames = [0u8; 4 * SOUND_CHUNK];
    let mut samples = [0i16; SOUND_CHUNK];

    // The radio, which is the source of randomness from here on, and the
    // network stack on top of it.
    // Browsers, the name service, the time, DNS, and the lookup server;
    // with Tailscale, its UDP port and the control connection too.
    static RESOURCES: StaticCell<StackResources<SOCKETS>> = StaticCell::new();
    #[cfg(not(feature = "esp32p4"))]
    let port = parts.wifi;
    #[cfg(feature = "esp32p4")]
    let port = parts.cable;
    let (mut radio, interface) = Radio::new(port);
    #[cfg(feature = "ethernet")]
    if let Some(port) = parts.cable {
        let by_product = port.by_product;
        if wired::start(port) && !by_product {
            spawner.spawn(run_cable().expect("room for the cable's task"));
        }
    }
    let (stack, runner) = embassy_net::new(
        interface,
        embassy_net::Config::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        u64::from_le_bytes(seed),
    );
    spawner.spawn(run_network(runner).expect("room for the network task"));
    #[cfg(feature = "links")]
    {
        #[cfg(feature = "usb-cable")]
        let usb = parts
            .usb
            .map(|usb| usb_cable::start(spawner, usb, !u64::from_le_bytes(seed)));
        #[cfg(not(feature = "usb-cable"))]
        let usb = None;
        links::start(spawner, stack, usb);
    }
    #[cfg(feature = "esp-now")]
    {
        spawner.spawn(near::run(radio.esp_now()).expect("room for the radio's task"));
        device.set_radio(true);
    }
    #[cfg(not(feature = "esp32p4"))]
    {
        device.set_hosting(true);
        // The ways to be set up over the air, for when the device offers them.
        let interface = esp_radio::wifi::Interface::access_point();
        spawner.spawn(own_wifi::run(interface).expect("room for the setup task"));
    }
    #[cfg(feature = "bluetooth")]
    {
        // A random address, as the device's own would follow it around.
        let mut address = [0u8; 6];
        entropy(&mut address);
        address[5] |= 0xc0;
        spawner.spawn(
            bluetooth::run(parts.bluetooth, address, device.local_name())
                .expect("room for the Bluetooth task"),
        );
    }
    spawner.spawn(resolve::run(stack).expect("room for the lookup task"));
    spawner.spawn(clock::run(stack).expect("room for the clock's task"));

    // One socket for browsers, one for the local name service.
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 8], [PacketMetadata::EMPTY; 8]);
    let (mut rx_buf, mut tx_buf) = ([0u8; board::PACKET_BYTES], [0u8; board::PACKET_BYTES]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
    socket.bind(DEFAULT_PORT).expect("a free port");
    let (mut mdns_rx_meta, mut mdns_tx_meta) =
        ([PacketMetadata::EMPTY; 4], [PacketMetadata::EMPTY; 4]);
    let (mut mdns_rx_buf, mut mdns_tx_buf) = ([0u8; 1500], [0u8; 512]);
    let mut names = UdpSocket::new(
        stack,
        &mut mdns_rx_meta,
        &mut mdns_rx_buf,
        &mut mdns_tx_meta,
        &mut mdns_tx_buf,
    );
    names.bind(mdns::PORT).expect("a free port");
    let group = IpEndpoint::new(IpAddress::v4(224, 0, 0, 251), mdns::PORT);
    // What it answers to on a cable until it has been given a name.
    let first_name = device.local_name().map(|byte| match byte {
        b' ' => b'-',
        byte => byte.to_ascii_lowercase(),
    });
    let first_name = core::str::from_utf8(&first_name).unwrap_or_default();

    // Tailscale's TCP: its control channel and its relay. The node itself
    // is in the device core and shares the device's UDP port.
    #[cfg(feature = "tailscale")]
    let mut links = {
        use hs_device::tailnet::TcpConn;
        for conn in [TcpConn::Control, TcpConn::Relay] {
            spawner.spawn(tailnet::link(stack, conn).expect("room for the Tailscale tasks"));
        }
        tailnet::Links::default()
    };

    // A device that has been set up before goes straight back to its
    // network.
    let mut wanted = device.state().network.clone();
    let mut address: Option<[u8; 4]> = None;
    let mut next_join = Clock::now();
    // How often in a row it was only listened for (`worth_a_search`).
    let mut listened = 0;
    let mut next_time_check = Clock::now();
    let mut last_saved_time = Clock::now();
    let mut pressed_at: Option<Clock> = None;
    let mut own = Own::None;
    let mut next_keep = Clock::now();
    let mut packet = [0u8; 1500];
    let mut question = [0u8; 512];

    loop {
        show(&mut light, device.light(now()));
        if next_keep <= Clock::now() {
            next_keep = Clock::now() + KEEP_EVERY;
            if let Some(kept) = device.machine_keeps() {
                let slots = self::kept(&mut storage);
                storage.save_product(slots, &kept);
            }
        }

        // Wait for a packet from a browser, a question about our name,
        // bytes from Tailscale's servers, or the next tick.
        #[cfg(feature = "tailscale")]
        let tcp = tailnet::NEWS.receive();
        #[cfg(not(feature = "tailscale"))]
        let tcp = core::future::pending::<()>();
        #[cfg(feature = "pictures")]
        let tick = if device.is_watched() {
            WATCHED_TICK
        } else {
            TICK
        };
        #[cfg(not(feature = "pictures"))]
        let tick = TICK;
        let event = select4(
            socket.recv_from(&mut packet),
            names.recv_from(&mut question),
            tcp,
            select(Timer::after(tick), direct()),
        )
        .await;
        match event {
            Either4::First(Ok((n, from))) => {
                device.handle_udp(now(), from.endpoint.into(), &mut packet[..n])
            }
            #[cfg(feature = "tailscale")]
            Either4::Third((conn, generation, news)) => {
                tailscale_news(&mut device, &mut links, conn, generation, news)
            }
            Either4::Second(Ok((n, _))) => {
                let network = device.state().network.as_ref();
                let name = network.map_or(first_name, |network| network.hostname.as_str());
                // Also to the name it had before it got one, which follows from its QR code:
                // for somebody who has that and does not know what it is called.
                let asked = &question[..n];
                if let Some(ipv4) = address
                    && let Some(reply) = mdns::answer(asked, name, ipv4)
                        .or_else(|| mdns::answer(asked, first_name, ipv4))
                {
                    let _ = with_timeout(FULL, names.send_to(&reply, group)).await;
                }
            }
            _ => {}
        }

        if let Some((heard, played)) = &mut sound {
            // Sound in. The microphone is always drained so that it does not
            // back up; the samples are only used while the device is listening.
            loop {
                let waiting = heard.available_bytes().min(frames.len()) / 4 * 4;
                if waiting == 0 {
                    break;
                }
                heard.pop(&mut frames[..waiting]);
                if device.is_listening() {
                    let count = waiting / 4;
                    for (sample, frame) in samples.iter_mut().zip(frames.as_chunks::<4>().0) {
                        *sample = i16::from_le_bytes([frame[0], frame[1]]);
                    }
                    device.push_audio(now(), &samples[..count]);
                }
            }
            // Sound out, when the device has something to say.
            loop {
                let room = (played.available_bytes() / 4).min(SOUND_CHUNK);
                let count = if room == 0 {
                    0
                } else {
                    device.poll_audio(&mut samples[..room])
                };
                if count == 0 {
                    break;
                }
                for (frame, sample) in frames
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&samples[..count])
                {
                    let [low, high] = sample.to_le_bytes();
                    *frame = [low, high, low, high];
                }
                played.push(&frames[..4 * count]);
            }
        }

        // The button: a press flips the output; held for five seconds, it
        // puts the device back into listening for a new network.
        match (button.is_low(), pressed_at) {
            (true, None) => pressed_at = Some(Clock::now()),
            (true, Some(since)) if Clock::now() >= since + Duration::from_secs(5) => {
                device.set_listening(true);
            }
            (false, Some(since)) => {
                pressed_at = None;
                if Clock::now() < since + Duration::from_secs(5) {
                    let on = !device.state().output;
                    device.set_output(on);
                }
            }
            _ => {}
        }

        // Timers.
        let at = now();
        if device
            .poll_timeout()
            .is_some_and(|deadline| deadline.as_micros() <= at.as_micros())
        {
            device.handle_timeout(at);
        }

        // Being set up: the device's own Wi-Fi and Bluetooth are there while
        // it listens, and for a moment after it has worked. And a Wi-Fi of its
        // own while the owner's is gone, if the owner wants that.
        let backup = device.hosting(now());
        let wanted_own = match backup {
            _ if device.offers_setup(now()) => Own::Setup,
            Some(_) => Own::Backup,
            None => Own::None,
        };
        if wanted_own != own {
            #[cfg(feature = "bluetooth")]
            if (wanted_own == Own::Setup) != (own == Own::Setup) {
                bluetooth::OFFER.signal(wanted_own == Own::Setup);
            }
            own = wanted_own;
            match (own, device.backup_wifi(), backup) {
                (Own::Setup, ..) => radio.open_own(&device.local_name()),
                (Own::Backup, Some((name, password)), Some(channel)) => {
                    radio.open_backup(&name, &password, channel)
                }
                _ => radio.close_own(),
            }
        }
        tend_setup(&mut device);
        #[cfg(feature = "esp-now")]
        tend_near(&mut device);

        // Off its network, whoever's fault that is.
        if address.is_some() && !radio.is_connected(stack) {
            address = None;
            // To the other one at once, if it has a cable and Wi-Fi.
            #[cfg(feature = "ethernet")]
            {
                next_join = Clock::now();
            }
            device.network_lost(now());
        }
        // A network may move to another channel, and take the device along.
        if address.is_some()
            && let Some(channel) = radio.channel()
        {
            device.on_channel(channel);
        }
        #[cfg(feature = "esp-now")]
        if address.is_some() {
        } else if own == Own::Setup {
            // Its own Wi-Fi stays where it is; the radio goes to listen for a
            // device near it that would set it up.
            if let Some(channel) = device.visit(now(), near::CHANNELS) {
                near::visit(channel);
            }
        } else if let Some(channel) = device.tune(now())
            && own == Own::None
        {
            radio.tune(channel);
        }

        // What the device core asks for.
        while let Some(action) = device.poll_action() {
            match action {
                Action::JoinNetwork(network) => {
                    wanted = Some(network);
                    // It leaves the one it is on, if any.
                    if address.take().is_some() {
                        device.network_lost(now());
                    }
                    // Whoever sent the request may still have to be told
                    // that it is here, on the channel it came on.
                    next_join = Clock::now() + Duration::from_millis(50);
                }
                Action::Persist => storage.save(device.state(), device.unix_time(now())),
                Action::PersistStore => storage.save_store(&device.store_bytes()),
                Action::PersistFleet => storage.save_fleet(&device.fleet_bytes()),
                Action::PersistRevocations => storage.save_revocations(&device.revocations_bytes()),
                Action::PersistAccess => storage.save_access(device.access_bytes()),
                Action::PersistRecovery => storage.save_recovery(&device.recovery_bytes()),
                Action::PersistUpdates => storage.save_updates(&device.updates_bytes()),
                #[cfg(feature = "data")]
                Action::SaveData => {
                    device.save_data(now(), &mut storage.own_data());
                }
                Action::WriteImage { offset, bytes } => {
                    storage.write_image(offset, &bytes);
                }
                Action::ReadImage {
                    slot,
                    offset,
                    len,
                    tag,
                } => {
                    if let Some(bytes) = storage.read_image(slot, offset, len) {
                        device.image_read(now(), tag, &bytes);
                    }
                }
                Action::InstallImage => {
                    if storage.install() {
                        esp_hal::system::software_reset();
                    }
                }
                // Without a card, what the device keeps for others stays in
                // memory, and nothing but the first of these comes.
                action @ (Action::OpenCard
                | Action::CloseCard
                | Action::CardKeep { .. }
                | Action::CardForget(_)
                | Action::CardRead(_)) => {
                    #[cfg(feature = "sd-card")]
                    card.act(&mut device, now(), entropy, action);
                    #[cfg(not(feature = "sd-card"))]
                    let _ = action;
                }
                Action::ConfirmImage => storage.confirm(),
                Action::RollBack => {
                    storage.roll_back();
                    esp_hal::system::software_reset();
                }
                Action::SetOutput(on) => output.set_level(on.into()),
                // Not kept yet: a program has to be installed again after
                // a restart.
                #[cfg(feature = "programs")]
                Action::StoreProgram(_) => {}
                // The device core asks for one at a time, and waits to hear.
                Action::Resolve(name) => {
                    if let Err(TrySendError::Full(name)) = resolve::OUT.try_send(name) {
                        device.resolved(now(), &name, None);
                    }
                }
                #[cfg(feature = "tailscale")]
                Action::Connect {
                    conn,
                    host,
                    ipv4,
                    port,
                } => links.connect(conn, host, ipv4, port),
                #[cfg(feature = "tailscale")]
                Action::Close(conn) => links.close(conn),
            }
        }
        #[cfg(feature = "tailscale")]
        {
            while let Ok((conn, generation, news)) = tailnet::NEWS.try_receive() {
                tailscale_news(&mut device, &mut links, conn, generation, news);
            }
            while let Some((conn, bytes)) = device.poll_tcp() {
                if !links.send(conn, bytes) {
                    device.tcp_closed(now(), conn);
                }
            }
        }
        if let Ok((name, ipv4)) = resolve::BACK.try_receive() {
            device.resolved(now(), &name, ipv4);
        }

        // On a cable there is a network before anybody has set the device up.
        if wanted.is_none()
            && address.is_none()
            && let Some(ipv4) = radio.address(stack)
        {
            address = Some(ipv4);
            let _ = stack.join_multicast_group(IpAddress::v4(224, 0, 0, 251));
            let hello = mdns::announcement(first_name, ipv4);
            let _ = with_timeout(FULL, names.send_to(&hello, group)).await;
            next_time_check = Clock::now();
        }

        // Join, or rejoin, the network.
        if let Some(network) = &wanted
            && address.is_none()
            && Clock::now() >= next_join
            && (worth_a_search(&device, &mut radio, network, own, &mut listened).await || {
                next_join = Clock::now() + Duration::from_secs(15);
                false
            })
        {
            // Joining takes seconds, and little else happens meanwhile. The
            // light is kept going from here (the flicker that says so), and
            // so is whichever phone is waiting to hear how it went.
            let joined = {
                let joining = radio.join(network, stack);
                let flicker = async {
                    loop {
                        let ms = Clock::now().as_millis();
                        show(&mut light, Light::at(Showing::Joining, ms));
                        tend_setup(&mut device);
                        #[cfg(feature = "esp-now")]
                        tend_near(&mut device);
                        if device
                            .poll_timeout()
                            .is_some_and(|deadline| deadline.as_micros() <= now().as_micros())
                        {
                            device.handle_timeout(now());
                        }
                        // To anywhere else there is no way yet.
                        while let Some((n, to)) = device.poll_udp(now(), &mut packet) {
                            send_nearby(&packet[..n], to);
                        }
                        Timer::after(TICK).await;
                    }
                };
                match select(joining, flicker).await {
                    Either::First(joined) => joined,
                    Either::Second(never) => never,
                }
            };
            match joined {
                Ok(ipv4) => {
                    address = Some(ipv4);
                    let _ = stack.join_multicast_group(IpAddress::v4(224, 0, 0, 251));
                    let hello = mdns::announcement(network.hostname.as_str(), ipv4);
                    let _ = with_timeout(FULL, names.send_to(&hello, group)).await;
                    device.network_joined(now(), ipv4, DEFAULT_PORT);
                    next_time_check = Clock::now();
                }
                Err(status) => {
                    device.network_failed(status);
                    // A network that was joined before may only be away.
                    if device.state().network.is_none() {
                        wanted = None;
                    }
                    next_join = Clock::now() + Duration::from_secs(15);
                }
            }
        }

        // The time of day, from the network when there is one.
        if address.is_some() && Clock::now() >= next_time_check {
            next_time_check = Clock::now() + Duration::from_secs(3600);
            clock::ASK.signal(());
        }
        match clock::HEARD.try_take() {
            Some(Some(unix)) => device.set_unix_time(now(), unix),
            Some(None) => next_time_check = Clock::now() + Duration::from_secs(60),
            None => {}
        }
        // Remember it across power cuts, without wearing the flash out.
        if Clock::now() >= last_saved_time + Duration::from_secs(6 * 3600)
            && device.unix_time(now()).is_some()
        {
            last_saved_time = Clock::now();
            storage.save(device.state(), device.unix_time(now()));
        }

        // Send what the device core has to send. If packets do not get away, because the
        // network is slow or gone and nobody has noticed yet, the rest goes on without.
        loop {
            if with_timeout(FULL, socket.wait_send_ready()).await.is_err() {
                device.tend_machine(now());
                break;
            }
            let Some((n, to)) = device.poll_udp(now(), &mut packet) else {
                break;
            };
            if send_nearby(&packet[..n], to) {
                continue;
            }
            // The network stack here speaks IPv4 only.
            let core::net::SocketAddr::V4(to) = to else {
                continue;
            };
            // With no network there is no way there, and there may be more to
            // send by radio.
            if address.is_none() {
                continue;
            }
            // One that there is no room for is as good as lost on its way.
            let send = socket.send_to(&packet[..n], IpEndpoint::from(to));
            if !matches!(with_timeout(FULL, send).await, Ok(Ok(()))) {
                break;
            }
        }
    }
}
