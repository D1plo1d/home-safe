//! Home Secure firmware.
//!
//! Everything a device *does* is in `hs-device`, which is tested on a host.
//! This crate is the hardware under it: memory, the radio, the network
//! stack, flash, the clock, a microphone and speaker, a button and an
//! output pin. Its job is to carry bytes and samples between those and the
//! device core, and to do what the core asks.
//!
//! **This firmware has been built but never run.** Nobody has flashed it to
//! a chip. Treat everything below the device core as a first draft against
//! the manufacturer's documentation.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;

#[cfg(feature = "bluetooth")]
mod bluetooth;
mod board;
#[cfg(feature = "sd-card")]
mod card;
mod network;
mod own_wifi;
mod resolve;
mod storage;
#[cfg(feature = "tailscale")]
mod tailnet;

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

/// The release key this firmware trusts (see `build.rs`).
static RELEASE_KEY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/release-key.bin"));

use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either4, select, select4};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpAddress, IpEndpoint, StackResources};
use embassy_sync::channel::TrySendError;
use embassy_time::{Duration, Instant as Clock, Timer};
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::i2s::master::{Channels, DataFormat, I2s, TdmConfig};
use esp_hal::rng::Trng;
#[cfg(feature = "sd-card")]
use esp_hal::spi::master::Spi;
use esp_hal::time::Rate;
use esp_hal::timer::timg::TimerGroup;
use esp_hal::{dma_rx_stream_buffer, dma_tx_stream_buffer};
use esp_radio::wifi::Interface;
use hs_device::{
    AUDIO_RATE, Action, DEFAULT_PORT, Device, Firmware, Instant, Light, Showing, mdns,
};
use static_cell::StaticCell;

use network::Radio;
use storage::{Saved, Storage};

esp_bootloader_esp_idf::esp_app_desc!();

/// The app this device serves to browsers.
static WEB_APP: &[u8] = include_bytes!("../../web/device-app/index.html");

/// How many sound samples to move at a time.
const SOUND_CHUNK: usize = 512;

/// Sockets the network stack has room for.
#[cfg(not(feature = "tailscale"))]
const SOCKETS: usize = 5;
#[cfg(feature = "tailscale")]
const SOCKETS: usize = 7;

/// How often to look for work when nothing has woken the loop.
const TICK: Duration = Duration::from_millis(20);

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

/// Makes the device core, on the heap. It is 10 kB, and in a function of its
/// own so that only this call has it on the stack: left in `main`, the room
/// for it would lie under everything the device ever does, and the
/// cryptography needs most of the stack.
#[inline(never)]
fn new_device(saved: &Saved) -> Box<Device<core::net::SocketAddr>> {
    Box::new(Device::new(
        &saved.root,
        saved.state.as_deref(),
        WEB_APP,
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
async fn run_network(mut runner: embassy_net::Runner<'static, esp_radio::wifi::Interface>) -> ! {
    runner.run().await
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    // At full speed: the default is 80 MHz, a third of it.
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: board::RECLAIMED_HEAP_BYTES);
    esp_alloc::heap_allocator!(size: board::HEAP_BYTES);

    let timers = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timers.timer0);

    // True randomness needs a source: this one until the radio is about to
    // start, and the radio from then on. Between the two, asking for
    // randomness is a panic, never a guess.
    let randomness = board::randomness!(peripherals);

    // What the device remembers: its root secret, made on first boot, and
    // its state.
    let mut storage = Storage::new(peripherals.FLASH);
    let saved = storage.load(entropy);
    // The device core keeps addresses as standard socket addresses, which
    // it knows how to dial; they are converted at the socket.
    let mut device = new_device(&saved);
    device.set_onboarding(board::ONBOARDING);
    device.set_room(board::ROOM);
    if let Some(store) = &saved.store {
        device.restore_store(store);
    }
    if let Some(fleet) = &saved.fleet {
        device.restore_fleet(fleet);
    }
    if let Some(revocations) = &saved.revocations {
        device.restore_revocations(revocations);
    }
    // Updates over the air: what this firmware is, where updates stood, and
    // whether this boot is a new image on trial.
    device.set_firmware(Firmware {
        chip: board::CHIP,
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

    let mut output = Output::new(
        board::pin!(peripherals, output),
        Level::Low,
        OutputConfig::default(),
    );
    output.set_level(device.state().output.into());
    let button = Input::new(
        board::pin!(peripherals, button),
        InputConfig::default().with_pull(Pull::Up),
    );
    // The status light: how the device answers a person. See
    // `hs_device::Light` for what it says and how.
    device.set_speaker(board::SPEAKER);
    let mut light = [
        Output::new(
            board::pin!(peripherals, light_red),
            Level::Low,
            OutputConfig::default(),
        ),
        Output::new(
            board::pin!(peripherals, light_green),
            Level::Low,
            OutputConfig::default(),
        ),
        Output::new(
            board::pin!(peripherals, light_blue),
            Level::Low,
            OutputConfig::default(),
        ),
    ];

    // The last randomness needed before the radio runs: for the network
    // stack. The source has to be off before sound and the radio start: they
    // use the same converter and, on the classic ESP32, the same sound unit.
    let mut seed = [0u8; 8];
    entropy(&mut seed);
    drop(randomness);

    // The microphone and the speaker, for first contact. Sound is sent as
    // 16-bit stereo frames; the device core works in mono.
    let sound = TdmConfig::new_tdm_philips()
        .with_sample_rate(Rate::from_hz(AUDIO_RATE))
        .with_data_format(DataFormat::Data16Channel16)
        .with_channels(Channels::STEREO);
    let (unit, channel) = board::sound_unit!(peripherals);
    let i2s = I2s::new(unit, channel, sound).expect("a valid sound format");
    let microphone = i2s
        .i2s_rx
        .with_bclk(board::pin!(peripherals, mic_clock))
        .with_ws(board::pin!(peripherals, mic_select))
        .with_din(board::pin!(peripherals, mic_data))
        .build();
    let speaker = i2s
        .i2s_tx
        .with_bclk(board::pin!(peripherals, amp_clock))
        .with_ws(board::pin!(peripherals, amp_select))
        .with_dout(board::pin!(peripherals, amp_data))
        .build();
    let mut heard = microphone
        .read(dma_rx_stream_buffer!(4092, 1024))
        .expect("the microphone starts");
    let mut played = speaker
        .write(dma_tx_stream_buffer!(4092, 1024))
        .expect("the speaker starts");
    let mut frames = [0u8; 4 * SOUND_CHUNK];
    let mut samples = [0i16; SOUND_CHUNK];

    // The SD card, if there is one: looked for when the device core first
    // has a use for it.
    #[cfg(feature = "sd-card")]
    let mut card = {
        let bus = Spi::new(peripherals.SPI2, card::config(card::START))
            .expect("a valid speed")
            .with_sck(board::pin!(peripherals, card_clock))
            .with_mosi(board::pin!(peripherals, card_to))
            .with_miso(Input::new(
                board::pin!(peripherals, card_from),
                InputConfig::default().with_pull(Pull::Up),
            ));
        let select = Output::new(
            board::pin!(peripherals, card_select),
            Level::High,
            OutputConfig::default(),
        );
        card::Slot::new(bus, select)
    };

    // The radio, which is the source of randomness from here on, and the
    // network stack on top of it.
    // Browsers, the name service, the time, DNS, and the lookup server;
    // with Tailscale, its UDP port and the control connection too.
    static RESOURCES: StaticCell<StackResources<SOCKETS>> = StaticCell::new();
    let (mut radio, interface) = Radio::new(peripherals.WIFI);
    let (stack, runner) = embassy_net::new(
        interface,
        embassy_net::Config::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        u64::from_le_bytes(seed),
    );
    spawner.spawn(run_network(runner).expect("room for the network task"));
    // The ways to be set up over the air, for when the device offers them.
    spawner.spawn(own_wifi::run(Interface::access_point()).expect("room for the setup task"));
    #[cfg(feature = "bluetooth")]
    {
        // A random address, as the device's own would follow it around.
        let mut address = [0u8; 6];
        entropy(&mut address);
        address[5] |= 0xc0;
        spawner.spawn(
            bluetooth::run(peripherals.BT, address, device.local_name())
                .expect("room for the Bluetooth task"),
        );
    }
    spawner.spawn(resolve::run(stack).expect("room for the lookup task"));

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
    let mut next_time_check = Clock::now();
    let mut last_saved_time = Clock::now();
    let mut pressed_at: Option<Clock> = None;
    let mut offering = false;
    let mut packet = [0u8; 1500];
    let mut question = [0u8; 512];

    loop {
        show(&mut light, device.light(now()));

        // Wait for a packet from a browser, a question about our name,
        // bytes from Tailscale's servers, or the next tick.
        #[cfg(feature = "tailscale")]
        let tcp = tailnet::NEWS.receive();
        #[cfg(not(feature = "tailscale"))]
        let tcp = core::future::pending::<()>();
        let event = select4(
            socket.recv_from(&mut packet),
            names.recv_from(&mut question),
            tcp,
            Timer::after(TICK),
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
                if let (Some(ipv4), Some(network)) = (address, &device.state().network) {
                    if let Some(reply) =
                        mdns::answer(&question[..n], network.hostname.as_str(), ipv4)
                    {
                        let _ = names.send_to(&reply, group).await;
                    }
                }
            }
            _ => {}
        }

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
        // it listens, and for a moment after it has worked.
        if device.offers_setup(now()) != offering {
            offering = !offering;
            if offering {
                radio.open_own(&device.local_name());
            } else {
                radio.close_own();
            }
            #[cfg(feature = "bluetooth")]
            bluetooth::OFFER.signal(offering);
        }
        tend_setup(&mut device);

        // What the device core asks for.
        while let Some(action) = device.poll_action() {
            match action {
                Action::JoinNetwork(network) => {
                    wanted = Some(network);
                    address = None;
                    next_join = Clock::now();
                }
                Action::Persist => storage.save(device.state(), device.unix_time(now())),
                Action::PersistStore => storage.save_store(&device.store_bytes()),
                Action::PersistFleet => storage.save_fleet(&device.fleet_bytes()),
                Action::PersistRevocations => storage.save_revocations(&device.revocations_bytes()),
                Action::PersistUpdates => storage.save_updates(&device.updates_bytes()),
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

        // Join, or rejoin, the network.
        if let Some(network) = &wanted
            && (address.is_none() || !radio.is_connected())
            && Clock::now() >= next_join
        {
            address = None;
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
                        if device
                            .poll_timeout()
                            .is_some_and(|deadline| deadline.as_micros() <= now().as_micros())
                        {
                            device.handle_timeout(now());
                        }
                        // To anywhere else there is no way yet.
                        while let Some((n, to)) = device.poll_udp(now(), &mut packet) {
                            send_setup(&packet[..n], to);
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
                    let _ = names
                        .send_to(&mdns::announcement(network.hostname.as_str(), ipv4), group)
                        .await;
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
            if let Some(unix) = network::time_of_day(stack, entropy).await {
                device.set_unix_time(now(), unix);
            } else {
                next_time_check = Clock::now() + Duration::from_secs(60);
            }
        }
        // Remember it across power cuts, without wearing the flash out.
        if Clock::now() >= last_saved_time + Duration::from_secs(6 * 3600)
            && device.unix_time(now()).is_some()
        {
            last_saved_time = Clock::now();
            storage.save(device.state(), device.unix_time(now()));
        }

        // Send what the device core has to send.
        while let Some((n, to)) = device.poll_udp(now(), &mut packet) {
            if send_setup(&packet[..n], to) {
                continue;
            }
            // The network stack here speaks IPv4 only.
            let core::net::SocketAddr::V4(to) = to else {
                continue;
            };
            if socket
                .send_to(&packet[..n], IpEndpoint::from(to))
                .await
                .is_err()
            {
                break;
            }
        }
    }
}
