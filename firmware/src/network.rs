//! Wi-Fi. `cable.rs` is the same for a chip that has none.

#[cfg(feature = "ethernet")]
use embassy_futures::select::{Either, select};
use embassy_net::Stack;
use embassy_time::{Duration, with_timeout};
use esp_hal::peripherals::WIFI;
use esp_radio::wifi::ap::AccessPointConfig;
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{
    AuthenticationMethodConfig, Config, ConnectionError, ControllerConfig, DisconnectReason,
    WifiController,
};
use hs_device::{Network, ProvisionStatus};

#[cfg(feature = "ethernet")]
pub use crate::wired::Interface;
#[cfg(not(feature = "ethernet"))]
pub use esp_radio::wifi::Interface;
/// What of the chip is for the network.
pub type Port = WIFI<'static>;

/// The cable's address on it, as the network stack writes it.
#[cfg(feature = "ethernet")]
fn by_cable_address() -> Option<embassy_net::HardwareAddress> {
    let address = embassy_net::EthernetAddress(crate::wired::address()?);
    Some(embassy_net::HardwareAddress::Ethernet(address))
}

unsafe extern "C" {
    /// Espressif's driver. Changing the mode this way leaves the station's
    /// connection up, where [`WifiController::set_config`] restarts the
    /// radio. The controller asks the driver for the mode when it needs it,
    /// so it does not fall out of step.
    safe fn esp_wifi_set_mode(mode: u32) -> i32;
}
const MODE_STATION: u32 = 1;

pub struct Radio {
    controller: WifiController<'static>,
    /// The device's own network, while it has one.
    own: Option<AccessPointConfig>,
    /// It is on its network by the cable, and not by radio.
    #[cfg(feature = "ethernet")]
    on_cable: bool,
}

impl Radio {
    /// Starts the radio. Returns it and the network interface it provides.
    pub fn new(wifi: Port) -> (Self, Interface) {
        let config = ControllerConfig::default();
        // Fewer frames held at once, where RAM is short: each is up to
        // 1.6 kB, and the driver's own limits come to over 100 kB.
        #[cfg(feature = "esp32")]
        let config = config
            .with_static_rx_buf_num(6)
            .with_dynamic_rx_buf_num(10)
            .with_dynamic_tx_buf_num(10)
            .with_rx_queue_size(10)
            .with_tx_queue_size(10);
        let controller = WifiController::new(wifi, config).expect("the radio starts once, at boot");
        let radio = Self {
            controller,
            own: None,
            #[cfg(feature = "ethernet")]
            on_cable: false,
        };
        let interface = esp_radio::wifi::Interface::station();
        #[cfg(feature = "ethernet")]
        let interface = Interface::new(interface);
        (radio, interface)
    }

    /// Makes the device a network of its own to be set up over, with no
    /// password: what goes over it is sealed already, and the page can then
    /// say "join it" and nothing more. Drops the connection to any other
    /// network, which the caller joins again.
    pub fn open_own(&mut self, name: &[u8]) {
        self.make(name, Some(AuthenticationMethodConfig::Open), 1);
    }

    /// The same for reaching the device while its owner's network is gone,
    /// with a password (WPA2), on this channel.
    pub fn open_backup(&mut self, name: &[u8], password: &[u8], channel: u8) {
        let password = core::str::from_utf8(password).ok();
        let password = password.and_then(|password| password.try_into().ok());
        let authentication = password.map(AuthenticationMethodConfig::Wpa2Personal);
        self.make(name, authentication, channel);
    }

    fn make(
        &mut self,
        name: &[u8],
        authentication: Option<AuthenticationMethodConfig>,
        channel: u8,
    ) {
        let (Ok(name), Some(authentication)) = (name.try_into(), authentication) else {
            return;
        };
        let own = AccessPointConfig::default()
            .with_ssid(name)
            .with_authentication(authentication)
            .with_channel(channel)
            .with_max_connections(4);
        // Both from the start, so that joining the owner's network later
        // does not restart this one under the phone that is on it.
        let both = Config::AccessPointStation(StationConfig::default(), own.clone());
        if self.controller.set_config(&both).is_ok() {
            self.own = Some(own);
        }
    }

    /// Ends the device's own network, and leaves the one it has joined be.
    pub fn close_own(&mut self) {
        if self.own.take().is_some() {
            esp_wifi_set_mode(MODE_STATION);
        }
    }

    #[cfg_attr(not(feature = "ethernet"), allow(unused_variables))]
    pub fn is_connected(&self, stack: Stack<'static>) -> bool {
        // On the other one now, it is not on the network that it was on.
        #[cfg(feature = "ethernet")]
        if self.on_cable || crate::wired::leads() {
            return self.on_cable && self.by_cable(stack).is_some();
        }
        self.controller.is_connected()
    }

    /// The address on a network that nobody has to choose: the one that a cable leads to.
    #[cfg(feature = "ethernet")]
    pub fn address(&mut self, stack: Stack<'static>) -> Option<[u8; 4]> {
        let address = self.by_cable(stack);
        self.on_cable |= address.is_some();
        address
    }
    /// The same without a cable: there is none.
    #[cfg(not(feature = "ethernet"))]
    pub fn address(&self, _stack: Stack<'static>) -> Option<[u8; 4]> {
        None
    }

    #[cfg(feature = "ethernet")]
    fn by_cable(&self, stack: Stack<'static>) -> Option<[u8; 4]> {
        let config = stack.config_v4().filter(|_| crate::wired::leads())?;
        // Not one that is left over from Wi-Fi.
        let ours = stack.hardware_address() == by_cable_address()?;
        (ours && stack.is_link_up()).then(|| config.address.address().octets())
    }

    /// Goes over to the cable. Fails if nobody there gives the device an address.
    #[cfg(feature = "ethernet")]
    async fn join_by_cable(&mut self, stack: Stack<'static>) -> Result<[u8; 4], ProvisionStatus> {
        // The radio has the air to itself then, for Bluetooth, say.
        let _ = with_timeout(Duration::from_secs(1), self.controller.disconnect_async()).await;
        for _ in 0..75 {
            if let Some(address) = self.address(stack) {
                return Ok(address);
            }
            embassy_time::Timer::after_millis(200).await;
        }
        crate::wired::doubt();
        Err(ProvisionStatus::NoAddress)
    }

    /// The radio, for sending to other devices with no network between.
    #[cfg(feature = "esp-now")]
    pub fn esp_now(&self) -> esp_radio::esp_now::EspNow {
        self.controller.esp_now()
    }

    /// The channel the radio is on.
    pub fn channel(&self) -> Option<u8> {
        self.controller.channel().ok().map(|(channel, _)| channel)
    }

    /// Goes to another channel. Not while on a network, or joining one.
    #[cfg(feature = "esp-now")]
    pub fn tune(&mut self, channel: u8) {
        if self.channel() != Some(channel) {
            let _ = self
                .controller
                .set_channel(channel, esp_radio::wifi::SecondaryChannel::None);
        }
    }

    /// Whether a network is there, on the channel the radio is on: a tenth of
    /// a second, where joining one that is not there takes the radio through
    /// all channels for seconds.
    #[cfg(feature = "esp-now")]
    pub async fn hears(&mut self, network: &Network) -> bool {
        let (Some(channel), Ok(ssid)) = (self.channel(), network.ssid.as_bytes().try_into()) else {
            return false;
        };
        let config = esp_radio::wifi::scan::ScanConfig::default()
            .with_ssid(ssid)
            .with_channel(channel)
            .with_max(1);
        let scan = self.controller.scan_async(&config);
        matches!(with_timeout(Duration::from_secs(2), scan).await, Ok(Ok(found)) if !found.is_empty())
    }

    /// Joins a network and waits for an address. On failure, says why in
    /// the terms the device reports to the browser.
    pub async fn join(
        &mut self,
        network: &Network,
        stack: Stack<'static>,
    ) -> Result<[u8; 4], ProvisionStatus> {
        #[cfg(feature = "ethernet")]
        {
            self.on_cable = false;
            if crate::wired::leads() {
                return self.join_by_cable(stack).await;
            }
            // It was set up over a cable, and knows no other network.
            if network.ssid.as_bytes() == hs_device::nearby::CABLE.as_bytes() {
                return Err(ProvisionStatus::NetworkNotFound);
            }
            // Somebody plugs a cable in meanwhile: that is better.
            let joining = self.join_wifi(network, stack);
            let joined = select(joining, crate::wired::changes_from(false)).await;
            return match joined {
                Either::First(joined) => joined,
                Either::Second(()) => self.join_by_cable(stack).await,
            };
        }
        #[cfg(not(feature = "ethernet"))]
        self.join_wifi(network, stack).await
    }

    async fn join_wifi(
        &mut self,
        network: &Network,
        stack: Stack<'static>,
    ) -> Result<[u8; 4], ProvisionStatus> {
        let secret = network.secret.expose();
        let authentication = if secret.is_empty() {
            AuthenticationMethodConfig::Open
        } else {
            AuthenticationMethodConfig::Wpa2Personal(
                secret
                    .try_into()
                    .map_err(|_| ProvisionStatus::AuthenticationFailed)?,
            )
        };
        let station = StationConfig::default()
            .with_ssid(
                network
                    .ssid
                    .as_bytes()
                    .try_into()
                    .map_err(|_| ProvisionStatus::NetworkNotFound)?,
            )
            .with_authentication(authentication);
        self.controller
            .set_config(&match &self.own {
                Some(own) => Config::AccessPointStation(station, own.clone()),
                None => Config::Station(station),
            })
            .map_err(|_| ProvisionStatus::NetworkNotFound)?;

        match with_timeout(Duration::from_secs(20), self.controller.connect_async()).await {
            Ok(Ok(_)) => {}
            Ok(Err(ConnectionError::Failed(info))) => {
                return Err(match info.reason {
                    DisconnectReason::AuthenticationFailed
                    | DisconnectReason::HandshakeTimeout
                    | DisconnectReason::FourWayHandshakeTimeout => {
                        ProvisionStatus::AuthenticationFailed
                    }
                    _ => ProvisionStatus::NetworkNotFound,
                });
            }
            _ => return Err(ProvisionStatus::NetworkNotFound),
        }

        with_timeout(Duration::from_secs(15), stack.wait_config_up())
            .await
            .map_err(|_| ProvisionStatus::NoAddress)?;
        stack
            .config_v4()
            .map(|config| config.address.address().octets())
            .ok_or(ProvisionStatus::NoAddress)
    }
}
