//! Being set up over Bluetooth: a service with one characteristic a request
//! is written to and one that notifies the answer (`hs_device::nearby`).
//!
//! The controller runs only while the device is waiting to be set up, and
//! gives its memory back afterwards: a browser's connection needs it.

use alloc::vec::Vec;

use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_sync_for_trouble::blocking_mutex::raw::NoopRawMutex;
use esp_hal::peripherals::BT;
use esp_radio::ble::controller::BleConnector;
use hs_device::nearby;
use trouble_host::prelude::*;

/// Whether to be there.
pub static OFFER: Signal<CriticalSectionRawMutex, bool> = Signal::new();
/// Values written by the phone, one at a time: the next is not taken until
/// this one has its verdict.
pub static WRITTEN: Channel<CriticalSectionRawMutex, Vec<u8>, 1> = Channel::new();
/// Whether the device took it.
pub static VERDICT: Signal<CriticalSectionRawMutex, bool> = Signal::new();
/// Notifications for the phone.
pub static NOTIFY: Channel<CriticalSectionRawMutex, Vec<u8>, 4> = Channel::new();

/// One phone at a time, with the two channels every connection has.
const CONNECTIONS: usize = 1;
const CHANNELS: usize = 2;
/// The rows of the attribute table: five for the name and appearance every
/// device must offer, one for the (empty) service every device must have,
/// and for this one, itself, two for the request and three for the reply.
const ATTRIBUTES: usize = 12;

const fn uuid(value: u128) -> Uuid {
    Uuid::new_long(value.to_le_bytes())
}

/// Runs for as long as the device does. `address` and `name` are what the
/// device is known by over Bluetooth while it waits.
#[embassy_executor::task]
pub async fn run(
    mut radio: BT<'static>,
    address: [u8; 6],
    name: [u8; nearby::LOCAL_NAME_LEN],
) -> ! {
    loop {
        while !OFFER.wait().await {}
        if let Ok(connector) = BleConnector::new(radio.reborrow(), Default::default()) {
            let withdrawn = async { while OFFER.wait().await {} };
            let _ = select(serve(connector, address, &name), withdrawn).await;
        }
    }
}

async fn serve(connector: BleConnector<'_>, address: [u8; 6], name: &[u8]) {
    let controller: ExternalController<_, 8> = ExternalController::new(connector);
    let mut resources: HostResources<_, DefaultPacketPool, CONNECTIONS, CHANNELS> =
        HostResources::new();
    let stack = trouble_host::new(controller, &mut resources)
        .set_random_address(Address::random(address))
        .build();
    let mut runner = stack.runner();
    let mut peripheral = stack.peripheral();

    // Neither characteristic keeps anything: writes are passed on, and
    // notifications are made for the phone they go to.
    let (mut nothing, mut nothing_either) = ([0u8; 1], [0u8; 1]);

    let mut table: AttributeTable<'_, NoopRawMutex, ATTRIBUTES> = AttributeTable::new();
    let mut access = table.add_service(Service::new(0x1800u16));
    let _ = access.add_characteristic_ro(0x2a00u16, name);
    let _ = access.add_characteristic_ro(0x2a01u16, &[0u8, 0]);
    access.build();
    table.add_service(Service::new(0x1801u16)).build();
    let mut service = table.add_service(Service::new(uuid(nearby::BLUETOOTH_SERVICE)));
    let request: Characteristic<[u8; 1]> = service
        .add_characteristic(
            uuid(nearby::BLUETOOTH_REQUEST),
            &[CharacteristicProp::Write],
            [0u8; 1],
            &mut nothing[..],
        )
        .build();
    let reply: Characteristic<[u8; 1]> = service
        .add_characteristic(
            uuid(nearby::BLUETOOTH_REPLY),
            &[CharacteristicProp::Notify],
            [0u8; 1],
            &mut nothing_either[..],
        )
        .build();
    service.build();
    let server =
        AttributeServer::<NoopRawMutex, DefaultPacketPool, ATTRIBUTES, CONNECTIONS>::new(table);

    // The name goes in the answer to a scan: beside the service it would
    // not fit.
    let (mut advert, mut scan) = ([0u8; 31], [0u8; 31]);
    let service_uuid = nearby::BLUETOOTH_SERVICE.to_le_bytes();
    let (Ok(advert_len), Ok(scan_len)) = (
        AdStructure::encode_slice(
            &[
                AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
                AdStructure::CompleteServiceUuids128(&[service_uuid]),
            ],
            &mut advert,
        ),
        AdStructure::encode_slice(&[AdStructure::CompleteLocalName(name)], &mut scan),
    ) else {
        return;
    };

    let phones = async {
        loop {
            let advertisement = Advertisement::ConnectableScannableUndirected {
                adv_data: &advert[..advert_len],
                scan_data: &scan[..scan_len],
            };
            let Ok(advertiser) = peripheral
                .advertise(&Default::default(), advertisement)
                .await
            else {
                return;
            };
            let Ok(phone) = advertiser.accept().await else {
                continue;
            };
            let Ok(phone) = phone.with_attribute_server(&server) else {
                continue;
            };
            // What was meant for the last phone is no use to this one.
            while NOTIFY.try_receive().is_ok() {}
            loop {
                match select(phone.next(), NOTIFY.receive()).await {
                    Either::First(GattConnectionEvent::Disconnected { .. }) => break,
                    Either::First(GattConnectionEvent::Gatt {
                        event: GattEvent::Write(write),
                    }) if write.handle() == request.handle => {
                        let value = write.with_data(|_, bytes| bytes.to_vec());
                        VERDICT.reset();
                        WRITTEN.send(value).await;
                        let answer = if VERDICT.wait().await {
                            write.accept_unprocessed()
                        } else {
                            write.reject(AttErrorCode::VALUE_NOT_ALLOWED)
                        };
                        if let Ok(answer) = answer {
                            answer.send().await;
                        }
                    }
                    // Discovery, subscribing and the rest: the server's.
                    Either::First(GattConnectionEvent::Gatt { event }) => {
                        if let Ok(answer) = event.accept() {
                            answer.send().await;
                        }
                    }
                    Either::First(_) => {}
                    Either::Second(value) => {
                        let _ = reply.notify_raw(&phone, &value, false).await;
                    }
                }
            }
        }
    };
    let _ = select(runner.run(), phones).await;
}
