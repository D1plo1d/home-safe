//! The USB network adapter that a device can be (`hs-usbnet`), plugged into a real Linux.
//!
//! The USB part of a chip is stood in for by USB/IP, which carries what goes over a USB cable
//! over TCP: Linux has the other end of it in its kernel, and takes what comes that way for a
//! device in a socket. So its own `cdc_ncm` says whether the descriptors are in order, what it
//! calls the adapter, and whether frames arrive. `run.sh` starts one in QEMU.
//!
//! Once that Linux has got an address, this fetches a file from it and gives it one, over
//! TCP, as a product would with a printer.

mod bus;

use std::time::Instant;

use embassy_executor::Spawner;
use embassy_futures::select::{Either, select};
use embassy_net::tcp::TcpSocket;
use embassy_net::{Stack, StackResources};
use embassy_time::{Duration, Timer, with_timeout};
use hs_usbnet::net::{HOST, config, serve};
use hs_usbnet::{Ends, Name, adapter};

const NAME: Name = Name {
    numbers: (0x1209, 0x0001),
    maker: "Home Secure",
    product: "Home Secure Relay",
};
/// As much as a print file of some minutes.
const SENDS: usize = 3 << 20;

fn byte(i: usize) -> u8 {
    (i.wrapping_mul(2_654_435_761) >> 13) as u8
}

/// Asks what a printer's `/file` is, and takes it in.
async fn fetch(stack: Stack<'static>) -> Option<Vec<u8>> {
    let (mut rx, mut tx) = (vec![0; 16384], vec![0; 4096]);
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_timeout(Some(Duration::from_secs(20)));
    socket.connect((HOST, 7125)).await.ok()?;
    let mut ask = &b"GET /file HTTP/1.0\r\n\r\n"[..];
    while !ask.is_empty() {
        let n = socket.write(ask).await.ok()?;
        ask = &ask[n..];
    }
    let (mut got, mut piece) = (Vec::new(), vec![0; 4096]);
    loop {
        match socket.read(&mut piece).await.ok()? {
            0 => break,
            n => got.extend_from_slice(&piece[..n]),
        }
    }
    let body = got.windows(4).position(|end| end == b"\r\n\r\n")? + 4;
    Some(got.split_off(body))
}

/// Gives it a file.
async fn give(stack: Stack<'static>, bytes: &[u8]) -> Option<()> {
    let (mut rx, mut tx) = (vec![0; 1024], vec![0; 16384]);
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    socket.set_timeout(Some(Duration::from_secs(20)));
    socket.connect((HOST, 7126)).await.ok()?;
    let mut left = bytes;
    while !left.is_empty() {
        let n = socket.write(left).await.ok()?;
        left = &left[n..];
    }
    socket.close();
    socket.flush().await.ok()
}

async fn all(spawner: Spawner) -> Result<(), String> {
    let (bus, port) = bus::listen();
    // A chip has four addresses of its own from Espressif's; this is one like them.
    let (runs, device) = adapter(bus, NAME, Ends::of([0x40, 0x4c, 0xca, 0x51, 0x0a, 0x07]));
    let resources = Box::leak(Box::new(StackResources::<4>::new()));
    let (stack, mut runner) = embassy_net::new(device, config(), resources, 7);
    spawner.spawn(address(stack).map_err(|_| "no room")?);
    println!("usb-cable: ready on {port}");
    let network = select(runs, runner.run());
    let works = async {
        with_timeout(Duration::from_secs(150), stack.wait_link_up())
            .await
            .map_err(|_| "Linux did not switch the adapter on")?;
        println!("usb-cable: the link is up");
        let mut file = None;
        for _ in 0..120 {
            file = fetch(stack).await;
            if file.is_some() {
                break;
            }
            Timer::after(Duration::from_millis(500)).await;
        }
        let file = file.ok_or("nothing was fetched")?;
        if file.len() != 1 << 20 || !file.iter().enumerate().all(|(i, b)| *b == (i / 512) as u8) {
            return Err(format!("the file came out wrong: {} bytes", file.len()));
        }
        println!("usb-cable: fetched {} bytes", file.len());
        let bytes: Vec<u8> = (0..SENDS).map(byte).collect();
        let since = Instant::now();
        give(stack, &bytes).await.ok_or("nothing was given")?;
        println!("usb-cable: gave {SENDS} bytes in {:?}", since.elapsed());
        let sum = bytes.iter().map(|b| u64::from(*b)).sum::<u64>();
        println!("usb-cable: they add up to {sum}");
        // For the last of it to arrive.
        Timer::after(Duration::from_secs(2)).await;
        Ok(())
    };
    match select(network, works).await {
        Either::First(_) => Err("the adapter ended".into()),
        Either::Second(done) => done,
    }
}

#[embassy_executor::task]
async fn address(stack: Stack<'static>) {
    serve(stack).await
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let code = match all(spawner).await {
        Ok(()) => 0,
        Err(why) => {
            println!("usb-cable: {why}");
            1
        }
    };
    std::process::exit(code);
}
