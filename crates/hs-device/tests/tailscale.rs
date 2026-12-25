//! A device on a tailnet: the owner turns Tailscale on, someone approves
//! the device at the address it gives, it joins and says its tailnet
//! address; Tailscale's own Rust client (a phone with Tailscale) then
//! completes a QUIC handshake with the device through the relay; the owner
//! turns Tailscale off and the device leaves. Real sockets, the test
//! control server and relay from `hs-testcontrol`.

mod asking;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant as Clock};

use asking::{Ask, Status, ask as request, said, told};
use hs_crypto::identity::Fingerprint;
use hs_device::proto::app::{AddressHost, Tailscale, TailscaleOn, TailscaleState};
use hs_device::tailnet::TcpConn;
use hs_device::{Action, Device, Instant, Network, State};
use hs_provision::{Hostname, Ssid, WifiSecret};
use hs_testcontrol::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};

const OWNER: Fingerprint = Fingerprint([5; 32]);

fn entropy(dest: &mut [u8]) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0x1234_5678);
    for byte in dest {
        let n = NEXT.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        *byte = (n >> 29) as u8;
    }
}

type Request = (Option<Fingerprint>, Vec<u8>, oneshot::Sender<Vec<u8>>);

enum Tcp {
    Connected(TcpConn, mpsc::UnboundedSender<Vec<u8>>),
    Data(TcpConn, Vec<u8>),
    Closed(TcpConn),
}

/// Runs a provisioned device on its own thread, over real sockets.
/// Returns where its UDP port is and a way to make app requests.
fn spawn_device(relay_roots: Vec<u8>) -> (SocketAddr, mpsc::UnboundedSender<Request>) {
    let (requests_tx, mut requests) = mpsc::unbounded_channel::<Request>();
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = udp.local_addr().unwrap().port();
            addr_tx.send(udp.local_addr().unwrap()).unwrap();
            let stored = State {
                network: Some(Network {
                    ssid: Ssid::new(b"Attic Network").unwrap(),
                    secret: WifiSecret::new(b"correct horse battery").unwrap(),
                    hostname: Hostname::new("greenhouse-1").unwrap(),
                }),
                users: vec![OWNER],
                ..State::default()
            }
            .to_bytes();
            let start = Clock::now();
            let now = || Instant::from_micros(start.elapsed().as_micros() as u64 + 1_000_000);
            let mut device: Device<SocketAddr> =
                Device::new(&[3; 32], Some(&stored), b"<p>app</p>", entropy, 2);
            let unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            device.set_unix_time(now(), unix);
            device.network_joined(now(), [127, 0, 0, 1], port);
            device.set_tailnet_roots(relay_roots);
            let (tcp_tx, mut tcp) = mpsc::unbounded_channel::<Tcp>();
            let mut writers: std::collections::HashMap<u8, mpsc::UnboundedSender<Vec<u8>>> =
                Default::default();
            let id = |c: TcpConn| c as u8;
            let mut buf = vec![0u8; 2048];
            loop {
                let wait = device
                    .poll_timeout()
                    .map(|t| Duration::from_micros(t.as_micros().saturating_sub(now().as_micros())))
                    .unwrap_or(Duration::from_millis(100))
                    .min(Duration::from_millis(100));
                tokio::select! {
                    r = udp.recv_from(&mut buf) => {
                        let (n, from) = r.unwrap();
                        device.handle_udp(now(), from, &mut buf[..n]);
                    }
                    t = tcp.recv() => match t.unwrap() {
                        Tcp::Connected(conn, w) => {
                            writers.insert(id(conn), w);
                            device.tcp_connected(now(), conn);
                        }
                        Tcp::Data(conn, bytes) => device.tcp_received(now(), conn, &bytes),
                        Tcp::Closed(conn) => {
                            writers.remove(&id(conn));
                            device.tcp_closed(now(), conn);
                        }
                    },
                    r = requests.recv() => {
                        // The test is over.
                        let Some((user, request, reply)) = r else { return };
                        let _ = reply.send(device.request_from(user.as_ref(), &request));
                    }
                    _ = tokio::time::sleep(wait) => device.handle_timeout(now()),
                }
                while let Some(action) = device.poll_action() {
                    match action {
                        Action::Connect {
                            conn, ipv4, port, ..
                        } => {
                            let tx = tcp_tx.clone();
                            let addr = SocketAddr::from((
                                ipv4.map(Ipv4Addr::from).unwrap_or(Ipv4Addr::LOCALHOST),
                                port,
                            ));
                            tokio::spawn(async move {
                                let Ok(stream) = TcpStream::connect(addr).await else {
                                    let _ = tx.send(Tcp::Closed(conn));
                                    return;
                                };
                                let (mut rd, mut wr) = stream.into_split();
                                let (wtx, mut wrx) = mpsc::unbounded_channel::<Vec<u8>>();
                                let _ = tx.send(Tcp::Connected(conn, wtx));
                                tokio::spawn(async move {
                                    while let Some(b) = wrx.recv().await {
                                        if wr.write_all(&b).await.is_err() {
                                            return;
                                        }
                                    }
                                });
                                let mut b = vec![0u8; 4096];
                                loop {
                                    match rd.read(&mut b).await {
                                        Ok(0) | Err(_) => {
                                            let _ = tx.send(Tcp::Closed(conn));
                                            return;
                                        }
                                        Ok(n) => {
                                            let _ = tx.send(Tcp::Data(conn, b[..n].to_vec()));
                                        }
                                    }
                                }
                            });
                        }
                        Action::Close(conn) => {
                            writers.remove(&id(conn));
                        }
                        _ => {}
                    }
                }
                while let Some((conn, bytes)) = device.poll_tcp() {
                    if let Some(w) = writers.get(&id(conn)) {
                        let _ = w.send(bytes);
                    }
                }
                let mut out = vec![0u8; 2048];
                while let Some((n, to)) = device.poll_udp(now(), &mut out) {
                    let _ = udp.send_to(&out[..n], to).await;
                }
            }
        });
    });
    (addr_rx.recv().unwrap(), requests_tx)
}

async fn ask(
    device: &mpsc::UnboundedSender<Request>,
    user: Option<Fingerprint>,
    request: &[u8],
) -> Vec<u8> {
    let (tx, rx) = oneshot::channel();
    device.send((user, request.to_vec(), tx)).unwrap();
    rx.await.unwrap()
}

/// Asks for the Tailscale state until `done` says it is the one wanted.
async fn until(
    device: &mpsc::UnboundedSender<Request>,
    what: &str,
    done: impl Fn(&Tailscale<'_>) -> bool,
) -> Vec<u8> {
    let deadline = Clock::now() + Duration::from_secs(30);
    loop {
        let status = ask(device, Some(OWNER), &request(Ask::Tailscale)).await;
        if done(&told!(Tailscale, &status)) {
            return status;
        }
        assert!(Clock::now() < deadline, "{what}: last {status:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn turn_on(server: &Server, auth: &str) -> Vec<u8> {
    let host = server.control.ip().to_string();
    request(Ask::TailscaleOn(TailscaleOn {
        host: &host,
        port: server.control.port().into(),
        control_key: &server.control_public,
        auth_key: auth,
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_joins_a_tailnet_is_reached_through_it_and_leaves() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = Server::start([127, 0, 0, 1].into()).await.unwrap();
    let (local, device) = spawn_device(Server::relay_roots());

    // Off at first; only the owner may turn it on.
    let status = ask(&device, Some(OWNER), &request(Ask::Tailscale)).await;
    assert_eq!(told!(Tailscale, &status).state, TailscaleState::OFF);
    assert_eq!(
        ask(&device, Some(Fingerprint([6; 32])), &turn_on(&server, "")).await,
        said(Status::NOT_OWNER)
    );

    // On, without an auth key: an address to approve the device at.
    let reply = ask(&device, Some(OWNER), &turn_on(&server, "")).await;
    assert_ne!(told!(Tailscale, &reply).state, TailscaleState::OFF);
    let status = until(&device, "a sign-in address", |s| {
        s.state == TailscaleState::SIGN_IN
    })
    .await;
    let url = told!(Tailscale, &status).sign_in_url;
    assert!(
        url.starts_with(&format!("http://{}/a/", server.control)),
        "{url}"
    );

    // Someone opens it and presses Approve, as in a browser.
    let path = url
        .split_once("/a/")
        .map(|(_, id)| format!("/a/{id}/approve"))
        .unwrap();
    let mut http = TcpStream::connect(server.control).await.unwrap();
    http.write_all(
        format!("POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut page = String::new();
    http.read_to_string(&mut page).await.unwrap();
    assert!(page.contains("Approved"), "{page}");

    // Joined, with a relay.
    let status = until(&device, "joined with a relay", |s| {
        s.state == TailscaleState::JOINED && s.relay_region == 1
    })
    .await;
    let joined = told!(Tailscale, &status);
    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(joined.ipv4).unwrap());
    let name = joined.name;
    assert_eq!(name, "greenhouse-1.test.ts.net");
    assert!(server.nodes().iter().any(|n| n.ip == ip && n.authorized));

    // The device lists its tailnet address and name with the rest.
    let addresses = ask(&device, Some(OWNER), &request(Ask::Addresses)).await;
    let there = |addresses: &[u8], host: AddressHost<'_>| {
        let mut all = told!(Addresses, addresses).address.iter();
        all.any(|address| address.host == Some(host))
    };
    assert!(there(&addresses, AddressHost::Ipv4(&ip.octets())));
    assert!(there(&addresses, AddressHost::Name(name)));

    // A phone with Tailscale: QUIC to the device's tailnet address (at its
    // own port, 443 on a real device), through the relay, as a browser's
    // WebTransport would start.
    let dir = std::env::temp_dir().join(format!("hs-device-phone-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut config = tailscale::Config::default_with_key_file(dir.join("keys.json"))
        .await
        .unwrap();
    config.control_server_url = format!("http://{}", server.control).parse().unwrap();
    config.requested_hostname = Some("phone".into());
    let phone = tokio::time::timeout(
        Duration::from_secs(30),
        tailscale::Device::new(&config, Some(hs_testcontrol::AUTH_KEY.into())),
    )
    .await
    .unwrap()
    .unwrap();
    let phone_ip = tokio::time::timeout(Duration::from_secs(20), phone.ipv4_addr())
        .await
        .unwrap()
        .unwrap();
    let socket = Arc::new(phone.udp_bind((phone_ip, 51000).into()).await.unwrap());
    let (got_tx, mut got) = mpsc::unbounded_channel();
    let receiver = socket.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((_, n)) = receiver.recv_from(&mut buf).await {
            let _ = got_tx.send(buf[..n].to_vec());
        }
    });
    static H3: [&[u8]; 1] = [b"h3"];
    let mut quic_config = embedded_quic::Config::new(&H3);
    quic_config.peer_auth = embedded_quic::PeerAuth::AnyX509Server;
    let quic_config: &'static embedded_quic::Config<'static> = Box::leak(Box::new(quic_config));
    let mut conn = embedded_quic::Connection::<'static, 16, 2048, 64, 4096>::new_boxed();
    let start = Clock::now();
    let qnow = || embedded_quic::Instant::from_micros(start.elapsed().as_micros() as u64 + 1);
    conn.connect(quic_config, qnow(), |b: &mut [u8]| entropy(b))
        .unwrap();
    let deadline = Clock::now() + Duration::from_secs(30);
    let mut connected = false;
    let mut out = vec![0u8; 1500];
    while !connected {
        while let Some(n) = conn.poll_transmit(qnow(), &mut out) {
            socket
                .send_to((ip, local.port()).into(), &out[..n])
                .await
                .unwrap();
        }
        if let Ok(Some(mut packet)) =
            tokio::time::timeout(Duration::from_millis(200), got.recv()).await
        {
            conn.handle_datagram(qnow(), &mut packet);
        }
        if conn
            .poll_timeout()
            .is_some_and(|t| t.as_micros() <= qnow().as_micros())
        {
            conn.handle_timeout(qnow());
        }
        while let Some(event) = conn.poll_event() {
            if matches!(event, embedded_quic::Event::Connected) {
                connected = true;
            }
        }
        assert!(
            Clock::now() < deadline,
            "a QUIC handshake through the tailnet"
        );
    }

    // Off: the device logs out and is gone from the tailnet.
    let status = ask(&device, Some(OWNER), &request(Ask::TailscaleOff)).await;
    assert_eq!(told!(Tailscale, &status).state, TailscaleState::OFF);
    let deadline = Clock::now() + Duration::from_secs(15);
    while server.nodes().iter().any(|n| n.ip == ip) {
        assert!(Clock::now() < deadline, "the device left the tailnet");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let addresses = ask(&device, Some(OWNER), &request(Ask::Addresses)).await;
    assert!(!there(&addresses, AddressHost::Ipv4(&ip.octets())));
}
