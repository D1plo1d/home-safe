//! The device's Tailscale node and Tailscale's own Rust client (standing
//! in for a phone with Tailscale) join the test tailnet; the phone sends
//! UDP to the device's server port and the device answers. tailscale-rs
//! only uses relays, so this goes through the DERP relay both ways, with
//! the device checking the relay's RSA certificate.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use hs_tailnet::node::{Conn, Keys, Node, Out};
use hs_testcontrol::{AUTH_KEY, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

type Device = Node<16, 8>;

enum Event {
    Tcp(Conn, Vec<u8>),
    Closed(Conn),
    Connected(Conn, mpsc::UnboundedSender<Vec<u8>>),
    Failed(Conn),
}

/// Runs the device's node over real sockets, answering each datagram for
/// its server port with "echo: " and the datagram.
async fn run_device(server: Server) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut node: Box<Device> = Box::new(Node::empty());
    let keys = Keys {
        machine: [81; 32],
        node: [82; 32],
        disco: [83; 32],
    };
    let control_key = server.control_public;
    node.configure(
        keys,
        "greenhouse-1",
        130,
        443,
        &server.control.ip().to_string(),
        server.control.port(),
        &control_key,
        Some(AUTH_KEY),
    );
    node.set_lan([127, 0, 0, 1], udp.local_addr().unwrap().port());
    let roots_bytes = Server::relay_roots();
    let (events_tx, mut events) = mpsc::unbounded_channel::<Event>();
    let mut writers: HashMap<u8, mpsc::UnboundedSender<Vec<u8>>> = HashMap::new();
    let start = Instant::now();
    let mut counter = 0u64;
    let mut rand = move |b: &mut [u8]| {
        for x in b {
            counter = counter
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *x = (counter >> 33) as u8;
        }
    };
    let conn_id = |c: Conn| match c {
        Conn::Control => 0u8,
        Conn::Relay => 1u8,
    };
    let mut buf = vec![0u8; 2000];
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    loop {
        let now = start.elapsed().as_millis() as u64;
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        while let Some(want) = node.wants(now) {
            let tx = events_tx.clone();
            let addr = SocketAddr::from((
                want.ipv4.map(Ipv4Addr::from).unwrap_or(Ipv4Addr::LOCALHOST),
                want.port,
            ));
            let conn = want.conn;
            tokio::spawn(async move {
                let Ok(tcp) = TcpStream::connect(addr).await else {
                    let _ = tx.send(Event::Failed(conn));
                    return;
                };
                let (mut rd, mut wr) = tcp.into_split();
                let (wtx, mut wrx) = mpsc::unbounded_channel::<Vec<u8>>();
                let _ = tx.send(Event::Connected(conn, wtx));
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
                            let _ = tx.send(Event::Closed(conn));
                            return;
                        }
                        Ok(n) => {
                            let _ = tx.send(Event::Tcp(conn, b[..n].to_vec()));
                        }
                    }
                }
            });
        }
        let mut outs: Vec<(Option<u8>, Option<SocketAddr>, Vec<u8>)> = vec![];
        let mut inner: Vec<([u8; 4], u16, Vec<u8>)> = vec![];
        let mut sink = |o: Out<'_>| match o {
            Out::Udp { to, bytes } => {
                outs.push((None, Some(SocketAddr::from((to.0, to.1))), bytes.to_vec()))
            }
            Out::Tcp { conn, bytes } => outs.push((Some(conn_id(conn)), None, bytes.to_vec())),
            Out::Inner {
                from,
                port,
                payload,
            } => inner.push((from, port, payload.to_vec())),
        };
        tokio::select! {
            r = udp.recv_from(&mut buf) => {
                let (n, from) = r.unwrap();
                let SocketAddr::V4(v4) = from else { continue };
                node.udp(now, (v4.ip().octets(), v4.port()), &mut buf[..n], &mut rand, &mut sink);
            }
            e = events.recv() => match e.unwrap() {
                Event::Connected(conn, w) => {
                    writers.insert(conn_id(conn), w);
                    node.connected(conn, now, &mut rand, &mut sink);
                }
                Event::Failed(conn) | Event::Closed(conn) => {
                    writers.remove(&conn_id(conn));
                    node.closed(conn, now);
                }
                Event::Tcp(conn, bytes) => {
                    let roots = [hs_chain::Anchors::new(&roots_bytes).unwrap()];
                    if !node.tcp(conn, now, unix, &bytes, &roots, &mut rand, &mut sink) {
                        writers.remove(&conn_id(conn));
                    }
                }
            },
            _ = tick.tick() => node.tick(now, &mut rand, &mut sink),
        }
        let _ = &mut sink;
        for (from, port, payload) in inner {
            let mut answer = b"echo: ".to_vec();
            answer.extend_from_slice(&payload);
            let mut sink2 = |o: Out<'_>| match o {
                Out::Udp { to, bytes } => {
                    outs.push((None, Some(SocketAddr::from((to.0, to.1))), bytes.to_vec()))
                }
                Out::Tcp { conn, bytes } => outs.push((Some(conn_id(conn)), None, bytes.to_vec())),
                Out::Inner { .. } => {}
            };
            let unix_nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64;
            node.send(now, unix_nanos, from, port, &answer, &mut rand, &mut sink2);
        }
        for (conn, to, bytes) in outs {
            match (conn, to) {
                (Some(c), _) => {
                    if let Some(w) = writers.get(&c) {
                        let _ = w.send(bytes);
                    }
                }
                (None, Some(to)) => {
                    let _ = udp.send_to(&bytes, to).await;
                }
                _ => {}
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tailscale_client_reaches_the_device_through_the_relay() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    // tailscale-rs's TLS wants a process-wide provider.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = Server::start([127, 0, 0, 1].into()).await.unwrap();
    tokio::spawn(run_device(server.clone()));

    // The device joins with the auth key.
    let deadline = Instant::now() + Duration::from_secs(30);
    let device_ip = loop {
        if let Some(n) = server
            .nodes()
            .iter()
            .find(|n| n.hostname == "greenhouse-1" && n.authorized && n.home_derp == 1)
        {
            break n.ip;
        }
        assert!(
            Instant::now() < deadline,
            "the device joined and chose a relay: {:?}",
            server.nodes()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // The phone: Tailscale's own client.
    let dir = std::env::temp_dir().join(format!("hs-phone-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut config = tailscale::Config::default_with_key_file(dir.join("keys.json"))
        .await
        .unwrap();
    config.control_server_url = format!("http://{}", server.control).parse().unwrap();
    config.requested_hostname = Some("phone".into());
    eprintln!("device joined at {device_ip}");
    let phone = tokio::time::timeout(
        Duration::from_secs(30),
        tailscale::Device::new(&config, Some(AUTH_KEY.into())),
    )
    .await
    .expect("the phone starts in time")
    .expect("the phone joins");
    let phone_ip = tokio::time::timeout(Duration::from_secs(20), phone.ipv4_addr())
        .await
        .unwrap()
        .unwrap();
    eprintln!("phone at {phone_ip}");
    let socket = phone.udp_bind((phone_ip, 50000).into()).await.unwrap();

    // Send until the answer comes: the first datagrams wait for the
    // WireGuard handshake. One task receives the whole time (a receive
    // given up on can lose a datagram).
    let socket = std::sync::Arc::new(socket);
    let (got_tx, mut got) = mpsc::unbounded_channel();
    let receiver = socket.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((from, n)) = receiver.recv_from(&mut buf).await {
            let _ = got_tx.send((from, buf[..n].to_vec()));
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        socket
            .send_to((device_ip, 443).into(), b"hello device")
            .await
            .unwrap();
        if let Ok(Some((from, data))) =
            tokio::time::timeout(Duration::from_millis(500), got.recv()).await
        {
            assert_eq!(from, SocketAddr::from((device_ip, 443)));
            assert_eq!(&data[..], b"echo: hello device");
            break;
        }
        assert!(Instant::now() < deadline, "the device answered");
    }
}
