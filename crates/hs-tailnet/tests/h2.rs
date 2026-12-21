//! The HTTP/2 client against the `h2` crate's server: a long streamed
//! body that only arrives if window updates go out, status codes, pings.

use hs_tailnet::h2::{Client, Event};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BODY: usize = 300_000;

async fn server(io: tokio::io::DuplexStream) {
    let mut conn = h2::server::handshake(io).await.unwrap();
    let mut n = 0;
    while let Some(request) = conn.accept().await {
        let (request, mut respond) = request.unwrap();
        let mut body = request.into_body();
        let mut got = vec![];
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            got.extend_from_slice(&chunk);
        }
        n += 1;
        if n == 1 {
            assert_eq!(request_path(&got), "map request");
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            tokio::spawn(async move {
                let mut sent = 0;
                while sent < BODY {
                    let len = 7000.min(BODY - sent);
                    let chunk: Vec<u8> = (sent..sent + len).map(|i| i as u8).collect();
                    send.reserve_capacity(len);
                    while send.capacity() < len {
                        std::future::poll_fn(|cx| send.poll_capacity(cx))
                            .await
                            .unwrap()
                            .unwrap();
                    }
                    send.send_data(chunk.into(), sent + len == BODY).unwrap();
                    sent += len;
                }
            });
        } else {
            let response = http::Response::builder().status(403).body(()).unwrap();
            respond.send_response(response, true).unwrap();
        }
    }
}

fn request_path(body: &[u8]) -> &str {
    std::str::from_utf8(body).unwrap()
}

#[tokio::test]
async fn streams_a_long_body_and_reads_statuses() {
    let (ours, theirs) = tokio::io::duplex(4096);
    tokio::spawn(server(theirs));
    let (mut rd, mut wr) = tokio::io::split(ours);
    let mut client = Client::new();
    let mut out = vec![0u8; 1024];
    let n = client.start(&mut out).unwrap();
    wr.write_all(&out[..n]).await.unwrap();
    let (stream, n) = client.post("control", "/machine/map", &mut out).unwrap();
    wr.write_all(&out[..n]).await.unwrap();
    let n = client.body(stream, b"map request", true, &mut out).unwrap();
    wr.write_all(&out[..n]).await.unwrap();

    let mut statuses = vec![];
    let mut body = vec![];
    let mut ended = vec![];
    let mut buf = vec![0u8; 1500];
    let mut second_sent = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while ended.len() < 2 {
        let n = tokio::time::timeout_at(deadline, rd.read(&mut buf))
            .await
            .expect("server keeps sending")
            .unwrap();
        assert!(n > 0);
        client.read(&buf[..n], &mut |e| match e {
            Event::Status(s, code) => statuses.push((s, code)),
            Event::Data(_, d) => body.extend_from_slice(d),
            Event::End(s) => ended.push(s),
            other => panic!("{other:?}"),
        });
        if client.owes() {
            let n = client.owed(&mut out).unwrap();
            wr.write_all(&out[..n]).await.unwrap();
        }
        if ended.len() == 1 && !second_sent {
            second_sent = true;
            let (s2, n) = client
                .post("control", "/machine/register", &mut out)
                .unwrap();
            wr.write_all(&out[..n]).await.unwrap();
            let n = client.body(s2, b"x", true, &mut out).unwrap();
            wr.write_all(&out[..n]).await.unwrap();
        }
    }
    assert_eq!(statuses, vec![(1, 200), (3, 403)]);
    assert_eq!(body.len(), BODY);
    assert!(body.iter().enumerate().all(|(i, &b)| b == i as u8));
    assert_eq!(ended, vec![1, 3]);
}
