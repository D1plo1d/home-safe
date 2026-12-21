//! Runs the test control server and relay until killed, and writes where
//! they are, as JSON, to standard output:
//!
//!     cargo run -p hs-testcontrol -- [BIND_IP]
//!
//! `{"control": "http://IP:PORT", "controlKey": HEX, "relayRoots": HEX,
//! "authKey": "tskey-..."}`. For tests and trying things by hand only.

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let ip = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or([127, 0, 0, 1].into());
    let server = hs_testcontrol::Server::start(ip).await?;
    println!(
        "{}",
        serde_json::json!({
            "control": format!("http://{}", server.control),
            "controlKey": hs_testcontrol::hex(&server.control_public),
            "relayRoots": hs_testcontrol::hex(&hs_testcontrol::Server::relay_roots()),
            "authKey": hs_testcontrol::AUTH_KEY,
        })
    );
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}
