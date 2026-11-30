//! A regular clearnet iroh peer that dials the Tor peer through the shared relay.
//!
//! It only knows the Tor peer's endpoint id and the relay's clearnet URL. The
//! relay routes our packets to the Tor peer's relay connection, which arrived
//! over the onion service.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl};
use tracing::info;

const ALPN: &[u8] = b"iroh-tor-test/echo/0";

#[derive(Parser, Debug)]
struct Args {
    /// Endpoint id printed by the tor peer.
    #[arg(long)]
    endpoint_id: EndpointId,
    /// The relay's clearnet URL.
    #[arg(long)]
    relay_url: RelayUrl,
    /// Number of echo round trips to run.
    #[arg(long, default_value_t = 5)]
    count: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    // The test relay runs without a QUIC address discovery server.
    let relay_map = RelayMap::from(RelayConfig::new(args.relay_url.clone(), None));
    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_address_lookup()
        .relay_mode(RelayMode::Custom(relay_map))
        .bind()
        .await?;
    endpoint.online().await;
    info!(id = %endpoint.id(), "clear peer online");

    let addr = EndpointAddr::new(args.endpoint_id).with_relay_url(args.relay_url);
    let start = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(120), endpoint.connect(addr, ALPN))
        .await
        .context("connect timed out")??;
    info!(elapsed = ?start.elapsed(), "connected to tor peer");

    for i in 0..args.count {
        let msg = format!("hello #{i} from clearnet");
        let start = Instant::now();
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(msg.as_bytes()).await?;
        send.finish()?;
        let reply = recv.read_to_end(64 * 1024).await?;
        let reply = String::from_utf8(reply)?;
        ensure!(
            reply == format!("tor-peer echo: {msg}"),
            "unexpected reply: {reply:?}"
        );
        println!("{reply}  (rtt {:?})", start.elapsed());
    }

    for path in conn.paths().iter() {
        println!(
            "path: {:?} selected={} relay={} rtt={:?}",
            path.remote_addr(),
            path.is_selected(),
            path.is_relay(),
            path.rtt()
        );
    }

    conn.close(0u32.into(), b"done");
    endpoint.close().await;
    println!("OK: {} round trips succeeded", args.count);
    Ok(())
}
