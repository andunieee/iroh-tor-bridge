//! A regular clearnet iroh peer that can dial the Tor peer, or wait for the Tor
//! peer to dial it, through the shared relay.
//!
//! It only knows endpoint ids and the relay's clearnet URL. The relay routes
//! packets between the two peers, so neither side needs a direct path to the
//! other.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl};
use tracing::{info, warn};

const ALPN: &[u8] = b"iroh-tor-bridge/echo/0";

#[derive(Parser, Debug)]
struct Args {
    /// Endpoint id printed by the tor peer.
    #[arg(long, required_unless_present = "listen")]
    endpoint_id: Option<EndpointId>,
    /// The relay's clearnet URL.
    #[arg(long)]
    relay_url: RelayUrl,
    /// Wait for the tor peer to connect instead of dialing it.
    #[arg(long)]
    listen: bool,
    /// Number of echo round trips to run.
    #[arg(long, default_value_t = 5)]
    count: usize,
}

fn relay_map(relay_url: RelayUrl) -> RelayMap {
    // The relay runs without a QUIC address discovery server.
    RelayMap::from(RelayConfig::new(relay_url, None))
}

async fn bind(relay_url: RelayUrl) -> Result<Endpoint> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_address_lookup()
        .relay_mode(RelayMode::Custom(relay_map(relay_url)))
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    endpoint.online().await;
    Ok(endpoint)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();

    let endpoint = bind(args.relay_url.clone()).await?;
    info!(id = %endpoint.id(), "clear peer online");

    if args.listen {
        println!();
        println!("clear peer endpoint id: {}", endpoint.id());
        println!("call it from the tor peer with:");
        println!(
            "  cargo run -p tor-peer -- --relay-onion <onion-url> --relay-clearnet {} --dial {}",
            args.relay_url,
            endpoint.id()
        );
        println!();

        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        if let Err(err) = serve_echo(conn).await {
                            warn!("connection error: {err:#}");
                        }
                    }
                    Err(err) => warn!("incoming failed: {err:#}"),
                }
            });
        }
        endpoint.close().await;
        return Ok(());
    }

    let target = args
        .endpoint_id
        .context("--endpoint-id is required unless --listen is set")?;
    let addr = EndpointAddr::new(target).with_relay_url(args.relay_url);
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

async fn serve_echo(conn: Connection) -> Result<()> {
    let remote = conn.remote_id();
    info!(%remote, "accepted connection from tor peer");
    loop {
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(streams) => streams,
            Err(err) => {
                info!(%remote, "connection closed: {err}");
                return Ok(());
            }
        };
        let msg = recv.read_to_end(64 * 1024).await?;
        info!(%remote, msg = %String::from_utf8_lossy(&msg), "received");
        send.write_all(b"clear-peer echo: ").await?;
        send.write_all(&msg).await?;
        send.finish()?;
        for path in conn.paths().iter() {
            info!(
                remote_addr = ?path.remote_addr(),
                selected = path.is_selected(),
                relay = path.is_relay(),
                "path"
            );
        }
    }
}
