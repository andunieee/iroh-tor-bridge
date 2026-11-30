//! An iroh peer that only talks to the network through Tor.
//!
//! - All IP (UDP) transports are removed, so there is no direct path, no QUIC
//!   address discovery and no holepunching that could reveal our address.
//! - The only transport is the relay, reached at its `.onion` URL through a
//!   local HTTP proxy whose upstream connections are made by an embedded arti.
//! - Address lookup is resolve-only (n0's pkarr over HTTPS, through the proxy),
//!   so nothing is published and peers are found by endpoint id alone.
//! - Hosts other than `.onion` ones (other relays, the pkarr server) are reached
//!   through the relay's onion CONNECT gateway, never through a Tor exit. That
//!   way we can open our own relay session on a clearnet peer's home relay.
//!
//! A clearnet peer dials us with our endpoint id plus the relay's *clearnet*
//! URL. Both URLs reach the same relay process.

mod proxy;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use arti_client::TorClient;
use arti_client::config::TorClientConfigBuilder;
use clap::Parser;
use iroh::address_lookup::PkarrResolver;
use iroh::endpoint::{Connection, PortmapperConfig, presets};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, NetReportConfig, RelayConfig, RelayMap, RelayMode, RelayUrl,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{info, warn};

const ALPN: &[u8] = b"iroh-tor-bridge/echo/0";

#[derive(Parser, Debug)]
struct Args {
    /// The relay's onion URL, e.g. http://xxxx.onion:80/
    #[arg(long)]
    relay_onion: RelayUrl,
    /// Onion port of the relay's CONNECT gateway.
    #[arg(long, default_value_t = 81)]
    gateway_port: u16,
    /// Directory for arti state.
    #[arg(long, default_value = "tor-peer-arti-state")]
    state_dir: PathBuf,
    /// Endpoint id of a clearnet peer to call. When set, this peer dials it
    /// instead of waiting for incoming connections.
    #[arg(long)]
    dial: Option<EndpointId>,
    /// Number of echo round trips to run when --dial is set.
    #[arg(long, default_value_t = 5)]
    count: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,tor_peer=info,iroh=info".into()),
        )
        .init();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args = Args::parse();

    let tor_config = TorClientConfigBuilder::from_directories(
        args.state_dir.join("state"),
        args.state_dir.join("cache"),
    )
    .build()?;
    info!("bootstrapping tor...");
    let tor = TorClient::create_bootstrapped(tor_config).await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let gateway = proxy::Gateway {
        host: args
            .relay_onion
            .host_str()
            .context("relay url has no host")?
            .to_string(),
        port: args.gateway_port,
    };
    tokio::spawn(proxy::serve(listener, tor.clone(), Arc::new(gateway)));
    info!(%proxy_addr, "local tor proxy listening");

    wait_for_onion_relay(&tor, &args.relay_onion).await?;

    // Not doing QAD against the relay (that would be direct UDP).
    let relay_map = RelayMap::from(RelayConfig::new(args.relay_onion.clone(), None));
    let mut net_report = NetReportConfig::default();
    // Latency probes go through the proxy and pick the home relay; keep those.
    net_report.captive_portal_check = false;

    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .clear_address_lookup()
        .address_lookup(PkarrResolver::n0_dns())
        .relay_mode(RelayMode::Custom(relay_map))
        .proxy_url(format!("http://{proxy_addr}").parse()?)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(net_report)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;

    info!("waiting for home relay connection over tor...");
    endpoint.online().await;
    info!(addr = ?endpoint.addr(), "online");

    println!();
    println!("tor peer endpoint id: {}", endpoint.id());

    if let Some(target) = args.dial {
        println!("dialing clearnet peer {target} via the relay gateway...");
        println!();
        call_clearnet_peer(&endpoint, target, args.count).await?;
        endpoint.close().await;
        return Ok(());
    }

    println!("dial it from clearnet with:");
    println!(
        "  cargo run -p clear-peer -- --endpoint-id {} --relay-url <clearnet-url>",
        endpoint.id(),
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
    Ok(())
}

/// Opens test streams to the relay's onion address until one succeeds, so we
/// know the onion service is published and the rendezvous circuit is warm
/// before iroh starts its (short-timeout) probes.
async fn wait_for_onion_relay(
    tor: &TorClient<tor_rtcompat::PreferredRuntime>,
    relay: &RelayUrl,
) -> Result<()> {
    let host = relay.host_str().context("relay url has no host")?;
    let port = relay.port_or_known_default().unwrap_or(80);
    let mut attempt = 0;
    loop {
        attempt += 1;
        info!(attempt, host, port, "probing onion relay");
        match try_ping(tor, host, port).await {
            Ok(status) => {
                info!(status, "onion relay reachable");
                return Ok(());
            }
            Err(err) => {
                warn!("onion relay not reachable yet: {err:#}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

async fn try_ping(
    tor: &TorClient<tor_rtcompat::PreferredRuntime>,
    host: &str,
    port: u16,
) -> Result<String> {
    let mut stream = tor.connect((host, port)).await?;
    let req = format!("GET /ping HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    // Arti tears streams down with END(MISC), which surfaces as a read error, so
    // only read as far as the status line instead of waiting for a clean EOF.
    let mut resp = vec![0u8; 256];
    let n = stream.read(&mut resp).await?;
    anyhow::ensure!(n > 0, "empty response");
    let status = String::from_utf8_lossy(&resp[..n])
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    Ok(status)
}

/// Dials a clearnet peer by endpoint id alone. Address lookup finds its home
/// relay, and iroh opens a relay session there through the gateway tunnel, so
/// our packets travel over Tor to our relay and on to theirs.
async fn call_clearnet_peer(endpoint: &Endpoint, target: EndpointId, count: usize) -> Result<()> {
    let addr = EndpointAddr::new(target);
    let start = std::time::Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(120), endpoint.connect(addr, ALPN))
        .await
        .context("connect timed out")??;
    info!(elapsed = ?start.elapsed(), "connected to clearnet peer");

    for i in 0..count {
        let msg = format!("hello #{i} from tor");
        let start = std::time::Instant::now();
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(msg.as_bytes()).await?;
        send.finish()?;
        let reply = recv.read_to_end(64 * 1024).await?;
        let reply = String::from_utf8(reply)?;
        anyhow::ensure!(
            reply == format!("clear-peer echo: {msg}"),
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
    println!("OK: {count} round trips succeeded");
    Ok(())
}

async fn serve_echo(conn: Connection) -> Result<()> {
    let remote = conn.remote_id();
    info!(%remote, "accepted connection");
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
        send.write_all(b"tor-peer echo: ").await?;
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
