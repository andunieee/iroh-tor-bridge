//! An iroh relay reachable both from clearnet and as a Tor onion service.
//!
//! The stock `iroh-relay` server listens on a plain HTTP port. An embedded arti
//! client publishes an onion service and pipes every incoming onion stream into
//! that same HTTP port. Clients connected via either path share one relay
//! process, so the relay forwards packets between them by endpoint id.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::{Context, Result};
use arti_client::TorClient;
use arti_client::config::TorClientConfigBuilder;
use arti_client::config::onion_service::OnionServiceConfigBuilder;
use clap::Parser;
use futures::StreamExt;
use iroh_relay::server::{RelayConfig, Server, ServerConfig};
use safelog::DisplayRedacted;
use tor_cell::relaycell::msg::{Connected, End};
use tor_hsservice::StreamRequest;
use tor_proto::stream::IncomingStreamRequest;
use tracing::{info, warn};

#[derive(Parser, Debug)]
struct Args {
    /// Address the relay's HTTP server binds to.
    #[arg(long, default_value = "0.0.0.0:3340")]
    http_bind: SocketAddr,
    /// Clearnet URL to advertise for this relay (only printed).
    #[arg(long)]
    public_url: Option<String>,
    /// Virtual port the onion service exposes.
    #[arg(long, default_value_t = 80)]
    onion_port: u16,
    /// Directory for arti state; keeps the onion address stable across restarts.
    #[arg(long, default_value = "relay-arti-state")]
    state_dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                // `iroh_relay` logs each accepted clearnet connection (with its
                // peer IP) at debug level, so enable debug for that listener.
                .unwrap_or_else(|_| {
                    "warn,relay=info,iroh_relay=info,iroh_relay::server::http_server=debug".into()
                }),
        )
        .init();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args = Args::parse();

    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new(args.http_bind));
    // No QUIC address discovery: it would only work over UDP, which Tor can't carry.
    config.quic = None;
    let server = Server::spawn(config).await.context("spawn relay server")?;
    let mut local_http = server.http_addr().context("relay has no http addr")?;
    if local_http.ip().is_unspecified() {
        local_http.set_ip(Ipv4Addr::LOCALHOST.into());
    }
    let public_url = args
        .public_url
        .unwrap_or_else(|| format!("http://{local_http}/"));
    info!(%local_http, "iroh relay HTTP server listening");

    let tor_config = TorClientConfigBuilder::from_directories(
        args.state_dir.join("state"),
        args.state_dir.join("cache"),
    )
    .build()?;
    info!("bootstrapping tor...");
    let tor = TorClient::create_bootstrapped(tor_config).await?;

    let svc_config = OnionServiceConfigBuilder::default()
        .nickname("iroh-relay".parse()?)
        .build()?;
    let (service, rend_requests) = tor
        .launch_onion_service(svc_config)?
        .context("onion service disabled in config")?;
    let onion = service
        .onion_address()
        .context("onion service has no address")?;
    let onion_url = format!("http://{}:{}/", onion.display_unredacted(), args.onion_port);

    println!();
    println!("relay clearnet url: {public_url}");
    println!("relay onion url:    {onion_url}");
    println!("(the onion url may take a minute or two to become reachable)");
    println!();

    let status_service = service.clone();
    tokio::spawn(async move {
        let mut events = status_service.status_events();
        while let Some(status) = events.next().await {
            info!(state = ?status.state(), "onion service status");
        }
    });

    let mut stream_requests = tor_hsservice::handle_rend_requests(rend_requests);
    while let Some(req) = stream_requests.next().await {
        let onion_port = args.onion_port;
        tokio::spawn(async move {
            if let Err(err) = forward(req, onion_port, local_http).await {
                warn!("onion stream failed: {err:#}");
            }
        });
    }

    drop(service);
    server.shutdown().await?;
    Ok(())
}

/// Pipes one onion-service stream into the relay's local HTTP listener.
async fn forward(req: StreamRequest, onion_port: u16, target: SocketAddr) -> Result<()> {
    let port = match req.request() {
        IncomingStreamRequest::Begin(begin) => begin.port(),
        other => {
            warn!(?other, "rejecting non-BEGIN stream request");
            req.reject(End::new_misc()).await?;
            return Ok(());
        }
    };
    if port != onion_port {
        req.reject(End::new_misc()).await?;
        return Ok(());
    }
    let mut local = tokio::net::TcpStream::connect(target).await?;
    let mut onion = req.accept(Connected::new_empty()).await?;
    info!("accepted onion stream (client IP hidden by Tor)");
    // Arti has no half-close: once the relay side finishes, the onion stream is
    // closed entirely, so the pending read ends in an error rather than EOF.
    match tokio::io::copy_bidirectional(&mut onion, &mut local).await {
        Ok((up, down)) => info!(up, down, "onion stream closed"),
        Err(err) => info!("onion stream closed: {err}"),
    }
    Ok(())
}
