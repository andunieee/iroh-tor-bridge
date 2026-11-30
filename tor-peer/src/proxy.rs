//! A minimal local HTTP proxy that opens every upstream connection through arti.
//!
//! iroh only knows how to use an HTTP proxy, and uses it in two ways:
//! - the relay client sends `CONNECT host:port` and then speaks HTTP/websocket
//!   through the tunnel;
//! - net-report latency probes go through reqwest, which for `http://` targets
//!   sends absolute-form requests (`GET http://host/ping HTTP/1.1`).
//!
//! Both end up as a raw byte pipe to `host:port` over Tor. The target hostname
//! is never resolved locally, so `.onion` targets work and there are no DNS leaks.
//!
//! `.onion` hosts are reached directly. Every other host is reached through the
//! relay's onion CONNECT gateway rather than a Tor exit, so the relay's clearnet
//! address is the only one the outside world ever sees.

use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use arti_client::DataStream;
use arti_client::TorClient;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tor_rtcompat::PreferredRuntime;
use tracing::{debug, warn};

const MAX_HEAD: usize = 16 * 1024;

/// The relay's onion CONNECT gateway.
#[derive(Debug, Clone)]
pub struct Gateway {
    pub host: String,
    pub port: u16,
}

pub async fn serve(
    listener: TcpListener,
    tor: Arc<TorClient<PreferredRuntime>>,
    gateway: Arc<Gateway>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                warn!("proxy accept failed: {err}");
                continue;
            }
        };
        let (tor, gateway) = (tor.clone(), gateway.clone());
        tokio::spawn(async move {
            if let Err(err) = handle(stream, tor, gateway).await {
                debug!(%peer, "proxy connection ended: {err:#}");
            }
        });
    }
}

async fn handle(
    stream: TcpStream,
    tor: Arc<TorClient<PreferredRuntime>>,
    gateway: Arc<Gateway>,
) -> Result<()> {
    let mut client = BufReader::new(stream);
    let head = read_head(&mut client).await?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().context("empty request")?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        bail!("malformed request line: {request_line:?}");
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target)?;
        debug!(host, port, "CONNECT via tor");
        let mut upstream = match connect(&tor, &gateway, host, port).await {
            Ok(s) => s,
            Err(err) => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await?;
                return Err(err);
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        return Ok(());
    }

    // Absolute-form request: `GET http://host[:port]/path HTTP/1.1`.
    let url = url::Url::parse(target).with_context(|| format!("bad proxy target {target:?}"))?;
    if url.scheme() != "http" {
        bail!("unsupported scheme {}", url.scheme());
    }
    let host = url.host_str().context("missing host")?.to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let mut path = url.path().to_string();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    debug!(host, port, method, path, "forward via tor");

    let mut rewritten = format!("{method} {path} {version}\r\n");
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("\r\n");

    let mut upstream = connect(&tor, &gateway, &host, port).await?;
    upstream.write_all(rewritten.as_bytes()).await?;
    upstream.flush().await?;
    // Anything after the head (request body, further pipelined requests to the same
    // host) is passed through as-is; HTTP/1.1 servers accept absolute-form too.
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// Opens a Tor stream to `host:port`: directly for `.onion` hosts, otherwise
/// through a CONNECT tunnel on the relay's gateway.
async fn connect(
    tor: &TorClient<PreferredRuntime>,
    gateway: &Gateway,
    host: &str,
    port: u16,
) -> Result<DataStream> {
    if host.trim_end_matches('.').ends_with(".onion") {
        return tor.connect((host, port)).await.context("tor connect");
    }
    let mut stream = tor
        .connect((gateway.host.as_str(), gateway.port))
        .await
        .context("tor connect to gateway")?;
    let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    // Read the response head byte by byte so nothing after it is consumed.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        ensure!(head.len() <= MAX_HEAD, "gateway response head too large");
        head.push(stream.read_u8().await.context("gateway closed")?);
    }
    let status = String::from_utf8_lossy(&head);
    let status = status.lines().next().unwrap_or_default();
    ensure!(
        status.split(' ').nth(1) == Some("200"),
        "gateway refused {host}:{port}: {status}"
    );
    Ok(stream)
}

/// Reads the request head up to and including the blank line, returning it
/// without the trailing `\r\n\r\n`.
async fn read_head(client: &mut BufReader<TcpStream>) -> Result<String> {
    let mut head = String::new();
    loop {
        let n = client.read_line(&mut head).await?;
        if n == 0 {
            bail!("client closed before end of request head");
        }
        if head.len() > MAX_HEAD {
            bail!("request head too large");
        }
        if head.ends_with("\r\n\r\n") {
            head.truncate(head.len() - 4);
            return Ok(head);
        }
    }
}

fn split_host_port(target: &str) -> Result<(&str, u16)> {
    let (host, port) = target
        .rsplit_once(':')
        .context("CONNECT target without port")?;
    Ok((host.trim_matches(['[', ']']), port.parse()?))
}
