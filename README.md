# iroh-tor-bridge

This is a proof of concept for ensuring that [`cassis`](https://github.com/cassiscash/cassis)
users can be anonymous and keep running their order pages or making payments
over Tor, even when the other side of the connection does not use Tor.

Nothing here is production software and nothing is wired into cassis yet. The
binaries currently just exchange echo messages to prove that the network path
works. The point is the topology: a peer that uses Tor for everything can talk
to an ordinary clearnet peer through a relay that is reachable both ways.

```
 clear-peer ──HTTP/ws (clearnet)──▶ ┌──────────────────────┐
                                    │ relay                │
                                    │  iroh-relay server   │◀── 127.0.0.1:3340
                                    │  arti onion service ─┤    (onion port 80 piped in)
                                    │  CONNECT gateway ────┼──▶ other relays, dns.iroh.link
                                    └──────────────────────┘    (onion port 81)
 tor-peer ──▶ local HTTP proxy ──▶ arti ──Tor──▶ xxxx.onion:80 / :81
```

* **relay**: the stock `iroh-relay` server on a plain HTTP port with QUIC address
  discovery turned off. It also embeds arti and publishes an onion service that
  pipes every incoming onion stream on port 80 into that same port. So there is
  one relay with two URLs: `http://<ip>:3340/` and `http://<id>.onion:80/`.
  Because the relay is reachable from both networks, it can forward packets
  between peers that can never reach each other directly. Onion port 81 is a
  `CONNECT` gateway to clearnet, restricted by `--gateway-allow` (by default
  `relay.n0.iroh.link` and `dns.iroh.link` with their subdomains, port 443 only).
* **tor-peer**: an iroh endpoint with **no IP transports**, so it sends no UDP,
  does no holepunching and does no QAD. It has no portmapper, and its address
  lookup only resolves (n0's pkarr over HTTPS), so it publishes nothing. Its home
  relay is the relay's onion URL. iroh reaches every host through `proxy_url` and
  a small local HTTP proxy, which opens each upstream connection with arti:
  `.onion` hosts directly, and every other host through the relay's gateway, so
  it never uses a Tor exit. Hostnames are never resolved locally.
* **clear-peer**: a completely normal iroh endpoint (n0 relays, n0 address
  lookup). To reach the tor-peer it dials `endpoint id + the relay's clearnet
  URL`. The relay routes packets by endpoint id to the tor-peer's connection,
  which came in through the onion service. The QUIC/TLS between the peers is
  end-to-end, so the relay only sees encrypted datagrams.

The relay's onion URL needs no TLS: the onion address authenticates the service
and Tor encrypts the stream. That is why the onion URL can be `http://`.

The clearnet peer never learns the Tor peer's IP address, and the Tor peer never
makes a non-Tor connection. Anything clearnet that the Tor peer talks to (another
relay, the pkarr server) sees the bridge relay's IP address.

## Run

Tor-only peer as the server, clearnet peer dialing it:

```sh
cargo run -p relay
cargo run -p tor-peer -- --relay-onion http://<id>.onion:80/
cargo run -p clear-peer -- --endpoint-id <id> --relay-url http://127.0.0.1:3340/
```

Clearnet peer as the server, Tor-only peer dialing it:

```sh
cargo run -p relay
cargo run -p clear-peer -- --listen
cargo run -p tor-peer -- --relay-onion http://<id>.onion:80/ --dial <id>
```

The relay stores its onion key in `relay-arti-state/`, so its onion address stays
the same across restarts. A fresh onion service can take a minute or two to
become reachable. tor-peer keeps retrying until it is.

## How the reverse direction works

The clearnet peer is a normal peer, so it sits on whatever relay it picked
(e.g. one of n0's), not on the bridge relay. The Tor peer calls it by endpoint id
alone:

1. Address lookup asks `https://dns.iroh.link/pkarr` for the clear peer's
   home relay. The HTTPS request goes over Tor to the bridge's gateway, which
   opens the TCP connection to `dns.iroh.link`.
2. iroh opens a relay session on that home relay, again tunnelled through the
   gateway. The Tor peer runs the TLS and signs the relay's auth challenge
   itself, so the bridge only sees an encrypted stream to a relay hostname and
   can't impersonate the Tor peer.
3. QUIC packets then travel `tor-peer ─Tor─▶ bridge ─TCP─▶ clear peer's relay ─▶
   clear peer`, and replies come back the same way.

The clear peer's relay sees the Tor peer's endpoint id coming from the bridge's
IP address. It never sees the Tor peer's own IP address.

## Status

* [x] clearnet peer dials a Tor-only peer through the relay (the Tor peer is the
      server, the clearnet peer initiates)
* [x] Tor-only peer dials a clearnet peer on its own home relay, through the
      relay's gateway (the roles are reversed)
* [ ] replace the echo protocol with cassis traffic

Both directions are exercised by the echo binaries; see `--listen` and `--dial`
above.
