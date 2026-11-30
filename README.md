# iroh-tor-bridge

This is a proof of concept for ensuring that [`cassis`](../cassis) users can be
anonymous and keep running their order pages or making payments over Tor, even
when the other side of the connection does not use Tor.

Nothing here is production software and nothing is wired into cassis yet. The
binaries currently just exchange echo messages to prove that the network path
works. The point is the topology: a peer that uses Tor for everything can talk
to an ordinary clearnet peer through a relay that is reachable both ways.

```
 clear-peer ──HTTP/ws (clearnet)──▶ ┌──────────────────────┐
                                    │ relay                │
                                    │  iroh-relay server   │◀── 127.0.0.1:3340
                                    │  arti onion service ─┘    (onion streams piped in)
 tor-peer ──▶ local HTTP proxy ──▶ arti ──Tor──▶ xxxx.onion:80
```

* **relay**: the stock `iroh-relay` server on a plain HTTP port with QUIC address
  discovery turned off. It also embeds arti and publishes an onion service that
  pipes every incoming onion stream into that same port. So there is one relay
  with two URLs: `http://<ip>:3340/` and `http://<id>.onion:80/`. Because the
  relay is reachable from both networks, it can forward packets between peers
  that can never reach each other directly.
* **tor-peer**: an iroh endpoint with **no IP transports**, so it sends no UDP,
  does no holepunching and does no QAD. It also has no address lookup and no
  portmapper. Its only transport is the relay at its onion URL. iroh reaches the
  relay through `proxy_url` and a small local HTTP proxy, and that proxy opens
  every upstream connection with arti (`CONNECT` for the relay websocket,
  absolute-form `GET` for net-report latency probes). Hostnames are never
  resolved locally.
* **clear-peer**: a normal iroh endpoint. It dials `endpoint id + clearnet relay
  URL`. The relay routes packets by endpoint id to the tor-peer's connection,
  which came in through the onion service. The QUIC/TLS between the peers is
  end-to-end, so the relay only sees encrypted datagrams.

The relay's onion URL needs no TLS: the onion address authenticates the service
and Tor encrypts the stream. That is why the onion URL can be `http://`.

The relay only ever learns that two endpoint ids are talking to it. The
clearnet peer never learns the Tor peer's IP address, and the Tor peer never
makes a non-Tor connection.

## Run

```sh
cargo run -p relay                        # prints both relay URLs
cargo run -p tor-peer -- \
    --relay-onion http://<id>.onion:80/ \
    --relay-clearnet http://127.0.0.1:3340/   # prints the clear-peer command
cargo run -p clear-peer -- --endpoint-id <id> --relay-url http://127.0.0.1:3340/
```

The relay stores its onion key in `relay-arti-state/`, so its onion address stays
the same across restarts. A fresh onion service can take a minute or two to
become reachable. tor-peer keeps retrying until it is.

## Status

* [x] clearnet peer dials a Tor-only peer through the relay (the Tor peer is the
      server, the clearnet peer initiates)
* [ ] Tor-only peer dials a clearnet peer through the relay (the roles are
      reversed)
* [ ] replace the echo protocol with cassis traffic

The current framing is one-way because that is the easy direction: a clearnet
peer can always open a websocket to the relay, while the Tor peer's connection
arrives over the onion service. The reverse direction needs the Tor peer to
initiate the iroh connection while the clearnet peer waits, which the same
relay can also do since it forwards by endpoint id in both directions.
