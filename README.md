# iroh over Tor via a dual-homed relay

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
  with two URLs: `http://<ip>:3340/` and `http://<id>.onion:80/`.
* **tor-peer**: an iroh endpoint with **no IP transports**, so it sends no UDP,
  does no holepunching and does no QAD. It also has no address lookup and no
  portmapper. Its only transport is the relay at its onion URL. iroh reaches the
  relay through `proxy_url` and a small local HTTP proxy, and that proxy opens
  every upstream connection with arti (`CONNECT` for the relay websocket,
  absolute-form `GET` for net-report latency probes). Hostnames are never
  resolved locally. The peer prints its endpoint id and the relay's clearnet URL.
* **clear-peer**: a normal iroh endpoint. It dials `endpoint id + clearnet relay
  URL`. The relay routes packets by endpoint id to the tor-peer's connection,
  which came in through the onion service. The QUIC/TLS between the peers is
  end-to-end, so the relay only sees encrypted datagrams.

The relay's onion URL needs no TLS: the onion address authenticates the service
and Tor encrypts the stream. That is why the onion URL can be `http://`.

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
