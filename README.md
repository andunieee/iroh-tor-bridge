# iroh-tor-bridge

Proof of concept for letting [`cassis`](https://github.com/cassiscash/cassis)
users stay anonymous over Tor while talking to peers that don't use Tor. The
binaries only exchange echo messages; nothing is wired into cassis yet.

```
 clear-peer ──HTTP/ws (clearnet)──▶ ┌──────────────────────┐
                                    │ relay                │
                                    │  iroh-relay server   │◀── 127.0.0.1:3340
                                    │  arti onion service ─┤    (onion port 80 piped in)
                                    │  CONNECT gateway ────┼──▶ other relays, dns.iroh.link
                                    └──────────────────────┘    (onion port 81)
 tor-peer ──▶ local HTTP proxy ──▶ arti ──Tor──▶ xxxx.onion:80 / :81
```

* **relay**: stock `iroh-relay` (no QAD), also published as an onion service on
  port 80. Onion port 81 is a `CONNECT` gateway to clearnet, limited to
  `--gateway-allow` hosts (default `relay.n0.iroh.link`, `dns.iroh.link`) on 443.
* **tor-peer**: no IP transports, no portmapper, resolve-only address lookup.
  Everything goes through a local proxy over arti: `.onion` hosts directly,
  everything else through the relay's gateway. No Tor exits, no local DNS.
* **clear-peer**: a normal iroh endpoint (n0 relays and address lookup).

The QUIC/TLS between peers is end-to-end. The clearnet side only ever sees the
relay's IP address, and the Tor peer never makes a non-Tor connection.

## Run

Clearnet peer dials the Tor peer through the relay's clearnet URL:

```sh
cargo run -p relay
cargo run -p tor-peer -- --relay-onion http://<id>.onion:80/
cargo run -p clear-peer -- --endpoint-id <id> --relay-url http://127.0.0.1:3340/
```

Tor peer dials the clearnet peer by id. It looks up the clear peer's home relay
via pkarr and opens its own relay session there, both tunnelled through the
gateway:

```sh
cargo run -p relay
cargo run -p clear-peer -- --listen
cargo run -p tor-peer -- --relay-onion http://<id>.onion:80/ --dial <id>
```

A fresh onion service can take a minute or two to become reachable; the key is
kept in `relay-arti-state/` so the address is stable.

## Status

* [x] clearnet peer dials Tor peer
* [x] Tor peer dials clearnet peer
* [ ] replace the echo protocol with cassis traffic
