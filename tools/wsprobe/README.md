# wsprobe — WSS tunnel probes

Diagnostics for the wss front of the transport hopper (client
`internal/outputs/wss.go` ↔ CDN ↔ listener `internal/listeners/wstun.go`).
The two probes cover different links — compare their output to localize a
degradation:

| Probe | Runs on | Path | Isolates |
|---|---|---|---|
| `client` | a machine with a hub config | client → CDN → origin | exercises the **hub client code** as-is |
| `loopback` | the wstun server | server → origin, no CDN | excludes the client and the CDN: pure **wstun relay** |
| `loopback` via CDN | the server | server → CDN → server | clean vantage outside national filters: **excludes the local censor** |

Localization logic: if `loopback` (no CDN) works but the CDN variant
doesn't — the CDN leg is at fault; if both fail the same way — wstun; if
`client` fails while `loopback` is fine — the hub client.

## wsprobe-client

Goes through `outputs.NewWSS` — the same code the production hub uses
(a regression test for `wsNetConn`).

```bash
WSS_URL=$(awk '/url: wss:/{print $2}' ~/.config/xenomorph-proxy/config.yaml | head -1) \
TARGET=duckduckgo.com:443 N=10 go run ./tools/wsprobe/client
```

- `WSS_URL` — wss://host:port/<token> (required; the token is never printed)
- `TARGET` — host:port (default `www.cloudflare.com:443`)
- `N` — attempts (default 10)

Outcome codes: `DIAL-FAIL` (tunnel didn't come up),
`TUNNEL-UP-BUT-HS-FAIL` (tunnel up, TLS-to-target failed — data dies
mid-stream), `HS-OK-BUT-NO-DATA` (handshake ok, no response), `OK`.

## wsprobe-loopback

Connects straight to the origin port of wstun (self-signed cert →
InsecureSkipVerify), address frame, TLS to the target. `loggingConn` prints
every wire exchange with timestamps — you see exactly which WS message the
stream stalls on.

Build and run on the server (token — from the wstun token file):

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/loopprobe ./tools/wsprobe/loopback
scp /tmp/loopprobe server:/home/proxy/loopprobe
ssh server -- \
  'export TOKEN=$(tr -d "[:space:]" < /home/proxy/xenomorph/wss.token); \
   TARGET=duckduckgo.com:443 /home/proxy/loopprobe'
```

- `TOKEN` — the wstun secret (required; **export it first** — with an empty
  token the probe silently gets 403 "invalid token")
- `TARGET` — host:port (default `www.cloudflare.com:443`)
- `ORIGIN` — the wstun address (default `127.0.0.1:2096`)
- `SOCKS` — socks5 to dial ORIGIN through (if the server is behind NAT);
  empty = direct
- `PATHQ` — request path (default `/`); the probe prints the total response
  size
- `SNI` — ServerName for TLS to wstun (default `t1.example.com`)
- `N` — attempts (default 3)

## Methodology notes

- **A small GET proves nothing about front health.** National-level routers
  on some networks let the handshake and the first few hundred bytes
  through but cut bulk transfer (observed: stream death after ~2–13 KB on
  a non-whitelisted SNI), while a "trace = 200" probe looks green. To test
  volume, target a large endpoint that serves megabytes (e.g.
  `speed.cloudflare.com`, `PATHQ=/__down?bytes=2000000`) and compare
  `size_download` with the expected value.
- **`wsNetConn.Read` must read the entire WS message** (the rbuf): gorilla
  discards the unread remainder on the next `NextReader` → byte loss
  mid-relay and "tls: error decoding message"; the symptom flaps because it
  depends on TCP segmentation. The client probe doubles as a regression
  test for this.
- Network blocking changes in phases — "it doesn't work right now" doesn't
  mean "it's broken forever"; repeat probes before restructuring your
  infrastructure.
