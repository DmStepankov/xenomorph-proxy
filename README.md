# xenomorph-proxy

[English](README.md) | [Русская версия](docs/README.ru.md)

A self-hosted **selective-routing proxy hub in a single Go binary**.
It runs local proxy listeners (HTTP, SOCKS5, MTProto, Telegram WEB) and
forwards matching traffic through pluggable upstreams — VLESS+REALITY,
AmneziaWG, WSS tunnel, corporate HTTP proxies, or direct — while everything
else goes straight out.

One static binary. No runtime dependencies. Cross-platform:
macOS / Linux / Windows.

## What is it for?

- **Per-application proxying** — route only the sites you choose through a
  remote proxy; keep everything else on the direct connection.
- **Telegram on locked networks** — MTProto proxy, plus a
  [Telegram WEB proxy](https://github.com/tdlib/telegram-web-proxy) that
  works where proxies can't be configured (phone clients): MTProto traffic
  tunneled through a real HTTPS site.
- **Corporate networks** — upstream HTTP proxies with Bearer or Kerberos
  (SPNEGO) authentication; tokens never live in the config file (Keychain /
  Credential Manager / env / token command).
- **Censorship resistance** — VLESS+REALITY with uTLS fingerprinting,
  AmneziaWG (obfuscated WireGuard) in userspace, and a WSS tunnel that
  masquerades as regular Cloudflare traffic.

## Features

**Inbound listeners** (local access):

| Listener | Purpose |
|---|---|
| HTTP proxy | browser and CLI (`https_proxy=...`) |
| SOCKS5 | Telegram Desktop, browsers, `ALL_PROXY` (remote DNS) |
| MTProto proxy | Telegram apps (phone/desktop), faketls camouflage |
| Telegram WEB proxy | MTProto inside a real HTTPS site (Telegram Desktop 7.1+, Android) |

**Output plugins** (upstreams):

| Plugin | Notes |
|---|---|
| `direct` | no proxying |
| `bearer` | HTTP proxy with Bearer auth; token from Keychain / Credential Manager / file / env |
| `kerberos` | HTTP proxy with Kerberos SPNEGO (needs `kinit`) |
| `vless` | VLESS + REALITY client (uTLS fingerprints, no flow — MTProto-safe), CH fragmentation configurable |
| `amneziawg` | AmneziaWG (obfuscated WireGuard) in **userspace** — no tun device, coexists with Tailscale |
| `wss` | WebSocket-over-TLS tunnel (Cloudflare-friendly: ALPN http/1.1, IPv4) |
| `hopper` | rotates fronts on an HMAC schedule with **priority levels**: fast primary first, resilient fallbacks on degradation, automatic recovery probes |

**Routing**:

- domain list (suffix match) → chosen output;
- Telegram DC IP ranges (CIDR rule, auto-fetched from
  `core.telegram.org/resources/cidr.txt`) → chosen output — Telegram clients
  connect to DCs by IP, domain rules can't catch them;
- everything else → default output;
- **hot reload**: rule/list file edits apply on the fly, no restart.

**Admin UI** (built into the binary): status indicator, listener/plugin
tables, live log stream (SSE), rule editor, PAC generator.

**Operations**: config validation mode, single-file logging with built-in
rotation (size-based, gzipped archives), systemd/launchd units included,
menu-bar icon on macOS.

## Quick start

Requirements: Go 1.26+.

```bash
go build -o xenomorph-proxy ./cmd/hub      # current platform
# or: ./scripts/build.sh                   # cross-compile → dist/

mkdir -p ~/.xenomorph-proxy && cd ~/.xenomorph-proxy
cp <repo>/configs/config.example.yaml config.yaml
cp <repo>/configs/sites.example.txt sites.txt
# minimal setup: keep the direct output, drop listeners you don't need
~/bin/xenomorph-proxy -c config.yaml
```

Open the admin UI at `http://127.0.0.1:31780`.

Use it:

- **browser**: PAC `http://127.0.0.1:31780/pac?host=127.0.0.1&port=31782&type=socks5`
  or set SOCKS5/HTTP proxy to `127.0.0.1:31782`/`:31781` manually;
- **CLI**: `export ALL_PROXY=socks5://127.0.0.1:31782`;
- **Telegram Desktop**: SOCKS5 `127.0.0.1:31782`, or MTProto proxy with a
  secret from `xenomorph-proxy -gen-mtsecret`.

## Telegram

- **MTProto proxy** — app → Settings → Data → Proxy; secret:
  `xenomorph-proxy -gen-mtsecret` (faketls domain for camouflage), the
  `tg://` link is shown in the admin UI.
- **WEB proxy** — Telegram Desktop 7.1+/Android → proxy type WEB; needs a
  domain with an A record and TLS; secret: `xenomorph-proxy -gen-websecret`;
  the `https://t.me/webproxy?...` link is in the admin UI.
- **IP rules** — Telegram clients connect to DCs by IP, so Telegram traffic
  is routed by a CIDR rule; the list is fetched from
  `core.telegram.org/resources/cidr.txt` automatically (daily refresh).

## Server deployment (Linux)

```bash
scp dist/xenomorph-proxy-linux-amd64 server:/usr/local/bin/xenomorph-proxy
# /etc/xenomorph-proxy/config.yaml — start from configs/config.example.yaml
# tgweb: tls.mode: acme (ports 80/443 open) or mode: external (nginx/caddy)
cp deploy/xenomorph-proxy.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now xenomorph-proxy
```

Phones on the same network: MTProto proxy (server IP) or WEB proxy (domain).

## Configuration

Fully commented example: [`configs/config.example.yaml`](configs/config.example.yaml).
Your local `config.yaml` is never committed (`.gitignore`).

Key points:

- `router.rules[].output` — which output handles each rule;
- `router.default` — where traffic outside the lists goes;
- hot reload covers rule/list **files**; other config changes need a restart;
- the admin listener refuses to start non-loopback without an admin token
  (protection against an open proxy); `allow_private: false` by default
  blocks pivot targets (loopback, RFC1918, tailnet CGNAT).

## Diagnostics

```bash
xenomorph-proxy -c config.yaml -check      # validate config
xenomorph-proxy -v                         # version
curl -s http://127.0.0.1:31780/api/status | python3 -m json.tool
curl -N http://127.0.0.1:31780/api/logs   # live log stream (SSE)
```

## How it compares

| | xenomorph-proxy | sing-box / xray | outlines |
|---|---|---|---|
| Local listeners: HTTP + SOCKS5 + MTProto + TG WEB in one binary | ✔ | partial | — |
| Telegram WEB proxy (works where proxies can't be configured) | ✔ | ✖ | ✖ |
| Userspace AmneziaWG (no tun, Tailscale-coexisting) | ✔ | ✖ | ✖ |
| Token-free config (Keychain/Credential Manager for upstream auth) | ✔ | ✖ | ✖ |
| Front-rotation with priority degradation (hopper) | ✔ | ✖ | ✖ |
| Built-in admin UI + rule editor + PAC | ✔ | ✖ | ✔ |

## Documentation

- [Architecture overview](docs/ARCHITECTURE.md)
- [Configuration reference](configs/config.example.yaml)
- [Spec-driven development](openspec/) — this project is developed
  spec-first with AI agents: every feature starts as a proposal
  (`openspec/changes/`), and accepted behavior lands in
  [specs](openspec/specs/). The archive documents the full engineering trail.

## License

[MIT](LICENSE). Dependency license texts: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
