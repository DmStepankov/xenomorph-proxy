# Architecture

English | [Русская версия](ARCHITECTURE.ru.md)

## Purpose

A single binary that:

- accepts local traffic through several **inbound listeners**;
- routes every connection, per **selective-routing rules** (domains +
  IP/CIDR), into one of the **output plugins** (upstream proxies);
- reloads rule lists on the fly (hot reload, no restart);
- serves a minimalistic web admin UI: health indicators, centralized logs,
  list editing, PAC generation.

Runs on macOS/Windows/Linux — locally (a personal machine) and on a server
(Linux, "as part of a site": Telegram WEB proxy for phones).

```
                        ┌────────────────────────────────────────────┐
 telegram (Android) ────┤ mtproto (:31783)  ──┐                      │
 Telegram Desktop WEB ──┤ tgweb (:31880) ─────┤                      │
 browser/CLI ───────────┤ http (:31781)       │  ROUTER              │──┐
 browser/CLI ───────────┤ socks5 (:31782)     │  ┌───────────────┐   │  │
                        │                     │  │ domain rules  │   │  ▼
 admin UI ──────────────┤ admin (:31780)      │  │ CIDR (telegram)│  │  output plugins
                        └─────────────────────┘  └───────────────┘   │  ├─ direct
                                                                 │   │  ├─ bearer     (HTTP proxy with Bearer)
                                                                 │   │  ├─ kerberos   (SPNEGO via curl)
                                                                 │   │  ├─ vless      (+Reality)
                                                                 └───┤  └─ amneziawg  (userspace, no tun)
                                                                     └──> internet
```

## Inbound listeners

| Type | Purpose | Notes |
|---|---|---|
| `http` | HTTP proxy (CONNECT + absolute URI) | the usual browser proxy |
| `socks5` | SOCKS5 (RFC 1928), optional auth | domains are passed to the upstream as-is (**remote DNS** — the local resolver never sees them) |
| `mtproto` | MTProto proxy for Telegram (mtglib) | ee-secret (faketls); DC traffic is routed by IP rules |
| `tgweb` | Telegram WEB proxy (Desktop 7.1+/Android) | MTProto multiplexed inside a real HTTPS/WSS site; needs a domain + TLS; relays into the `mtproto` listener |

### Telegram WEB proxy — why a separate listener

Telegram introduced the `WEB` proxy type: the client opens a **real site in
a WebView** (plain browser TLS — nothing for a censor to fingerprint) and
multiplexes MTProxy traffic inside a WebSocket carrier. The protocol
(`PROTOCOL.md` of the telegramdesktop/tproxy-server project, v1):

- `bridge = base64url(HMAC-SHA256(key=secret, "tdesktop-web-proxy-bridge-v1\n" + host))`
- `GET /?bridge=<capability>` → one-time bridge page (CSP per spec)
- `POST /api/v1/session` (Bearer bootstrap, body = HELLO) → WELCOME + session token
- `WSS /api/v1/ws` (`Sec-WebSocket-Protocol: tproxy-v1.<token>`) → frames
  `type:u8 | stream:u24 | len:u32` (OPEN/DATA/CLOSE/WINDOW/PING/PONG/HELLO/WELCOME/BYE)
- the relay fans logical streams out into the `mtproto` listener (`ServeConn`)

TLS has three modes (`tls.mode`): `external` (nginx/caddy in front), `acme`
(built-in Let's Encrypt, needs :80), `cert` (own PEM files). Switched in
config, no code changes.

## Output plugins

Common interface: `DialContext(ctx, network, host:port)`. Domains are
resolved by the remote side — except amneziawg, which resolves through the
tunnel (DNS servers from config) to stay independent of a poisoned local
resolver.

| Plugin | What it does |
|---|---|
| `direct` | direct connection |
| `bearer` | CONNECT to an HTTP proxy + `Proxy-Authorization: Bearer <token>`. Token comes from `token_command`/`token_env`/`token_file` (never stored in the config). 60s cache; on 407 — refresh and retry |
| `kerberos` | SPNEGO: the token is obtained via `curl --proxy-negotiate` (verbose output parsed with a regex), then a raw CONNECT with `Proxy-Authorization: Negotiate`. Re-runs the attempt on challenge. Needs `kinit`/domain session |
| `vless` | VLESS framing + REALITY handshake (uTLS fingerprint, authKey = HKDF-SHA256(X25519), AES-GCM in session_id). **flow is not implemented** — deliberately: vision-flow is incompatible with MTProto |
| `amneziawg` | AmneziaWG (obfuscated WireGuard) via amneziawg-go/v3 **in userspace** (gVisor netstack). Creates NO tun interfaces or routes — coexists with Tailscale |

## Router

- Rule types: `type: domain` (suffix match: the rule matches the domain and
  any subdomain) and `type: cidr` (for Telegram clients — they connect to
  DCs **by IP**, so domain rules can't catch them).
- Every rule maps to its own output; unmatched traffic goes to
  `router.default`.
- **Hot reload**: rule files are polled every `poll_interval`; the table is
  swapped atomically (`atomic.Pointer`). Also: a button in the admin UI
  (`POST /api/reload`) and saving via `POST /api/rules/save`.
- The Telegram CIDR list is fetched from
  `core.telegram.org/resources/cidr.txt` (`auto_fetch: true`) and refreshed
  daily.

## Admin UI

A single page embedded in the binary (a string constant in
`internal/hub/web.go`), no dependencies:

- indicator: are all listeners up? (green/red);
- tables of listeners and output plugins (health, dials, errors);
- routing rules and a rule-file editor (saving triggers hot reload);
- live logs over SSE (plus a 4096-entry ring buffer replayed on open);
- tg links (`tg://proxy…`, `https://t.me/webproxy…`) and PAC generation
  (domain list + CIDR via `dnsResolve/isInNet`).

Auth: `admin.token` (Bearer or `?token=`). The token is checked ALWAYS,
including from 127.0.0.1 (behind a reverse proxy on the same machine every
request arrives from loopback — an exemption would void the protection);
comparison is constant-time. A non-loopback `admin.listen` without a token
(≥16 chars) prevents startup; an empty token is allowed only for
loopback-listen.

## Security

- Tokens/keys are never stored in repository config files: bearer tokens go
  through Keychain/Credential Manager (`token_command`); mtproto/tgweb
  secrets live in the local `config.yaml` (`.gitignore`d).
- Authorization headers are never logged; tokens appear in logs only as a
  sha256 prefix.
- `allow_private: false` (default) blocks destinations in private networks —
  anti-pivot protection when the hub listens on `0.0.0.0` on a server
  (note: 100.64/10 — the CGNAT range used by Tailscale — is blocked too).

## Lessons baked into the architecture

1. **Don't mix tun stacks** — the AWG plugin runs on a userspace netstack
   and never touches system routes.
2. **vision-flow ≠ MTProto** — the vless plugin ships without flow, which
   keeps it Telegram-compatible.
3. **Local DNS can be poisoned** — remote DNS for socks5, tunneled DNS for
   amneziawg.
4. **Reality minClientVer** — the client sends version 1.0.1 in session_id
   (the reference server has minClientVer="1.0.0").
