# Embedded Egress Proxy (`egress_proxy`) & Proxy Router (`proxy_router`)

Dabula provides two complementary L4/L7 proxy components inside the `nebula` binary:
- **`egress_proxy` (server-side):** An overlay-only SOCKS5 TCP CONNECT + HTTP CONNECT egress proxy running on exit nodes.
- **`proxy_router` (client-side):** A local multi-pool and domain-suffix router that distributes host/container traffic across `egress_proxy` pools with zero external proxy daemons (`3proxy`, `gost`, `xray`, etc.).

---

## 1. Embedded Egress Proxy (`egress_proxy:`)

`egress_proxy` speaks both **SOCKS5 TCP CONNECT** (RFC 1928, no-auth) and **HTTP CONNECT** (RFC 9110) on the **same TCP port**, auto-detecting the protocol from the first byte (`0x05` for SOCKS5, otherwise HTTP).

Unlike L3 `exit_nat`, `egress_proxy` requires **no** certificate `unsafe_networks`, **no** `tun.unsafe_routes`, and **no** host kernel forwarding/NAT. Authorized peers connect directly to the exit node's overlay IP and port over Nebula's encrypted tunnel.

### Security Guarantees

1. **Overlay-only listener binding:** `egress_proxy.listen` is validated at startup and **must** match one of this node's own overlay VPN IPs from its Nebula certificate. Wildcards (`0.0.0.0`, `::`, `:port`), hostnames, and non-overlay WAN/LAN IPs are rejected.
2. **Nebula firewall enforcement:** Standard `firewall.inbound` rules on the exit node control which peers or groups can reach the proxy TCP port.
3. **SSRF & DNS-rebinding double-check:**
   - Domain names are resolved on the exit node (`LookupNetIP`, bounded by `dial_timeout`) and every candidate IP is checked against `allow_cidrs`, `deny_cidrs`, and unconditional safety denials.
   - If all resolved IPs are denied, the connection is rejected (`0x02 Connection not allowed by ruleset` for SOCKS5, `403 Forbidden` for HTTP CONNECT) and `egress_proxy.denied` increments.
   - The exact same IP policy check runs a second time inside `net.Dialer.Control` immediately before `connect(2)` (alongside Linux `SO_MARK`), preventing DNS-rebinding TOCTOU bypasses.
   - Loopback (`127.0.0.0/8`, `::1/128`), unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`), IPv4 limited broadcast (`255.255.255.255/32`), and this node's own overlay networks are **always unconditionally denied**, even when `deny_cidrs: []`.
4. **TCP CONNECT only:** SOCKS5 `BIND` and `UDP ASSOCIATE` are rejected with `0x07 Command not supported`; non-`CONNECT` HTTP methods are rejected with `405 Method Not Allowed`.

### Configuration Reference (`egress_proxy:`)

```yaml
egress_proxy:
  # Startup-only (requires restart when changed). Default: false.
  enabled: true

  # Startup-only. Required when enabled. Must bind strictly to one of this
  # node's own overlay VPN IPs from its Nebula certificate (not 0.0.0.0 or ::).
  listen: "10.100.0.1:4289"

  # Protocol toggles (reloadable). At least one must be true.
  allow_socks5: true
  allow_http_connect: true

  # Optional destination allowlist (reloadable). Empty means all non-denied
  # destinations are permitted.
  allow_cidrs: []

  # Destination denylist (reloadable). When omitted, defaults to RFC1918,
  # CGNAT, link-local, and ULA ranges (10.0.0.0/8, 172.16.0.0/12,
  # 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, fc00::/7, fe80::/10).
  # Set explicitly to [] to allow RFC1918 LAN targets behind the exit node
  # (loopback, unspecified, multicast, and own overlay networks remain denied).
  #deny_cidrs: []

  # Linux SO_MARK applied to outbound TCP sockets (decimal or 0x hex).
  # Reloadable. Warning + no-op on non-Linux.
  mark: 0

  # Concurrency cap and timeouts (all reloadable).
  max_conns: 4096
  dial_timeout: 10s
  idle_timeout: 5m
```

Pair with an explicit `firewall.inbound` rule on the exit node:

```yaml
firewall:
  inbound:
    - port: 4289
      proto: tcp
      group: proxy-clients
```

### Observability (`egress_proxy`)

- **`/status.json`:** Exposes `egressProxy` with `enabled`, `listen`, `allowSocks5`, `allowHttpConnect`, `activeConns`, `totalConns`, `socks5Conns`, `httpConnectConns`, `denied`, `rejected`, `dialErrors`, and `protocolErrors`.
- **Metrics (`go-metrics` / Prometheus):**
  - `egress_proxy.conns.active` (gauge)
  - `egress_proxy.conns.total` (counter)
  - `egress_proxy.conns.socks5` (counter)
  - `egress_proxy.conns.http_connect` (counter)
  - `egress_proxy.denied` (counter)
  - `egress_proxy.rejected` (counter)
  - `egress_proxy.dial_errors` (counter)
  - `egress_proxy.protocol_errors` (counter)

---

## 2. Embedded Client-Side Proxy Router (`proxy_router:`)

`proxy_router` embeds a local SOCKS5 TCP CONNECT + HTTP CONNECT router inside Nebula so host processes and Docker containers can route outbound TCP connections through remote `egress_proxy` exit pools—either via dedicated per-pool local ports or by domain suffix rules—with zero external proxy processes.

Every listener auto-detects both **SOCKS5 TCP CONNECT** (`0x05`) and **HTTP CONNECT** on the same port and forwards domain requests to remote `egress_proxy` upstreams using SOCKS5 `ATYP 0x03` so DNS always resolves on the exit node.

### Routing, Self-Pool Short-Circuit & Failover

1. **Private/local listener binding:** Each `listeners[].listen` address is validated at startup and **must** bind to loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), ULA (`fc00::/7`), or one of this node's own overlay VPN IPs. Wildcards (`0.0.0.0`, `::`), public IPs, port `0`, and duplicate listen addresses are rejected.
2. **Domain, CIDR & Route-Set Rules:** Rules on a listener are evaluated in declared order:
   - **Domain suffix rules (`domains`):** Matched case-insensitively (trailing dot stripped, strict DNS label boundary: `"example.org"` matches `"example.org"` and `"api.example.org"`, never `"badexample.org"`).
   - **IP / GeoIP rules (`cidrs` / `route_sets`):** Matched against literal IP targets, or—when `match_resolved_ip: true` (default `false`)—against a lazy local DNS lookup (bounded by `dial_timeout`) that pins the resolved IP for the winning rule so the dial never re-resolves to a different IP. `domains` cannot be combined with `cidrs`, `route_sets`, or `match_resolved_ip`.
   - **Fallthrough & `pending_sync`:** Unmatched targets fall through to `default_pool` or `default_action` (`"direct"` or `"deny"`, defaulting to `"deny"` when neither is set; setting both is rejected). If any non-`optional` `route_set` is unloaded, `proxy_router` fails closed (`pending_sync: true`) rather than bypassing unloaded filters.
3. **Automatic self-pool short-circuit:** If a request resolves to a pool containing any of this node's own overlay VPN IPs (for example, a container on `ru-msk-1` targeting pool `ru`), `proxy_router` immediately short-circuits to **`direct`** local egress without hairpinning over Nebula, enforcing `allow_cidrs`, `deny_cidrs`, unconditional SSRF denials, `net.Dialer.Control`, and `mark`.
4. **Live peer health selection & failover:** Remote pool upstreams are ranked using Nebula's live peer health (`HostMap`, `path_probe` RTT/loss, `bulk_probe` state): healthy upstreams not in `failure_cooldown` are tried first, ordered by `RTTMs` (`strategy: lowest_rtt`, default) or config order (`strategy: ordered`), with unhealthy/cooled-down upstreams as last-resort fallback. On upstream TCP dial failure, SOCKS5 handshake/protocol failure, timeout, or upstream network/overload failure (never on explicit `0x02` policy denial), the failed upstream enters `failure_cooldown` and `proxy_router` immediately fails over to the next candidate (up to 3 attempts within `dial_timeout`).
5. **Warm standby tunnels:** When `warm_standby: true` (default) is set on any remote pool, a background goroutine periodically warms up to 2 standby peer tunnels per pool so failover requires zero handshake RTT.
6. **Live SIGHUP reload:** `pools`, `route_sets`, listener `rules`/`default_pool`/`default_action`, `allow_cidrs`, `deny_cidrs`, `mark`, `max_conns`, `dial_timeout`, `idle_timeout`, and `failure_cooldown` reload atomically without dropping active tunnels. Changing `proxy_router.enabled` or adding/removing/changing listener `listen` addresses requires a restart.

### Multi-Region Fleet Configuration Example

```yaml
proxy_router:
  # Startup-only. Default: false.
  enabled: true

  # Direct-path policy & concurrency limits (all reloadable).
  # Same SSRF defaults as egress_proxy when deny_cidrs is omitted.
  #deny_cidrs: []
  mark: 0
  max_conns: 4096
  dial_timeout: 10s
  idle_timeout: 5m
  failure_cooldown: 15s

  # Reloadable upstream egress_proxy pools.
  pools:
    fi:
      strategy: lowest_rtt
      warm_standby: true
      upstreams:
        - "10.100.0.1:4289" # eu-fi-1
        - "10.100.0.2:4289" # eu-fi-2
    de:
      strategy: lowest_rtt
      warm_standby: true
      upstreams:
        - "10.100.0.3:4289" # de-fra-1
        - "10.100.0.4:4289" # de-fra-2
    ru:
      strategy: ordered
      warm_standby: true
      upstreams:
        - "10.100.0.5:4289" # ru-msk-1
        - "10.100.0.6:4289" # ru-msk-2

  # Reloadable route sets (CIDR lists or GeoIP MMDB via path: or CP asset:).
  route_sets:
    geo-ru:
      type: mmdb
      asset: country-mmdb
      countries: ["RU"]
      optional: false
    corp-cidrs:
      type: cidr
      path: /etc/nebula/corp.lst
      watch_interval: 1m
      bounds:
        min_prefixes: 1
        max_prefixes: 100000

  # Listener bind addresses are startup-only; rules and defaults are reloadable.
  listeners:
    # Smart domain + IP/GeoIP router for apps/containers on a local Docker bridge:
    - listen: "172.18.0.1:4290"
      default_action: deny
      rules:
        - action: direct
          route_sets: ["geo-ru"]
          match_resolved_ip: true   # lazy DNS + IP pin; default false
        - pool: ru
          domains: ["local-service.example.ru", "portal.example.ru"]
        - pool: de
          domains: ["eu-api.example.de"]
        - pool: fi
          domains: ["global.example.com"]

    # Dedicated per-pool local ports:
    - listen: "172.18.0.1:4291"
      default_pool: fi
    - listen: "172.18.0.1:4292"
      default_pool: de
    - listen: "172.18.0.1:4293"
      default_pool: ru
```

### Control Plane Integration (`proxy_routers` in `topology.yaml`)

When managing the fleet declaratively via `control_plane`, define reusable templates under `proxy_routers:` in `topology.yaml` and attach them to profiles or nodes via `proxy_router: <name>` (with optional `proxy_router_override:`):
- Pools can list explicit `upstreams` (`["10.100.0.1:4289"]`) or resolve dynamically from topology nodes matching `dc`, `node_groups`, and `port` (defaulting to each matching node's active `egress_proxy` port).
- Recompiling `topology.yaml` automatically updates pool membership across all nodes and pushes hot-reloadable changes via `sync_agent` without restarting tunnels.

### Observability (`proxy_router`)

- **`/status.json`:** Exposes `proxyRouter` with `enabled`, `listeners`, `pools` (including per-pool `selfLocal` and per-upstream `healthy`, `hasTunnel`, `inCooldown`, `rttMs`, `lossPct`, `bulkState`), `activeConns`, `totalConns`, `socks5Conns`, `httpConnectConns`, `directConns`, `poolConns`, `selfShortCircuits`, `failovers`, `denied`, `rejected`, `dialErrors`, `protocolErrors`, `pending_sync`, and `blocking_route_sets`.
- **Metrics (`go-metrics` / Prometheus):**
  - `proxy_router.conns.active` (gauge)
  - `proxy_router.conns.total` (counter)
  - `proxy_router.conns.socks5` (counter)
  - `proxy_router.conns.http_connect` (counter)
  - `proxy_router.conns.direct` (counter)
  - `proxy_router.conns.pool` (counter)
  - `proxy_router.conns.self_short_circuit` (counter)
  - `proxy_router.failovers` (counter)
  - `proxy_router.denied` (counter)
  - `proxy_router.rejected` (counter)
  - `proxy_router.dial_errors` (counter)
  - `proxy_router.protocol_errors` (counter)
