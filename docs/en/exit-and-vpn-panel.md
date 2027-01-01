# Exit NAT, Isolated Exits, VPN Panel & Phone VPN

Dabula builds a complete zero-host-config exit gateway and client VPN stack directly into Nebula, covering server-side userspace NAT (`exit_nat`), client Active-Standby exit switching (`exit_client`), peer-isolated exits (`isolated_exit_cidrs`), the local web/CLI control panel (`vpn_panel`), and mobile phone QR provisioning (`phone_vpn` + `dabula-android`).

---

## 1. Userspace Exit NAT (`exit_nat:`)

> **Throughput & Scope Warning — Not for 10G / Datacenter Transit**
>
> `exit_nat` is an embedded userspace L3/L4 NAT proxy built on gVisor netstack. It is designed for **personal and selective VPN exit traffic** (typically tens to a few hundred Mbps per CPU core) where **zero host OS configuration** matters most—for example, running an exit node inside a distroless or unprivileged container without enabling `net.ipv4.ip_forward`, writing `iptables`/`nftables` `MASQUERADE` rules, or configuring `TCPMSS` clamping.
>
> It is **NOT intended for 10G or high-throughput datacenter L3 transit**. For multi-Gbps / 10G forwarding, keep `exit_nat.enabled: false` and use kernel L3 forwarding (`net.ipv4.ip_forward=1`) with `iptables`/`nftables` `MASQUERADE` (or routed subnets without NAT) and kernel `TCPMSS` clamping.

### How `exit_nat` Works

When `exit_nat.enabled: true`, inbound overlay packets that pass the Nebula firewall and are not addressed to this node's own overlay IP, broadcast address, or multicast are routed into the embedded gVisor netstack instead of the host TUN device:

1. **TCP:** Connections terminate in userspace in gVisor. Nebula dials the destination from the host network stack *before* completing the TCP handshake, so refused or unreachable targets immediately return an honest TCP `RST` to the peer instead of hanging an already-accepted socket.
2. **UDP:** Flows create per-4-tuple sessions proxied through connected host UDP sockets, torn down automatically after `udp_idle_timeout`.
3. **ICMPv4 Echo (`ping`):** Intercepted when `icmp_enabled: true`, probed via host ICMP sockets (`udp4` unprivileged ping sockets first, falling back to raw `ip4:icmp`), and answered with synthesized IPv4 + ICMPv4 Echo Replies.

All outbound sockets originate from the exit node's normal host network namespace, so replies route back naturally with zero `MASQUERADE` or `ip_forward` rules.

### Prerequisites

1. **Certificate subnet (`unsafe_networks`):** Sign the exit node's certificate with `-subnets 0.0.0.0/0` (and/or `::/0` or specific exit prefixes).
2. **Inbound firewall rule (`local_cidr`):** Because `default_local_cidr_any` defaults to `false`, add explicit `firewall.inbound` rule(s) with `local_cidr: 0.0.0.0/0` (and/or `::/0`):
   ```yaml
   firewall:
     inbound:
       - port: any
         proto: any
         group: exit-clients
         local_cidr: 0.0.0.0/0
   ```
3. **Client routing:** Configure `exit_client` or `tun.unsafe_routes` on client nodes.

### Configuration Reference (`exit_nat:`)

```yaml
exit_nat:
  enabled: true                 # Startup-only; default false
  mtu: 0                        # Reloadable; 0 = auto from peer route MTU / tun.mtu (clamped >= 576 IPv4 / >= 1280 IPv6)
  mark: 0                       # Reloadable; Linux SO_MARK (int or 0x hex; warning + no-op on non-Linux)
  allow_cidrs: []               # Reloadable; empty = own all non-local destinations
  #deny_cidrs: []               # Reloadable; defaults to RFC1918/CGNAT/link-local/ULA when omitted
  max_tcp_conns: 4096           # Reloadable
  max_udp_sessions: 4096        # Reloadable
  tcp_dial_timeout: 10s         # Reloadable
  tcp_idle_timeout: 5m          # Reloadable
  udp_idle_timeout: 2m          # Reloadable
  icmp_enabled: true            # Reloadable
```

### Security, Ownership & Default-Exit Advertisement

- **Ownership & no fall-through on deny:** When `allow_cidrs` is empty, `exit_nat` owns every non-local destination. When `allow_cidrs` is non-empty, only matching destinations are handled by `exit_nat`; non-matching `unsafe_routes` pass through to the host TUN device. If `exit_nat` owns a destination and drops it due to `deny_cidrs` or an unconditionally denied range, it is dropped (`exit_nat.dropped.denied`) and **never** falls through to the host TUN device.
- **SSRF & LAN protection:** Omitting `deny_cidrs` blocks `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7`, and `fe80::/10` by default. Set `deny_cidrs: []` explicitly to allow RFC1918 LAN targets behind the exit node. Loopback (`127.0.0.0/8`, `::1/128`), unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`), and this node's own overlay networks are **always unconditionally denied**.
- **Default-exit advertisement guard (`linkFlagExitNat` / `AdvertisesDefaultExit`):** An `exit_nat` node advertises `linkFlagExitNat` in lighthouse link reports (making it discoverable as an internet exit gateway in `exit_client` / `vpn_panel`) **only** when both hold:
  1. Its certificate includes a `/0` default prefix in `UnsafeNetworks` (`0.0.0.0/0` or `::/0`).
  2. `exit_nat.allow_cidrs` is empty or explicitly includes a `/0` prefix.

#### LAN-Only Exit Gateway Example

To expose `192.168.15.0/24` behind an `exit_nat` node without advertising it as a general internet exit:
1. Sign the gateway cert with `-subnets "192.168.15.0/24"` (no `0.0.0.0/0`).
2. Configure `exit_nat.allow_cidrs: ["192.168.15.0/24"]`, `exit_nat.deny_cidrs: []`, and `firewall.inbound` with `local_cidr: 192.168.15.0/24`.
3. Route the prefix on clients via `exit_client.split_routes` (`via: 10.100.0.30`). Because `AdvertisesDefaultExit` is `false`, `exit_client` excludes it from automatic default-exit discovery.

### MTU, Bidirectional TCP MSS Clamping & Limits

For every packet, `exit_nat` resolves `peerMTU` from the peer's overlay `MTUProvider` (`tun.routes` / `tun.mtu`), capped by `exit_nat.mtu` when `> 0` and clamped to `>= 576` (IPv4) / `>= 1280` (IPv6):
- **Bidirectional TCP MSS clamping:** Clamps TCP MSS to `min(existingMSS, peerMTU - ipHdrLen - 20)` on **both** inbound `SYN` and outbound `SYN-ACK` packets, recomputing TCP checksums in both directions.
- **IPv4 fragmentation & ICMP Frag Needed:** Outbound non-TCP IPv4 packets exceeding `peerMTU` with `DF=0` are fragmented into `<= peerMTU` IPv4 fragments. Packets with `DF=1` (or oversized IPv6 packets) are dropped, counted in `exit_nat.dropped.mtu`, and (for IPv4) answered internally with ICMPv4 Type 3 Code 4 (`nextHopMTU = peerMTU`).
- **Supported protocols:** TCP (IPv4 & IPv6), UDP (IPv4 & IPv6), ICMPv4 Echo (`ping`). Unsupported: SCTP, GRE, ESP, ICMPv6 Echo, raw broadcast/multicast.
- **ICMP permissions:** Unprivileged `udp4` ping sockets require Linux `net.ipv4.ping_group_range` to include Nebula's GID; otherwise raw `ip4:icmp` requires `CAP_NET_RAW`. Denial degrades ICMP gracefully without affecting TCP/UDP.
- **Resource bounds:** Active TCP connections capped by `max_tcp_conns` (excess SYNs receive `RST`, counted in `exit_nat.tcp.rejected`), active UDP sessions by `max_udp_sessions` (`exit_nat.udp.rejected`), and in-flight ICMP probes at `64` concurrent probes.
- **Metrics:**
  - `go-metrics`: `exit_nat.rx.packets`, `exit_nat.tx.packets`, `exit_nat.rx.bytes`, `exit_nat.tx.bytes`, `exit_nat.dropped.denied`, `exit_nat.dropped.mtu`, `exit_nat.tcp.active`, `exit_nat.tcp.rejected`, `exit_nat.tcp.dial_errors`, `exit_nat.udp.active`, `exit_nat.udp.rejected`.
  - Per-client Prometheus collector: `nebula_host_exit_nat_client_rx_bytes_total`, `nebula_host_exit_nat_client_tx_bytes_total`, `nebula_host_exit_nat_client_rx_packets_total`, `nebula_host_exit_nat_client_tx_packets_total`, `nebula_host_exit_nat_client_tcp_active`, `nebula_host_exit_nat_client_udp_active`, `nebula_host_exit_nat_client_info` (labels `client_ip`, `client_kind` = `node`/`phone`, and `client_name`).
  - `/status.json`: Includes `exitNat` object when enabled.

---

## 2. Client Active-Standby Routing (`exit_client:`)

`exit_client` uses **strict single-exit Active-Standby**, never ECMP across multiple exit nodes (NATed client connections break if packets from one flow bounce across two egress public IPs). All keys are live-reloadable:

```yaml
exit_client:
  # default_enabled: true       # Mutually exclusive with default_action
  default_action: exit          # exit | direct | drop (mutually exclusive with default_enabled)
  direct_mode: userspace        # userspace | os (startup-only for userspace DirectForwarder wiring)
  exits:
    - 10.100.0.1
    - 10.100.0.2
  # blocked_exits:              # Reloadable; excluded from Active-Standby selection & route_sets
  #   - 10.100.0.2
  exit_groups:
    eu-exits:
      - 10.100.0.1
      - 10.100.0.2
  pin_manual_exit: false        # When true, keeps a manual exit selection sticky even on transient blips
  auto_failover: true           # Default true
  auto_failback: false          # Default false (sticky standby prevents flapping)
  failover_interval: 3s         # Default 3s
  failover_threshold: 3         # Consecutive unhealthy/recovered ticks; default 3
  standby_warmup_interval: 20s  # Keep standby tunnels warm (0 disables); default 20s
  standby_warmup_count: 2       # Highest-priority standby exits to warm (default 2, max 3)
  split_routes:
    - cidr: 192.168.0.0/16
      direct: true
      comment: "keep local LAN direct"
    - cidr: 203.0.113.0/24
      via: 10.100.0.2
      comment: "pin prefix to secondary exit"
  route_sets:
    - name: geo-ru
      type: mmdb                # cidr | mmdb
      asset: country-mmdb       # CP-synced asset (or path: /etc/nebula/Country.mmdb)
      countries: ["RU"]
      action: direct            # via | direct | drop
      optional: false
    - name: blocked-ips
      type: cidr
      path: /etc/nebula/blocked.lst
      action: via               # pins to via[] or exit_group
      exit_group: eu-exits
      watch_interval: 1m
      bounds:
        min_prefixes: 10
        max_prefixes: 500000
        min_v4_bits: 8
        min_v6_bits: 16
```

### Failover, Hysteresis, Warm-Up, 7-Layer Precedence & Route Sets

- **Failover selection:** On `failover_threshold` consecutive unhealthy ticks (when `auto_failover: true`), switches to the healthy candidate with the lowest measured RTT (falling back to `exits` order on ties or when no candidate has a measured RTT).
- **Auto-failback & hysteresis:** When `auto_failback: true`, automatic mode switches back after `failover_threshold` healthy ticks if a higher-priority exit in `exits` beats the active exit's RTT with hysteresis ($\text{candRTT} + 5\,\text{ms} \le \text{activeRTT}$ or $\text{candRTT} \le 0.85 \cdot \text{activeRTT}$, or active has no measured RTT yet) or any healthy measured exit beats the active exit beyond hysteresis:
  $$\text{candRTT} + \max(10\,\text{ms},\; \text{activeRTT} / 5) < \text{activeRTT}$$
  Explicit manual selections (`SelectActiveExit` / `pin_manual_exit`) stay active while healthy and recover back after outages.
- **Blocked exits (`blocked_exits` & local `vpn_panel` Block/Unblock):** Exits listed in `exit_client.blocked_exits` (via YAML or Control Plane `HotConfigPatch` hot-sync) or blocked locally via `vpn_panel` / `nebula ctl vpn-exit-block` are excluded from active selection, failover, standby warm-up, and `route_sets` (`via:` / `exit_group`), forcing immediate failover if active. Policy-blocked exits (`blocked_exits`) cannot be unblocked locally (`vpn-exit-unblock`). Explicit Layer 3 `split_routes` (`via: <exit-ip>`) are exempt and continue routing as configured.
- **Restart stickiness (`manualExit` / `activeExit`):** When `vpn_panel` persists desired state (`desired.json`), `manualExit` (from explicit `SelectActiveExit`) and `activeExit` are restored across restarts unless the exit is blocked or removed from `exits`.
- **Standby warm-up & fast wake-up:** Periodically probes up to `standby_warmup_count` (default `2`, max `3`) standby exits every `standby_warmup_interval` (default `20s`) using lightweight 0-byte `TestRequest` packets to eliminate handshake RTT on failover. In addition, `connection_manager` wakes the monitor immediately via `NotifyPeerDegraded` whenever the active exit enters `pendingDeletion` or records a `bulk=cut`/`fail` result.
- **7-layer packet routing precedence:** Outbound packets in `inside.go` / `exit_client` are evaluated strictly in order:
  1. **Self / mesh VPN networks** (local host or direct Nebula peer).
  2. **Probe port overrides** (per-source-port active/standby path probes).
  3. **Static `split_routes` + pinned DNS IPs** (longest-prefix match; `via: <exit-ip>` or `direct: true`).
  4. **Dynamic `mesh_dns` split routes** (TTL-bounded `/32` and `/128` LPM entries).
  5. **`route_sets` (in declared order):** Matches large CIDR lists (`type: cidr`) or GeoIP MMDBs (`type: mmdb` with `countries`) loaded from local `path:` (hot-watched via `watch_interval`) or Control Plane `asset:`. Actions: `via` (`via:` IPs or `exit_group`), `direct`, or `drop`. `bounds` (`min_prefixes`, `max_prefixes`, `min_v4_bits`, `min_v6_bits`) rejects corrupted/truncated reloads while keeping the prior good table.
  6. **Specific `tun.unsafe_routes`** (`SpecificRoutesFor` with prefix length `> 0`).
  7. **Per-app UID rules (mobile) & `default_action`:** `exit` (routes via active exit), `direct` (userspace `DirectForwarder` when `direct_mode: userspace`), or `drop`.
- **`pending_sync` fail-closed semantics:** If any non-`optional` `via`/`drop` route set has not finished loading/syncing yet, `exit_client` enters `pending_sync: true` (`direct_suppressed: true`, listing `blocking_route_sets`), suppressing lower-priority Layer 5 `direct` rules and Layer 7 `default_action: direct` to fail closed (`drop`) until required tables load.

---

## 3. Isolated Exits (`isolated_exit_cidrs`) & Sub-CA Isolation

When untrusted/personal exit clients (or provisioned phones) share an overlay network, isolate them from peer-to-peer access and host services:

1. **Peer-isolation policy (`isolated_exit_cidrs` & `isolated_exit_allowed_targets`):**
   - Configured at top level (reloadable; lock-free `bart.Lite` prefix table):
     ```yaml
     isolated_exit_cidrs:
       - "10.100.200.0/24"       # Untrusted exit-only clients / phone pool
     isolated_exit_allowed_targets:
       - "10.100.0.1"            # Optional explicit targets (lighthouses & live exit_nat nodes are allowed automatically)
     ```
   - Peers in `isolated_exit_cidrs` can discover, query, handshake, and relay **only** to lighthouses, live `exit_nat` nodes (`linkFlagExitNat`), and explicit `isolated_exit_allowed_targets`. One isolated exit peer can **never** reach another isolated peer or internal mesh servers.
2. **Exit-only firewall modifier (`firewall.inbound[].exit_nat_only: true`):**
   - Valid only on `firewall.inbound` rules (non-boolean or outbound usage is rejected at config parse/reload).
   - When `exit_nat_only: true`, the rule matches **only** when `exit_nat` is enabled and the packet is destined for an external `exit_nat` destination—never for the exit node's own overlay IP, broadcast, limited broadcast, or multicast (so SSH/API ports on the exit node remain unreachable to exit-only peers).
3. **2-level Subordinate CA (`pki.issuer_cert` & `nebula-cert sign-subca`):**
   - Keeps the Root CA key completely offline and constrains Sub-CA authority (`-networks`, `-unsafe-networks`, `-groups`, `-duration`):
     ```sh
     nebula-cert sign-subca \
       -ca-crt ca.crt -ca-key ca.key \
       -name "phone-subca" \
       -networks "10.100.200.0/24" \
       -groups "phones,isolated-exit" \
       -out-crt subca.crt -out-key subca.key
     ```
   - Leaf nodes signed by a Sub-CA present their intermediate via `pki.issuer_cert: /etc/nebula/subca.crt` (reloadable, also supports inline PEM), which is sent in the handshake alongside the leaf cert so peers validate the full chain against `pki.ca`.

---

## 4. Local Web Control Panel (`vpn_panel:`)

`vpn_panel` provides an opt-in, self-contained local web UI (`GET /`) and JSON API for `exit_client`, split routing, channel telemetry, load testing, phone provisioning, and macOS host routing / PF killswitch / DNS switching. Disabled by default (`vpn_panel.enabled: false`).

![Local VPN Panel](../assets/vpn-panel-main.png)

### Security Model

1. **Loopback-only binding:** `vpn_panel.listen` (default `127.0.0.1:4288`) must resolve exclusively to loopback (`127.0.0.0/8`, `::1`, or `localhost` resolving only to loopback). Wildcard (`0.0.0.0`, `::`, `:4288`) and non-loopback addresses fail startup and `nebula -test`.
2. **DNS-rebinding protection:** Every HTTP request must carry a loopback `Host` header matching the listener port (`403` otherwise).
3. **CSRF & cross-origin protection:** Generates a per-process 32-byte `crypto/rand` hex token embedded in `GET /` (`<meta name="nebula-token">`). Every `POST` must send matching `X-Nebula-Token` (constant-time) and matching `Origin` host if present.
4. **Hardened offline operation:** Sets `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. Zero external CDN dependencies so the UI operates during a fail-closed killswitch.

### Web UI Controls & Audit Logging

- **Explicit fail-closed Killswitch vs VPN OFF:** Turning VPN OFF from the top bar (`#vpnToggleBtn`) sends only `{"defaultEnabled": false}` and **never** silently disables Killswitch (`#ksToggleBtn`); PF stays fail-closed until disabled explicitly via `#ksToggleBtn`, Card 2, or `nebula ctl vpn-off`.
- **Audit logs:** Every state mutation (`apply_update`, `disable_vpn`, `select_exit`, `set_split_routes`, `upsert_split_route`, `delete_split_route`) emits an `Info` structured log with `defaultEnabled`, `killswitch`, `alwaysOn`, `blockIPv6`, `manageDNS`, `activeExit`, and `splitCount`.

### HTTP JSON API (`vpn_panel.listen`)

All `POST` endpoints require `X-Nebula-Token` and matching loopback `Host` / `Origin`:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Self-contained HTML/JS control panel UI with embedded CSRF token. |
| `/api/state` | `GET` | Live `vpnPanelState` snapshot (exit client including `default_action`, `route_sets`, `pending_sync`, `direct_suppressed`, `blocking_route_sets`, OS status, protection flags, split routes, uplinks, lighthouses, direct/relayed peers, bypass routes, phone summary). |
| `/api/vpn` | `POST` | Atomically updates `defaultEnabled`/`defaultAction`, `exits`, `activeExit`, `autoFailover`, `autoFailback`, `alwaysOn`, `killswitch`, `blockIPv6`, `manageDNS`, `dnsServers`, `bypassCIDRs` with rollback on OS failure. |
| `/api/exit/select` | `POST` | Switches active exit (`{"exit": "<vpn_ip>"}`) in userspace without touching host routes, PF, or DNS. |
| `/api/exit/block` | `POST` | Blocks or unblocks a local exit (`{"exit": "<vpn_ip>", "blocked": true\|false}`); config-policy `blocked_exits` cannot be unblocked locally. |
| `/api/exit/explain` | `GET`, `HEAD` | Evaluates 7-layer routing for `?ip=<addr>` without DNS lookups, returning `layer`, `decision`, `target`, `rule`, `pending_sync`, and `skipped_layers`. |
| `/api/split` | `POST` | Replaces `splitRoutes` (`{"splitRoutes": [{"cidr", "via", "direct", "comment"}]}`), reconciling `exit_client`, OS routes, and `desired.json`. |
| `/api/external-ip` | `POST` | Probes external egress IP & latency (4s timeout) -> `{"ip", "endpoint", "elapsedMs", "error"}`. |
| `/api/load-test` | `POST` | Runs an exit throughput/latency load test (when configured). |
| `/api/phones` | `GET` | Lists managed phone entries, pool CIDR, `canIssue`, and `revokeAllBefore`. |
| `/api/phones/issue` | `POST` | Issues a new phone cert + QR `dabula1:`/`dabula://` payload (`{"name", "ttlHours"}`). |
| `/api/phones/reissue` | `POST` | Reissues credentials for an existing phone entry. |
| `/api/phones/rename` | `POST` | Renames a phone entry. |
| `/api/phones/revoke` | `POST` | Revokes a phone certificate / entry. |
| `/api/phones/sync` | `POST` | Triggers immediate phone registry sync across peers. |
| `/api/desktop/import/inspect` | `POST` | Parses/inspects a `dabula1:` or `dabula://import?p=...` payload before saving. |
| `/api/desktop/import/save` | `POST` | Validates and writes an imported `0600` desktop config. |

### Configuration (`vpn_panel:`)

```yaml
vpn_panel:
  enabled: true                          # Startup-only; default false
  always_on: false                       # Reloadable; zero-leak killswitch across restarts
  listen: 127.0.0.1:4288                 # Startup-only; loopback-only enforced
  state_dir: /var/run/nebula-vpn-panel   # Startup-only; mode 0700
  dns:                                   # Reloadable
    - 1.1.1.1
    - 8.8.8.8
  bypass_cidrs:                          # Reloadable
    - 192.168.0.0/24
    - 172.20.0.0/16
```

### macOS PF Killswitch, Crash Recovery, Always-On & LaunchDaemon

On macOS (`darwin`), changing system routes (`route`), loading PF rules (`pfctl`), and switching DNS (`networksetup`) require **root** (`sudo` or `LaunchDaemon`). On Linux and other OSes, OS PF/DNS reports `supported: false` while `exit_client` Active-Standby, split routing, telemetry, and external IP checks remain active.

- **Crash recovery (`pf.token` & `os_state.json`):** Stored in `vpn_panel.state_dir` (default `/var/run/nebula-vpn-panel`, mode `0700`). Clean shutdown calls `Restore()` unless Always-On + Killswitch are active. After an unclean exit (`SIGKILL`/crash) when Always-On is off, startup `Recover()` restores `/etc/pf.conf`, releases `pfctl -X`, and reverts saved DNS/routes.
- **Always-On zero-leak restart & `-vpn-restore`:** With `always_on: true`, mutations persist atomically (`0600`) to `<state_dir>/desired.json`. Shutdown with Killswitch active skips `Restore()` so PF remains fail-closed across restarts. On startup, Nebula adopts `<state_dir>/pf.token` in-place via `pfctl -f <pf.conf>` without flushing states or leaking packets. Escape hatch while stopped:
  ```sh
  sudo nebula -vpn-restore -config /etc/nebula/config.yml
  ```
- **Network-change auto-rebind, PF route tables & DNS pinning:** Receives debounced (`1s`) `OnNetworkChange()` events plus a **2-second physical gateway watcher** (`pollPhysicalGateway`). If `route -n get default` temporarily reports no gateway, PF and tunnel routes remain active (fail-closed) until a gateway returns. Active `0.0.0.0/1`, `128.0.0.0/1`, and unchanged split-tunnel routes stay in-place without flapping, and narrow `via:` split routes override broader `bypass_cidrs` by longest-prefix match. When `route_sets` or `default_action: direct` are active under PF killswitch, PF populates persistent tables `<via_static_nets>` (Layer 3 static `via` + pinned DNS), `<direct_dynamic>` (Layer 4 `mesh_dns` direct hits), `<direct_nets>` (Layer 5 active `direct` prefixes minus overlapping `via`/`drop` prefixes), and `<via_nets>` (Layer 5 `via`/`drop` prefixes), keeping the catch-all `block drop out quick all` armed whenever `default_action != "direct"` or `pending_sync` is true. With `default_action: direct` and `manageDNS`, configured DNS server IPs are pinned via `SetPinnedViaIPs` in Layer 3 + `<via_static_nets>` so DNS never leaks outside the tunnel.
- **macOS LaunchDaemon priority warning:** Install `/Library/LaunchDaemons/net.defined.nebula.plist` with `<key>ProcessType</key><string>Interactive</string>` and `<key>Nice</key><integer>-10</integer>` (matching `examples/service_scripts/nebula.plist` and `nebula.service`).
  > **Warning:** Never set `ProcessType=Background` on macOS (especially Apple Silicon)—Background QoS (`PRI 4T`) pins Nebula to Efficiency cores, causing multi-second scheduler stalls, UDP drops, `path_probe`/`bulk_probe` timeouts, and false `exit_client` failovers.
  Verify with: `ps -eo pid,ni,pri,comm | grep '[n]ebula'` (expect `NI -10` and non-4 `PRI`).

### CLI Control (`nebula ctl vpn-*`)

All VPN actions work over `/var/run/nebula/ctl.sock` (with `-json` / `-pretty` support). When `vpn_panel.enabled` is `false`, `nebula ctl vpn-*` falls back directly to userspace `exit_client` (without macOS PF/DNS or `desired.json`):

```sh
nebula ctl vpn-status -pretty
nebula ctl vpn-on -exits 10.100.0.1,10.100.0.2 -exit 10.100.0.1 -default-action exit -killswitch -always-on -dns -dns-servers 1.1.1.1,8.8.8.8
nebula ctl vpn-exit 10.100.0.2
nebula ctl vpn-exit-block 10.100.0.2
nebula ctl vpn-exit-unblock 10.100.0.2
nebula ctl vpn-split-add -cidr 192.168.15.0/24 -via 10.100.0.30 -comment "Office LAN"
nebula ctl vpn-split-del 192.168.15.0/24
nebula ctl vpn-off -clear-split
nebula ctl vpn-external-ip -json
```

---

## 5. Phone VPN Registry (`phone_vpn:`) & Android (`dabula-android`)

`phone_vpn:` enables managing and issuing isolated mobile client profiles (`dabula1:...` QR / `dabula://import?p=...` deep links) directly from an admin node or `vpn_panel`.

![Phone QR Provisioning & Desktop Import](../assets/vpn-panel-phones-import.png)

### Configuration Reference (`phone_vpn:`)

```yaml
phone_vpn:
  enabled: true                          # Startup-only; default false
  state_file: /var/lib/dabula/phones.json # Startup-only; persisted phone registry
  pool_cidr: 10.100.200.0/24             # Reloadable; IPv4 <= /30 or IPv6 <= /126 (no /0)
  default_ttl: 8760h                     # Reloadable; default 8760h (365d)
  admin_groups: ["admins"]               # Reloadable; peers allowed to query/sync registry
  exits: ["10.100.0.1", "10.100.0.2"]    # Reloadable; advertised exit VPN IPs in QR bundles
  issuer_cert: /etc/nebula/phone-subca.crt # Optional Sub-CA issuer cert for phone leaf certs
  issuer_key: /etc/nebula/phone-subca.key  # Optional Sub-CA issuer key
  root_ca_cert: /etc/nebula/ca.crt         # Root CA embedded in generated mobile bundles
  peer_ca_cert: /etc/nebula/ca.crt         # Optional peer CA trust anchor
```

All phone management operations (list, issue with optional custom TTL, reissue, rename, revoke, and peer sync) are exposed in `vpn_panel` under `/api/phones*`.

### Companion Android Client (`dabula-android`)

- **Repository:** [nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android)
- **Core library (`mobile/` -> `dabula.aar`):** Built with `mobile/build-aar.sh` (`-trimpath -ldflags="-s -w"`, defaults `--target android/arm64 --api 26 --javapkg org.dabula.vpn.core`).
- **Multi-Network Multiplexing (`MultiNode`) & Userspace Direct:** Manages up to **8 concurrent Nebula networks** (`maxMuxNetworks = 8`) over a single Android `VpnService` TUN descriptor (`defaultMuxTunIP = 100.64.250.2`) with gVisor userspace NAT, shared userspace `DirectForwarder` (`direct_mode: userspace`, emitted automatically in `phone_profile`), socket protection (`PlatformCallback`), and live `ControlPlaneSync` integration (`ConfigureControlPlaneSync`, `TriggerSyncNow`, `SetSyncAutoApply`, `ApprovePendingSync`, `GetSyncStatusJSON`).
- **Route Sets, Local Overrides & Offline Cache (`RouteSetBlobStore`):** Shares one content-addressed `RouteSetBlobStore` across `MultiNode` networks, verifies offline owner pins synchronously before `ctrl.Start()`, and exports gomobile bindings (`SeedSyncedRouteSets`, `SetLocalRouteSetOverrides`, `GetRouteSetStatusJSON`, `RemoveRouteSetOwner`, `PruneRouteSetOwners`) so synced policies and local overrides merge cleanly with `pending_sync` visibility.
- **Per-App UID Routing:** `SetAppRoutes` / `SetDefaultNetwork` / `SelectExit` / `SetExitPool` pin individual Android apps (by UID) to a specific Nebula network and exit pool.
- **Embedded Mobile MeshDNS (`100.64.250.53:53`):** Intercepts DNS traffic addressed to `100.64.250.53:53` inside the mobile TUN, serves `*.mesh` records locally (`UpdateMeshHosts`, `SetDomainRoutes`, `UpdateExitGroups`), and injects TTL-bounded split routes into the active `exit_client`.
