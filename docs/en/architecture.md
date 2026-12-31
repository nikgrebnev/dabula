# Dabula Architecture

Dabula is a production-hardened fork of [Slack's Nebula](https://github.com/slackhq/nebula) (`https://github.com/nikgrebnev/dabula`, mirror branch `dabula/v1.12` on `nikgrebnev/nebula`). It preserves Nebula's core cryptographic identity and zero-trust UDP mesh while solving real-world failure modes observed across lossy cross-border WANs, DPI/TSPU middleboxes, multi-WAN servers, zero-root container exits, desktop killswitches, mobile fleets, and post-quantum migration.

---

## 1. Upstream Nebula Foundation

At its core, Dabula inherits Nebula's proven architecture:

- **Zero-trust PKI identity:** Every node holds an X.509-like Nebula certificate signed by an offline CA (or constrained Sub-CA) binding its **overlay IP/CIDR**, **hostname**, **security groups**, and optional **`unsafe_networks`**.
- **Noise Protocol mutual authentication:** Tunnels authenticate both endpoints and establish forward-secret ephemeral keys using the Noise `IX` pattern (`AES-256-GCM` or `ChaCha20-Poly1305`) over UDP.
- **Lighthouses & hole punching:** Lighthouses maintain a soft-state directory mapping overlay IPs to observed underlay `ip:port` endpoints and coordinate NAT hole punching (`punchy`) so peers establish direct P2P UDP tunnels whenever possible.
- **Identity-based firewall:** Every packet traversing the TUN interface passes a default-deny stateful firewall matching certificate `group`/`groups`, `host`, `ca_name`/`ca_sha`, and `local_cidr`.

---

## 2. What Dabula Adds

### 2.1 Multi-Uplink Active Failover (`listen.uplinks`)

Standard Nebula opens one UDP listener (`listen.host:listen.port`). Dabula's `listen.uplinks` opens up to **4 dedicated UDP sockets** (`routines: 1` required; fixed `port` required on `uplinks[0]` for lighthouses):

- Each uplink socket binds its own `host`, `port`, and optional Linux `mark` (`SO_MARK`, e.g. `"0x65"`).
- On multi-WAN Linux routers, pairing `mark` with `ip rule fwmark` forces each socket out of a separate ISP routing table.
- On anti-DPI nodes, binding 2–4 sockets with `port: 0` spreads traffic across independent UDP 5-tuples.
- Secondary uplinks discover their external NAT-mapped `ip:port` via lightweight `HostWhoami` probes to lighthouses and advertise all discovered endpoints to peers automatically.

### 2.2 Active Path Probing, 32 KB Anti-DPI Bulk Probes & 2-Hop Relay Chains

Standard Nebula switches away from a path only when a tunnel dies completely. Dabula continuously measures **every candidate path** (direct remotes + established relays + 2-hop relay chains) and steers traffic proactively:

```
  laptop-alice (10.100.0.11)
     ├── Direct UDP (uplink 0 / uplink 1) ──[path_probe: 18ms, bulk: cut!]──✗ excluded by bulk_probe_gate
     ├── 1-Hop Relay A (10.100.0.2)       ──[path_probe: 42ms, bulk: ok]───✓ active or backup
     └── 2-Hop Chain: Relay A -> Relay B  ──[path_probe: 58ms, bulk: ok]───✓ automatic detour when 1-hop fails
```

- **Active path probing (`timers.path_probe_interval`):** Sends tiny latency/loss probes across all candidate paths, pins traffic to the lowest rolling median RTT path beating the current path by `path_probe_margin` (default `10ms`), and optionally spreads equivalent relays via `path_probe_spread`.
- **32 KB DPI / PMTUD bulk probing (`timers.bulk_probe_interval`, `bulk_probe_gate`):** Middleboxes that allow small keepalives but drop UDP flows after ~16 KB look "healthy" to 16-byte probes. Dabula sends staggered 32 KB `TestRequest` bursts (`30 x 1152B`) per leg (`ok`, `cut`, `fail`). When `bulk_probe_gate: true`, paths marked `cut` or `fail` are excluded from selection and direct promotion is held until direct passes a 32 KB check.
- **2-hop relay chains (`relay.use_map`, `relay.chain_peers`, `relay.use_chains`):** Lighthouses collect `link_report_interval` metrics and distribute a compact link map (`map_push_interval`). When neither direct UDP nor a single relay reaches a peer, nodes compute 1-hop (`use_map: true`) or 2-hop (`use_chains: true`) detours across consenting relays (`chain_peers`). `relay.low_mtu: true` keeps narrow-MTU relays out of automatic detours.
- **Coordinated `"PNCH"` direct recovery (`timers.relay_direct_retry_interval`):** Relay-only tunnels periodically coordinate synchronized UDP hole punching (`"PNCH"`) over the existing relayed tunnel and run a direct-only handshake. If direct succeeds, traffic promotes smoothly; if blocked, the active relayed tunnel is never disturbed.

### 2.3 Embedded gVisor Exit NAT & Isolated Exit Pools

Dabula embeds a userspace L3/L4 NAT engine (`exit_nat`) powered by gVisor netstack:

- **Zero host OS networking changes:** Works inside distroless or unprivileged containers without `net.ipv4.ip_forward`, `iptables`/`nftables` `MASQUERADE`, or kernel `TCPMSS` clamping.
- **Honest TCP RST & bidirectional MSS clamping:** Dials the upstream host before completing the gVisor TCP handshake and clamps MSS in both directions to `min(peerRouteMTU, exit_nat.mtu)`.
- **Active-Standby `exit_client`:** Strictly single-exit (never ECMP, avoiding broken public-IP flows), with automatic health-check failover (`auto_failover`), hysteresis-guarded failback (`auto_failback`), standby tunnel warm-up (`standby_warmup_count`), and longest-prefix `split_routes` (`direct: true` or `via: <exit-ip>`).
- **Data-plane isolation (`isolated_exit_cidrs` & `exit_nat_only`):** Restricted exit guests in `isolated_exit_cidrs` are blocked from lateral mesh peer-to-peer traffic at the packet/firewall layer (permitted only to `isolated_exit_allowed_targets`), while `exit_nat_only: true` on `firewall.inbound` guarantees their exit flows terminate strictly inside `exit_nat` and never reach the exit host's local TUN/services.

### 2.4 Embedded Egress Proxy & Proxy Router (`egress_proxy` + `proxy_router`)

When you want per-application or per-domain egress without altering host routing tables or requiring `unsafe_networks` in certificates:

- **`egress_proxy`** binds strictly to the exit node's own overlay VPN IP (for example `10.100.0.21:4289`), auto-detects **SOCKS5 TCP CONNECT** (`0x05`) and **HTTP CONNECT** on the same port, and enforces SSRF/DNS-rebinding checks twice (pre-dial + inside `net.Dialer.Control`).
- **`proxy_router`** runs locally on client hosts or Docker bridges (`127.0.0.1:4290`, `172.18.0.1:4290`), matches strict DNS suffix rules (`domains`) to `direct` or named upstream pools (`lowest_rtt` or `ordered`), warms standby peer tunnels (`warm_standby: true`), short-circuits self-pools locally, and fails over immediately on dial errors.

### 2.5 Declarative Control Plane, Live Sync & Split-DNS

Dabula embeds an optional, zero-database Control Plane (`control_plane:`), signed live sync (`sync_agent:`), in-mesh certificate renewal, and local Split-DNS (`mesh_dns:`):

```
  topology.yaml (defaults -> profiles -> nodes)
         │
         ▼  validate every compiled YAML (nebula -test) + write history/rev-NNNN.yaml
  Control Plane (Dual-Contour Security)
    ├── Admin & Mesh Sync Contour: control_plane.listen (127.0.0.1:4299 / mesh IP)
    │     ├── GET /                4-Tab Web Constructor UI (X-Dabula-Admin-Token)
    │     ├── /api/cp/sync/bundle  Ed25519-signed node bundle
    │     └── /api/cp/renew        In-mesh Sub-CA cert rotation (X25519 / P-256 PoP)
    └── Isolated Enrollment Contour: control_plane.bootstrap_listen (0.0.0.0:4300)
          ├── GET /bootstrap/install.sh   1-command SHA256SUMS-verified bootstrap
          └── POST /api/cp/enroll         Single-use SHA-256 token -> -enroll-apply
```

#### 3-Layer Inheritance (`topology.yaml`)

```
  defaults  ──▶  profiles (ordered list)  ──▶  nodes (per-node overrides)
     └──────────────────────────────────────────────┴──▶ compiled node config.yaml
```

#### 45-Second Dead Man's Switch Rollback (`sync_agent:`)

```
  New Ed25519-signed bundle arrives
         │
         ▼
  Save last_known_good.yml + write pending_rollback.json (0600)
         │
         ▼
  Apply config (reload or restart) ──▶ Arm 45s Dead Man's Switch timer
         │
         ├── Control Plane reachable within 45s ──▶ Clear pending_rollback.json (Commit)
         └── Unreachable after 45s OR crash-restart (Docker/systemd/launchd)
                   └── Pre-boot recovery / timer restores last_known_good.yml
```

- **2-Level Sub-CA & In-Mesh Renewal:** `control_plane.ca_cert` / `ca_key` + `root_ca_cert` let the Control Plane sign node certs and process `sync_agent.auto_renew: true` rotations via Proof-of-Possession without ever placing the Root CA key online.
- **Opt-in Split-DNS (`mesh_dns:`):** Local UDP+TCP resolver (`127.0.0.1:5353`) resolving `*.mesh` from the compiled node map without touching `/etc/resolv.conf`, plus dynamic `domain_routes` injecting TTL-bounded `/32`/`/128` entries into `exit_client`.

### 2.6 Post-Quantum Hybrid KEM & Reed-Solomon FEC Handshakes

Dabula supports v2 post-quantum hybrid and pure-PQ suites (`Ed25519-MLKEM768-MLDSA65`, `P384-MLKEM1024-MLDSA87`, `MLKEM1024-MLDSA87`). Because PQC keys and composite signatures exceed a single UDP packet, `handshake/fragment` transparently splits `msg1`/`msg2`/`msg3` into `<= 1200 B` packets (`1232 B` when relayed) protected by systematic Cauchy Reed-Solomon FEC over `GF(2^8)`:

- Any `K` distinct symbols reconstruct the message; retries transmit fresh repair symbols so partial attempts combine.
- Repair fragments trail data fragments by `handshakes.repair_delay` (default `try_interval / 10`) to survive burst tail drops.
- Responders enforce QUIC-style 3x amplification caps and stateless HMAC-SHA-512 cookies under load.

### 2.7 Built-in Web UIs & Android Companion

- **`status.listen` (`127.0.0.1:4280`):** Live `/status`, `/status.json`, interactive `/map` topology + path matrix (`/map.json`), and on-demand `POST /bulk-test`.
- **`vpn_panel` (`127.0.0.1:4288`):** Loopback-hardened desktop control panel with CSRF token, macOS PF fail-closed killswitch, Always-On zero-leak restart, `-vpn-restore` escape hatch, split routing, Sub-CA phone QR issuer (`phone_vpn`), and `dabula1:`/`dabula://` desktop profile import.
- **Control Plane Web Constructor (`control_plane.listen`):** Zero-DB 4-tab web UI for fleet management, profile inheritance, firewall/domain policies, YAML diff, and revision rollback.
- **Standalone Constructor (`docs/constructor/index.html`):** Offline-capable static config generator ([docs](constructor.md)).
- **Android Client:** [nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android) with multi-network muxing and QR enrollment.

![Dabula /status overview](../assets/status-overview.png)

![Dabula /map mesh topology graph](../assets/mesh-map-graph.png)
