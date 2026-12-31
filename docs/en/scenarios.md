# 10 Real-World Dabula Scenarios

Every scenario below includes the problem statement, architecture summary, ready-to-run configuration snippet linking to [`examples/scenarios/`](../../examples/scenarios/), verification commands, and operational gotchas. All examples use synthetic addresses (`10.100.0.0/24`, `198.51.100.x`, `203.0.113.x`, `cp.example.com`).

---

## 1. Minimal Cross-Region Mesh & Channel Performance Tuning

- **Files:** [`examples/scenarios/01-minimal-mesh/`](../../examples/scenarios/01-minimal-mesh/) ([`lighthouse.yml`](../../examples/scenarios/01-minimal-mesh/lighthouse.yml), [`node-a.yml`](../../examples/scenarios/01-minimal-mesh/node-a.yml), [`node-b.yml`](../../examples/scenarios/01-minimal-mesh/node-b.yml))

### Problem

Connecting hosts across regions (for example `ru-msk-1` ↔ `de-fra-1` via `eu-fi-1`) often suffers from mysteriously slow single-stream TCP (`iperf3` shows ~20–30 Mbit/s even though `-P 5` reaches 100–150+ Mbit/s). Across a 30–60 ms WAN with even **~0.1% background packet loss**, Linux's default TCP **CUBIC** halves its congestion window on each loss event inside the single encrypted UDP tunnel, whereas parallel streams aggregate independent windows.

### Architecture Summary

- One lighthouse (`eu-fi-1`, `10.100.0.1`) and two peers (`ru-msk-1` `10.100.0.11`, `de-fra-1` `10.100.0.12`).
- Large UDP socket buffers (`read_buffer: 4194304`, `write_buffer: 4194304`), `tun.tx_queue: 5000`, `tun.mtu: 1380`.
- Host Linux TCP congestion control switched to **`bbr` + `fq`** pacing (BBR models bottleneck bandwidth and min-RTT instead of collapsing `cwnd` on ~0.1% random loss).

### Key YAML & OS Tuning

```yaml
listen:
  host: 0.0.0.0
  port: 4242
  read_buffer: 4194304
  write_buffer: 4194304
tun:
  dev: nebula0
  mtu: 1380
  tx_queue: 5000
timers:
  path_probe_interval: 30s
  path_probe_margin: 10ms
```

Enable BBR + `fq` and larger kernel UDP limits on Linux peers:

```sh
sudo sysctl -w net.core.default_qdisc=fq
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

### Verification

```sh
sudo nebula -test -config examples/scenarios/01-minimal-mesh/node-a.yml
ping -c 4 10.100.0.12
# Compare single-stream CUBIC vs BBR inside the tunnel:
iperf3 -c 10.100.0.12 -t 10 -C bbr
```

### Gotchas

- Always configure BBR on **both** sender and receiver hosts for bidirectional transfers.
- See [Troubleshooting — Throughput Diagnosis](troubleshooting.md#throughput--asymmetric-speed-diagnosis) for why per-packet multi-port UDP striping hurts TCP.

---

## 2. Bypassing Per-5-Tuple ~16 KB DPI/TSPU UDP Cuts

- **Files:** [`examples/scenarios/02-anti-dpi-multiport/`](../../examples/scenarios/02-anti-dpi-multiport/) ([`lighthouse-multiuplink.yml`](../../examples/scenarios/02-anti-dpi-multiport/lighthouse-multiuplink.yml), [`node-multiport.yml`](../../examples/scenarios/02-anti-dpi-multiport/node-multiport.yml))

### Problem

Stateful DPI/TSPU middleboxes frequently allow small UDP keepalives and handshakes, or let the first ~16 KB through on `:4242`, then silently blackhole that specific 5-tuple. Tiny 16-byte path probes still report `0%` loss while real TCP/bulk traffic stalls completely.

### Architecture Summary

- Move the lighthouse off well-known UDP `:4242` onto multiple custom ports (`51821`, `51822`, `51823`).
- Configure `listen.uplinks` on client nodes with **3 ephemeral sockets (`port: 0`)** and **`routines: 1`** so each uplink opens an independent random source port (distinct 5-tuple).
- Enable `timers.bulk_probe_interval: 2m` and `timers.bulk_probe_gate: true` so Dabula sends 32 KB `TestRequest` bursts (`30 x 1152B`) per path and automatically excludes any path reporting `bulk=cut` or `bulk=fail`.

### Key YAML

```yaml
routines: 1
listen:
  read_buffer: 4194304
  write_buffer: 4194304
  uplinks:
    - {name: p1, host: 0.0.0.0, port: 0}
    - {name: p2, host: 0.0.0.0, port: 0}
    - {name: p3, host: 0.0.0.0, port: 0}
timers:
  path_probe_interval: 20s
  bulk_probe_interval: 2m
  bulk_probe_gate: true
```

### Verification

```sh
# Trigger an immediate 32 KB sweep across all active peers:
curl -s -X POST http://127.0.0.1:4280/bulk-test | jq .
# Or inspect the Path Matrix & Bulk column at http://127.0.0.1:4280/map
```

![Dabula /map matrix showing bulk probe status and relay detour visibility](../assets/mesh-map-matrix-bulk.png)

### Gotchas

- `listen.uplinks` **requires `routines: 1`** (rejected at startup and `-test` if `routines > 1`).
- On a lighthouse (`am_lighthouse: true`), `listen.uplinks[0].port` **must be fixed (> 0)** — `port: 0` on `uplinks[0]` is rejected.

---

## 3. Multi-WAN Linux Server with Dual ISPs

- **Files:** [`examples/scenarios/03-multi-wan-linux/`](../../examples/scenarios/03-multi-wan-linux/) ([`node-dual-wan.yml`](../../examples/scenarios/03-multi-wan-linux/node-dual-wan.yml), [`policy-routing.sh`](../../examples/scenarios/03-multi-wan-linux/policy-routing.sh))

### Problem

A Linux gateway server (`office-gw`) has two physical ISPs (`eth0` via `198.51.100.1`, `eth1` via `203.0.113.1`). With a single Nebula UDP socket, all outbound mesh packets follow the single main default route, leaving ISP 2 idle and causing outage when ISP 1 degrades.

### Architecture Summary

- Define two uplinks in `listen.uplinks`, tagging each socket with a distinct Linux `SO_MARK` (`"0x65"` and `"0x66"`).
- Pair those marks with Linux `ip rule fwmark` policy routing tables (`101` and `102`) in [`policy-routing.sh`](../../examples/scenarios/03-multi-wan-linux/policy-routing.sh).
- Secondary uplinks discover their external NAT-mapped IP:port via `HostWhoami` and advertise both uplinks to peers; `path_probe_interval` automatically pins traffic to the healthier/faster ISP.

### Key YAML & Routing Commands

```yaml
routines: 1
listen:
  uplinks:
    - {name: isp1, host: 0.0.0.0, port: 4242, mark: "0x65"}
    - {name: isp2, host: 0.0.0.0, port: 4243, mark: "0x66"}
timers:
  path_probe_interval: 15s
  bulk_probe_gate: true
```

```sh
sudo sh examples/scenarios/03-multi-wan-linux/policy-routing.sh
sudo nebula -test -config examples/scenarios/03-multi-wan-linux/node-dual-wan.yml
```

### Verification

```sh
ip rule show
curl -s http://127.0.0.1:4280/status.json | jq '.uplinks, .peers[].paths'
```

### Gotchas

- Setting `SO_MARK` requires `CAP_NET_ADMIN` (or running as root).
- Keep `rp_filter` loose (`net.ipv4.conf.all.rp_filter=2`) on dual-WAN Linux interfaces so asymmetric inbound replies are not dropped by reverse-path filtering.

---

## 4. Relays, 2-Hop Relay Chains & Automatic Direct Recovery

- **Files:** [`examples/scenarios/04-relays-and-chains/`](../../examples/scenarios/04-relays-and-chains/) ([`relay-a.yml`](../../examples/scenarios/04-relays-and-chains/relay-a.yml), [`relay-b.yml`](../../examples/scenarios/04-relays-and-chains/relay-b.yml), [`client-chains.yml`](../../examples/scenarios/04-relays-and-chains/client-chains.yml))

### Problem

Strict NATs or regional firewall blocks can sever both direct UDP and a single relay's direct link to the destination. Meanwhile, once a tunnel falls back to a relay, standard Nebula tends to stay stuck on the relay even after direct connectivity recovers.

### Architecture Summary

- Both `relay-a` (`10.100.0.2`) and `relay-b` (`10.100.0.3`) set `relay.am_relay: true` and list each other in `relay.chain_peers`.
- Lighthouses aggregate `link_report_interval` stats and push the link map (`map_push_interval`).
- `us-nyc-1` enables `relay.use_map: true` (1-hop detours) and `relay.use_chains: true` (2-hop `Relay A -> Relay B` fallback when neither direct nor 1-hop succeeds), plus `timers.relay_direct_retry_interval: 3m` for non-disruptive coordinated `"PNCH"` direct recovery.
- Optional **nodirect** isolation uses `lighthouse.remote_allow_list` to block direct UDP to a restricted underlay IP while still allowing relayed communication (on lighthouses, pair with `lighthouse.serve_allow_list` if the lighthouse must store/serve that IP without punching it directly).

### Key YAML

```yaml
# On Relay A (10.100.0.2) and symmetrically on Relay B (10.100.0.3):
relay:
  am_relay: true
  low_mtu: false       # set true on narrow-MTU relays so map detours skip them
  use_map: true
  chain_peers: ["10.100.0.3"]

# On client node:
relay:
  use_relays: true
  use_map: true
  use_chains: true
  relays: ["10.100.0.2", "10.100.0.3"]
timers:
  path_probe_interval: 20s
  path_probe_spread: 15
  relay_direct_retry_interval: 3m
```

### Verification

```sh
sudo nebula ctl print-relays
curl -s http://127.0.0.1:4280/map.json | jq '.detours'
```

### Gotchas

- `chain_peers` is **mutual**: both Relay A and Relay B must set `am_relay: true` and include each other's overlay IP in `chain_peers`.
- If `timers.rehandshake_interval > 0` is set, it overrides `relay_direct_retry_interval`; prefer `relay_direct_retry_interval` because `"PNCH"` probes direct UDP without tearing down the working relayed tunnel.

---

## 5. Personal/Team Exit VPN Gateway

- **Files:** [`examples/scenarios/05-exit-vpn-gateway/`](../../examples/scenarios/05-exit-vpn-gateway/) ([`lighthouse-isolated.yml`](../../examples/scenarios/05-exit-vpn-gateway/lighthouse-isolated.yml), [`exit-node.yml`](../../examples/scenarios/05-exit-vpn-gateway/exit-node.yml), [`client-exit.yml`](../../examples/scenarios/05-exit-vpn-gateway/client-exit.yml))

### Problem

Running a personal or team exit VPN node on a VPS or container usually requires `net.ipv4.ip_forward=1`, `iptables`/`nftables` `MASQUERADE`, `TCPMSS` clamping, and careful firewalling so untrusted VPN guests cannot pivot into the exit host's LAN or other mesh peers.

### Architecture Summary

- **Exit node (`de-fra-1`, `10.100.0.21`):** Runs embedded gVisor `exit_nat` (`enabled: true`). Certificate signed with `-unsafe-networks "0.0.0.0/0,::/0"`. Omitting `deny_cidrs` blocks RFC1918/CGNAT/link-local/ULA behind the exit by default.
- **Zero lateral pivot (`isolated_exit_cidrs` + `exit_nat_only`):** Peers inside `isolated_exit_cidrs` (`10.100.0.128/25`) cannot talk to general mesh peers—only `isolated_exit_allowed_targets` (`10.100.0.1`, `10.100.0.21`, `10.100.0.22`). Inbound rules with `exit_nat_only: true` guarantee traffic enters `exit_nat` and never reaches the exit host's local TUN/sockets.
- **Client (`laptop-alice`):** Uses strict single-exit Active-Standby `exit_client` with `standby_warmup_count: 2` (`standby_warmup_interval: 20s`) so failover takes 0 handshake RTTs. Optionally combine `default_action: direct` (`direct_mode: userspace`) with `route_sets` (CIDR lists or GeoIP MMDB) to route specific countries or blocked prefixes through `exit_group` while keeping other traffic direct.

### Key YAML

```yaml
# Exit node:
exit_nat:
  enabled: true
  icmp_enabled: true
firewall:
  inbound:
    - port: any
      proto: any
      group: exit-guests
      local_cidr: 0.0.0.0/0
      exit_nat_only: true

# Client:
exit_client:
  default_enabled: true
  exits: ["10.100.0.21", "10.100.0.22"]
  auto_failover: true
  standby_warmup_interval: 20s
  standby_warmup_count: 2
```

### Verification

```sh
sudo nebula ctl vpn-status
sudo nebula ctl vpn-external-ip
curl -s http://127.0.0.1:4280/status.json | jq '.exitNat, .exitClient'
```

### Gotchas

- `exit_nat` is a userspace gVisor stack tuned for personal/team exit VPNs (tens to a few hundred Mbps per core)—not 10G datacenter forwarding.
- If `isolated_exit_cidrs` is enabled, deploy it consistently on lighthouses and exit nodes so isolation holds across all paths.

---

## 6. Desktop Workstation with Local VPN Panel

- **Files:** [`examples/scenarios/06-desktop-vpn-panel/`](../../examples/scenarios/06-desktop-vpn-panel/) ([`macos-client.yml`](../../examples/scenarios/06-desktop-vpn-panel/macos-client.yml), [`linux-client.yml`](../../examples/scenarios/06-desktop-vpn-panel/linux-client.yml))

### Problem

Workstation users need 1-click exit switching, split routing, fail-closed PF killswitch protection on macOS across Wi-Fi/Ethernet hops, zero-leak daemon restarts, and safe crash recovery.

### Architecture Summary

- `vpn_panel` binds strictly to loopback (`127.0.0.1:4288`; non-loopback is rejected at startup and `-test`), verifies `Host`/`Origin` headers, and protects all `POST` endpoints with a per-process 32-byte `X-Nebula-Token`.
- On macOS (`LaunchDaemon` with **`ProcessType=Interactive`** and **`Nice=-10`**), `vpn_panel.always_on: true` persists policy to `<state_dir>/desired.json` (`0600`) and preserves the PF killswitch across daemon restarts without leaking a single packet.
- All panel actions also work from CLI via `nebula ctl vpn-on`, `vpn-off`, `vpn-exit`, `vpn-split-add`, and `vpn-status`.

### Key YAML & Commands

```yaml
vpn_panel:
  enabled: true
  always_on: true
  listen: 127.0.0.1:4288
  state_dir: /var/run/nebula-vpn-panel
  dns: ["1.1.1.1", "8.8.8.8"]
  bypass_cidrs: ["192.168.0.0/24", "172.20.0.0/16"]
```

```sh
# Open http://127.0.0.1:4288/ in a browser, or drive from CLI:
sudo nebula ctl vpn-on -exits 10.100.0.21,10.100.0.22 -exit 10.100.0.21 -killswitch -always-on -dns
sudo nebula ctl vpn-split-add -cidr 192.168.10.0/24 -direct -comment "office LAN"
# Emergency killswitch/PF/DNS release if daemon is stopped:
sudo nebula -vpn-restore -config /etc/nebula/config.yml
```

![Local vpn_panel Web UI showing exit selector, Killswitch/Always-On protection flags, split routing, and channel telemetry](../assets/vpn-panel-main.png)

### Gotchas

- **macOS scheduler stall:** Running with `ProcessType=Background` throttles Nebula on Efficiency cores (`PRI 4T`). Always set `ProcessType=Interactive` and `Nice=-10` in your plist.
- Turning **VPN OFF** in the top bar leaves **Killswitch** active until you explicitly turn Killswitch off or run `nebula ctl vpn-off`.

---

## 7. Mobile Phones & Android (`phone_vpn` + Sub-CA)

- **Files:** [`examples/scenarios/07-phone-vpn-subca/`](../../examples/scenarios/07-phone-vpn-subca/) ([`phone-issuer.yml`](../../examples/scenarios/07-phone-vpn-subca/phone-issuer.yml), [`subca-setup.sh`](../../examples/scenarios/07-phone-vpn-subca/subca-setup.sh))

### Problem

Provisioning iOS/Android devices shouldn't require keeping the Root CA private key on an admin laptop or exit server, nor manual SCP of certs and configs.

### Architecture Summary

- Create a constrained Subordinate CA (`nebula-cert sign-subca`) scoped strictly to the phone pool CIDR (`10.100.0.128/26`), exit networks (`0.0.0.0/0`), and groups (`phones,exit-guests`), then take `ca.key` offline.
- Enable `phone_vpn:` alongside `vpn_panel:` on the issuer workstation (or admin node).
- Issue, rename, reissue, or revoke phones directly from `vpn_panel` → **Phones**. Each issued phone receives an encrypted/signed `dabula1:...` QR payload and `dabula://import?p=...` deep link ready for **[dabula-android](https://github.com/nikgrebnev/dabula-android)** (which supports multi-network muxing) or desktop import in `vpn_panel`.

### Key Commands & YAML

```sh
sh examples/scenarios/07-phone-vpn-subca/subca-setup.sh
```

```yaml
phone_vpn:
  enabled: true
  state_file: /var/lib/dabula/phones.json
  issuer_cert: /etc/nebula/phone-subca.crt
  issuer_key: /etc/nebula/phone-subca.key
  root_ca_cert: /etc/nebula/ca.crt
  pool_cidr: "10.100.0.128/26"
  default_ttl: 8760h
  admin_groups: ["phone-admins"]
  exits: ["10.100.0.21", "10.100.0.22"]
```

### Verification

Open `http://127.0.0.1:4288/`, issue `phone-alice`, scan the generated QR in `dabula-android`, and verify `phone-alice` appears in `nebula ctl list-hostmap` on `10.100.0.21`.

![vpn_panel Phone QR issuance and Desktop dabula:// import panel](../assets/vpn-panel-phones-import.png)

### Gotchas

- All lighthouses and exit nodes must trust the Sub-CA chain (`pki.ca` must include both `ca.crt` and `phone-subca.crt`, as shown in `ca-bundle.crt`).
- Revoking a phone updates the revocation state (`POST /api/phones/revoke` + `Sync`) without ever touching the offline Root CA.

---

## 8. Application-Level Egress Proxy without Changing Host Routes

- **Files:** [`examples/scenarios/08-egress-proxy-router/`](../../examples/scenarios/08-egress-proxy-router/) ([`egress-proxy-node.yml`](../../examples/scenarios/08-egress-proxy-router/egress-proxy-node.yml), [`local-proxy-router.yml`](../../examples/scenarios/08-egress-proxy-router/local-proxy-router.yml))

### Problem

You want browsers, CLI tools, or Docker containers on `ru-msk-1` to egress via `de-fra-1` or `us-nyc-1` by domain name—without changing the host default route, touching DNS, granting `-unsafe-networks 0.0.0.0/0` in certs, or running third-party proxy daemons (`3proxy`, `gost`, `xray`).

### Architecture Summary

- **Remote exit (`de-fra-1`):** `egress_proxy` binds strictly to its overlay IP (`10.100.0.21:4289`), serving both SOCKS5 TCP CONNECT and HTTP CONNECT with double SSRF validation.
- **Local client (`ru-msk-1`):** `proxy_router` binds `127.0.0.1:4290` (smart domain + `cidrs`/`route_sets` router, with optional `match_resolved_ip: true` lazy DNS pinning) and dedicated per-pool ports (`4291` -> `eu_egress`, `4292` -> `us_egress`), warms up to 2 standby tunnels per pool (`warm_standby: true`), routes by `lowest_rtt` or `ordered`, and short-circuits self-owned pools directly.

### Key YAML

```yaml
# On egress node (10.100.0.21):
egress_proxy:
  enabled: true
  listen: "10.100.0.21:4289"
  allow_socks5: true
  allow_http_connect: true

# On client node (10.100.0.11):
proxy_router:
  enabled: true
  pools:
    eu_egress:
      strategy: lowest_rtt
      warm_standby: true
      upstreams: ["10.100.0.21:4289", "10.100.0.22:4289"]
  listeners:
    - listen: "127.0.0.1:4290"
      default_action: direct
      rules:
        - pool: eu_egress
          domains: ["example.org"]
    - listen: "127.0.0.1:4291"
      default_pool: eu_egress
```

### Verification

```sh
curl --socks5-hostname 127.0.0.1:4291 https://ifconfig.me
curl -x http://127.0.0.1:4290 https://example.org -I
curl -s http://127.0.0.1:4280/status.json | jq '.proxyRouter'
```

### Gotchas

- `egress_proxy.listen` must match the node's own overlay IP (binding `0.0.0.0` is rejected).
- Always use `--socks5-hostname` (SOCKS5 `ATYP 0x03`) or HTTP `CONNECT` with a hostname so DNS resolves on the remote exit node instead of leaking locally.

---

## 9. Production Fleet with Embedded Control Plane

- **Files:** [`examples/scenarios/09-control-plane-cluster/`](../../examples/scenarios/09-control-plane-cluster/) ([`cp-node.yml`](../../examples/scenarios/09-control-plane-cluster/cp-node.yml), [`topology.yaml`](../../examples/scenarios/09-control-plane-cluster/topology.yaml), [`managed-node.yml`](../../examples/scenarios/09-control-plane-cluster/managed-node.yml))

### Problem

Managing dozens of `config.yml` files by hand across regions invites typos that lock out SSH or break tunnels, while manual cert rotation across a fleet is error-prone.

### Architecture Summary

- **Zero-DB Control Plane (`control_plane:`):** Compiles `topology.yaml` (`defaults -> profiles -> nodes`), validates every generated config before saving, writes atomic `history/rev-NNNN.yaml` snapshots, and serves the 4-tab Web Constructor UI on the isolated Admin contour (`control_plane.listen`).
- **1-Command Enrollment (`bootstrap_listen`):** Serves SHA-256 single-use tokens (`install.sh` / `install.ps1` / `docker-compose.yml`), verifies binary `SHA256SUMS`, generates keys locally via `nebula -keygen`, and applies config via `nebula -enroll-apply`.
- **Safe Live Sync + 45s Dead Man's Switch (`sync_agent:`):** Polls `Ed25519`-signed bundles; saves `last_known_good.yml` and `pending_rollback.json`, automatically rolling back if Control Plane reachability fails within `45s` or if the process crash-restarts.
- **In-Mesh Cert Renewal, Split-DNS & Route-Set Mirror:** `auto_renew: true` rotates keys locally via Sub-CA Proof-of-Possession; `mesh_dns:` resolves `*.mesh` locally without touching `/etc/resolv.conf`; `route_set_sources` mirrors and Ed25519-signs CIDR/MMDB assets (`"dabula-routeset-manifest-v1\n"`) for fail-closed distribution to nodes and mobile clients.

### Key Commands

```sh
# 1. Start the Control Plane + Lighthouse node
sudo nebula -config examples/scenarios/09-control-plane-cluster/cp-node.yml

# 2. Mint a bootstrap token in the Control Plane UI (or Admin API) and enroll a new host:
curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
```

![Control Plane Topology & Fleet tab showing live node sync revisions and bootstrap actions](../assets/cp-topology-fleet.png)

### Gotchas

- Never expose `control_plane.listen` to the public internet; keep Admin/Sync on loopback or the mesh IP (`10.100.0.1:4299`) and expose only `bootstrap_listen` behind TLS (`https://cp.example.com`).
- Root CA private keys stay completely offline when using `control_plane.ca_cert` + `ca_key` + `root_ca_cert` (Sub-CA mode).

---

## 10. Post-Quantum Hybrid Certificates & Loss-Resilient FEC Handshakes

- **Files:** [`examples/scenarios/10-pqc-fec-handshakes/`](../../examples/scenarios/10-pqc-fec-handshakes/) ([`pqc-node.yml`](../../examples/scenarios/10-pqc-fec-handshakes/pqc-node.yml))

### Problem

Protecting long-lived mesh traffic against "harvest now, decrypt later" quantum threats requires hybrid post-quantum key agreement (`ML-KEM-768` + `X25519`) and signatures (`ML-DSA-65` + `Ed25519`). However, PQC certificates and handshake payloads are several kilobytes long—standard IP fragmentation causes silent handshake timeouts on strict NATs, firewalls, and IPv6 paths.

### Architecture Summary

- Generate a v2 hybrid CA and host certs using `-curve Ed25519-MLKEM768-MLDSA65` (or FIPS-approved `P384-MLKEM1024-MLDSA87` / pure-PQ `MLKEM1024-MLDSA87`).
- Dabula automatically frames `IX1MLKEM` (`ix1_mlkem`) handshakes into `<= 1200 B` packets (`1232 B` relayed) using systematic Cauchy Reed-Solomon FEC over `GF(2^8)`.
- `handshakes.repair_delay` (default `try_interval / 10`, e.g. `15ms`) trails repair symbols slightly behind data symbols so burst tail drops do not discard both; retries send fresh unused repair indexes that combine on the receiver.

### Key Commands & YAML

```sh
# 1. Create hybrid PQC Root CA + node certs (v2 automatic for hybrid curves)
nebula-cert ca -curve Ed25519-MLKEM768-MLDSA65 -name "example-mesh-pq" \
  -out-crt pqc-ca.crt -out-key pqc-ca.key

nebula-cert sign -ca-crt pqc-ca.crt -ca-key pqc-ca.key \
  -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh" \
  -out-crt pqc-node.crt -out-key pqc-node.key
```

```yaml
handshakes:
  try_interval: 150ms
  retries: 20
  repair_delay: 15ms
  cached_packets: 256
```

### Verification

```sh
nebula-cert print -path pqc-node.crt
sudo nebula -test -config examples/scenarios/10-pqc-fec-handshakes/pqc-node.yml
curl -s http://127.0.0.1:9100/metrics | grep handshake_ix1mlkem
```

### Gotchas

- **All nodes in the mesh** must use the PQC CA (`nebula` v2 certificates) and matching curve family; classical v1 certs cannot mix with hybrid PQC keys.
- Under heavy packet loss, raising `handshakes.cached_packets` (e.g. `256`) prevents initial application packets from dropping while multi-packet KEM handshakes complete.
