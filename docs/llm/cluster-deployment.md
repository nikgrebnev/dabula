# Dabula Cluster Deployment Guide (For LLM / AI Agents)

> Deterministic, zero-guessing deployment manual for AI coding and operations agents deploying **Dabula** (a production-hardened fork of Slack's Nebula). Every rule, command, endpoint, and validation constraint below is verified against the Dabula Go codebase and `docs/en/config-reference.md`.

---

## 1. Where to Fetch Indexes, Schemas & Artifacts

### Repositories & Documentation Portal
- **Primary repository:** `https://github.com/nikgrebnev/dabula` (`main` branch)
- **Upstream-aligned mirror:** `https://github.com/nikgrebnev/nebula` (`dabula/v1.12` branch)
- **Interactive docs portal:** `https://nikgrebnev.github.io/dabula/`
- **Standalone visual Config Constructor:** `https://nikgrebnev.github.io/dabula/constructor/`

### Machine-Readable Indexes & Schema (Read First)
| Artifact | Raw GitHub URL | GitHub Pages URL | Purpose |
| --- | --- | --- | --- |
| Compact index (`llms.txt`) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/llms.txt` | `https://nikgrebnev.github.io/dabula/llms.txt` | Compact `llmstxt.org` map of all docs, scenarios, and schemas — fetch this first. |
| Full bundle (`llms-full.txt`) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/llms-full.txt` | `https://nikgrebnev.github.io/dabula/llms-full.txt` | Single-file consolidated technical bundle of core Dabula documentation. |
| JSON Schema (`config-schema.json`) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/docs/llm/config-schema.json` | `https://nikgrebnev.github.io/dabula/llm/config-schema.json` | Draft 2020-12 JSON Schema covering `config.yml` and `topology.yaml`. |
| Agent deployment guide (EN) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/docs/llm/cluster-deployment.md` | `https://nikgrebnev.github.io/dabula/#/llm/cluster-deployment` | This operational deployment runbook. |
| Agent deployment guide (RU) | `https://raw.githubusercontent.com/nikgrebnev/dabula/main/docs/llm/cluster-deployment.ru.md` | `https://nikgrebnev.github.io/dabula/#/llm/cluster-deployment.ru` | Russian mirror of this runbook. |

### Binaries, Source Builds, Docker & Mobile
- **Prebuilt releases (Linux, macOS, Windows):** `https://github.com/nikgrebnev/dabula/releases/latest` (ships static binaries `dabula-linux-amd64`, `dabula-linux-arm64`, `dabula-darwin-amd64`, `dabula-darwin-arm64`, `dabula-windows-amd64.exe`, and `SHA256SUMS`):
  ```sh
  curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/dabula-linux-amd64
  curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/SHA256SUMS
  sha256sum -c --ignore-missing SHA256SUMS
  ```
- **Deterministic Go source build (`CGO_ENABLED=0`):**
  ```sh
  git clone https://github.com/nikgrebnev/dabula.git
  cd dabula
  VERSION="$(git describe --tags --always --dirty 2>/dev/null || echo dev)"
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Build=${VERSION}" -o nebula ./cmd/nebula
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Build=${VERSION}" -o nebula-cert ./cmd/nebula-cert
  ```
- **Docker image (`ghcr.io/nikgrebnev/dabula:latest`):**
  ```sh
  docker run --rm --cap-add=NET_ADMIN --device=/dev/net/tun \
    -v /etc/nebula:/etc/nebula:ro \
    -p 4242:4242/udp \
    ghcr.io/nikgrebnev/dabula:latest -config /etc/nebula/config.yml
  ```
- **Android companion APK (`dabula-android`):** `https://github.com/nikgrebnev/dabula-android/releases/latest` (supports up to 8 concurrent networks, per-app UID routing, mobile `mesh_dns`, and `dabula1:`/`dabula://` QR import).

---

## 2. Hard Invariants (NEVER Violate)

Startup and `nebula -test` reject violations of these exact runtime rules:

1. **Multi-uplink routine lock:** Whenever `listen.uplinks` is non-empty, top-level **`routines: 1`** is mandatory (`listen.uplinks needs routines: 1`).
2. **Uplink limit:** `listen.uplinks` accepts **at most 4 entries** (`maxUplinks = 4`), each with a unique `name` and unique non-zero `host:port` bind.
3. **Lighthouse primary uplink port:** When `lighthouse.am_lighthouse: true`, **`listen.uplinks[0].port` MUST NOT be `0`** (must be an explicit fixed port such as `51821`). Secondary uplinks (`uplinks[1..3]`) may use `port: 0`. Also, `lighthouse.hosts` must be empty when `am_lighthouse: true`.
4. **Shadowed `listen.host`/`listen.port`:** Whenever `listen.uplinks` is set, top-level `listen.host` and `listen.port` are **ignored** (and in `topology.yaml`, setting both `port` and `uplinks` on the same profile/node is rejected).
5. **Loopback-only `vpn_panel`:** `vpn_panel.listen` (default `127.0.0.1:4288`) **MUST** resolve strictly to loopback (`127.0.0.0/8`, `::1`, or loopback `localhost`). Wildcards (`0.0.0.0`, `::`, `:4288`) and LAN/mesh IPs fail startup and `-test`.
6. **Control Plane dual-contour isolation:**
   - `control_plane.listen` (default `127.0.0.1:4299`) **MUST** bind to loopback or an IP inside `network.cidr` unless `allow_non_loopback_admin: true` is explicitly set.
   - `control_plane.bootstrap_listen` is a separate external enrollment contour (serves only `POST /api/cp/enroll` and `/bootstrap/*`; admin routes are never mounted there). Setting `control_plane.public_base_url` requires `bootstrap_listen` to be non-empty.
7. **Proxy listener bounds:**
   - `egress_proxy.listen` **MUST** match one of this node's own certificate overlay VPN IPs (never `0.0.0.0` or `::`), and at least one of `allow_socks5` / `allow_http_connect` must be `true`.
   - `proxy_router.listeners[].listen` **MUST** bind to loopback, RFC1918, ULA, or own overlay IP (no `0.0.0.0`, no port `0`, no duplicates), and cannot set both `default_pool` and `default_action`.
8. **Exit isolation modifier:** `firewall.inbound[].exit_nat_only: true` must be boolean, is **only** valid on `firewall.inbound` rules (rejected on `outbound`), and in `topology.yaml` requires `exit_nat` enabled on that node.
9. **Mesh-wide cipher & cert family match:** `cipher` (`aes` or `chachapoly`) **MUST** match across all nodes and lighthouses. Post-quantum v2 hybrid curves (`Ed25519-MLKEM768-MLDSA65`, `P384-MLKEM1024-MLDSA87`, `MLKEM1024-MLDSA87`) require all nodes in the mesh to use v2 certs from that CA.
10. **Pre-flight config test mandatory:** `nebula -test -config <file>` **MUST** return exit code `0` before starting, restarting, or committing any configuration.
11. **Non-reloadable keys (`RestartRequired`):** `SIGHUP` / `nebula ctl reload` **DOES NOT** reload `listen.uplinks`, `routines`, `listen.host`, `listen.port`, `listen.batch`, `listen.udp_offloads`, `cipher`, `lighthouse.am_lighthouse`, `lighthouse.interval`, `lighthouse.serve_dns`, `tun.disabled`, `tun.dev`, `tun.tx_queue`, `tun.use_offloads`, `tun.pin_threads`, `tun.mtu` (non-Linux), `handshakes.{try_interval,retries,cached_packets,max_pending_responders,max_responders_per_peer}`, `status.listen`, `exit_nat.enabled`, `exit_client.direct_mode`, `egress_proxy.{enabled,listen}`, `proxy_router.{enabled,listeners[].listen}`, `vpn_panel.{enabled,listen,state_dir}`, `phone_vpn.{enabled,state_file}`, `control_plane.*`, or `sync_agent.*`. Restart the process when changing any of these.
12. **macOS LaunchDaemon QoS invariant:** On macOS, the LaunchDaemon plist **MUST** set `<key>ProcessType</key><string>Interactive</string>` and `<key>Nice</key><integer>-10</integer>` (see `examples/service_scripts/nebula.plist`). **NEVER** use `ProcessType=Background` — Background QoS (`PRI 4T`) pins Nebula to Efficiency cores, causing multi-second stalls, UDP packet drops, and false `exit_client` failovers.
13. **Never stripe a single TCP flow across multiple UDP ports:** Per-packet multi-port UDP striping causes packet reordering across paths, duplicate ACKs, spurious TCP fast retransmits, and `cwnd` collapse. Dabula's `listen.uplinks` pins each tunnel to **one active winning uplink** via `path_probe` + `bulk_probe_gate`. When single-stream TCP (`iperf3`) gets ~20–30 Mbps while `iperf3 -P 5` gets 100+ Mbps, the cause is ~0.1% background loss + Linux TCP `CUBIC` — enable **`net.core.default_qdisc=fq`** and **`net.ipv4.tcp_congestion_control=bbr`** on both endpoints.
14. **Route-set & split-routing invariants:** `exit_client.default_enabled` and `exit_client.default_action` are mutually exclusive; `proxy_router` listener rules cannot combine `domains` with `cidrs`/`route_sets`/`match_resolved_ip`; `topology.yaml` `route_set_sources[].url` **MUST NOT** embed userinfo or secret query parameters (use `url_env`/`auth_env` or a `0600` creds file). Non-`optional` unloaded `via`/`drop` route sets fail closed (`pending_sync: true`, suppressing `direct`).

---

## 3. Deterministic Turnkey Cluster Recipes

All recipes use synthetic RFC 5737 / RFC 1918 addresses (`10.100.0.0/24`, `198.51.100.10`, `203.0.113.21`, `cp.example.com`). Replace with target deployment values.

### Recipe A — Fast 3-Node Mesh + Anti-DPI Multi-Port

Use this when deploying 1 lighthouse (`eu-fi-1`: `10.100.0.1`, public `198.51.100.10`) and 2 peers (`ru-msk-1`: `10.100.0.11`, `de-fra-1`: `10.100.0.12`) across links where DPI/TSPU cuts UDP flows on `:4242` or after ~16 KB.

1. **Generate PKI on a trusted admin machine (keep `ca.key` off mesh nodes):**
   ```sh
   mkdir -p pki && cd pki
   nebula-cert ca -name "example-mesh" -duration 43800h -out-crt ca.crt -out-key ca.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "eu-fi-1"  -ip "10.100.0.1/24"  -groups "mesh,lighthouses" -out-crt eu-fi-1.crt  -out-key eu-fi-1.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops"         -out-crt ru-msk-1.crt -out-key ru-msk-1.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "de-fra-1" -ip "10.100.0.12/24" -groups "mesh,ops"         -out-crt de-fra-1.crt -out-key de-fra-1.key
   chmod 0600 *.key
   ```

2. **Write Lighthouse `/etc/nebula/config.yml` on `eu-fi-1` (multi-port, off `:4242`, `uplinks[0].port != 0`):**
   ```yaml
   pki:
     ca: /etc/nebula/ca.crt
     cert: /etc/nebula/eu-fi-1.crt
     key: /etc/nebula/eu-fi-1.key
   static_host_map: {}
   lighthouse:
     am_lighthouse: true
     interval: 60
     link_report_interval: 15s
     map_push_interval: 15s
     advertise_addrs:
       - "198.51.100.10:51821"
       - "198.51.100.10:51822"
       - "198.51.100.10:51823"
   routines: 1
   listen:
     read_buffer: 4194304
     write_buffer: 4194304
     uplinks:
       - {name: port-a, host: 0.0.0.0, port: 51821}
       - {name: port-b, host: 0.0.0.0, port: 51822}
       - {name: port-c, host: 0.0.0.0, port: 51823}
   punchy:
     punch: true
     respond: true
   tun:
     disabled: false
     dev: nebula0
     mtu: 1300
     tx_queue: 5000
   timers:
     path_probe_interval: 20s
     path_probe_margin: 10ms
     bulk_probe_interval: 2m
     bulk_probe_gate: true
   status:
     listen: 127.0.0.1:4280
   firewall:
     outbound_action: drop
     inbound_action: drop
     outbound:
       - {port: any, proto: any, host: any}
     inbound:
       - {port: any, proto: icmp, host: any}
   ```

3. **Write Peer `/etc/nebula/config.yml` on `ru-msk-1` and `de-fra-1` (3 ephemeral `port: 0` uplinks + `routines: 1`):**
   ```yaml
   pki:
     ca: /etc/nebula/ca.crt
     cert: /etc/nebula/ru-msk-1.crt   # use de-fra-1.crt on de-fra-1
     key: /etc/nebula/ru-msk-1.key    # use de-fra-1.key on de-fra-1
   static_host_map:
     "10.100.0.1":
       - "198.51.100.10:51821"
       - "198.51.100.10:51822"
       - "198.51.100.10:51823"
   lighthouse:
     am_lighthouse: false
     interval: 60
     hosts: ["10.100.0.1"]
     link_report_interval: 15s
   routines: 1
   listen:
     read_buffer: 4194304
     write_buffer: 4194304
     uplinks:
       - {name: p1, host: 0.0.0.0, port: 0}
       - {name: p2, host: 0.0.0.0, port: 0}
       - {name: p3, host: 0.0.0.0, port: 0}
   punchy:
     punch: true
     respond: true
   tun:
     disabled: false
     dev: nebula0
     mtu: 1300
     tx_queue: 5000
   timers:
     path_probe_interval: 20s
     path_probe_margin: 10ms
     bulk_probe_interval: 2m
     bulk_probe_gate: true
   status:
     listen: 127.0.0.1:4280
   firewall:
     outbound_action: drop
     inbound_action: drop
     outbound:
       - {port: any, proto: any, host: any}
     inbound:
       - {port: any, proto: icmp, host: any}
       - {port: 22, proto: tcp, group: ops}
   ```

4. **Validate config, enable Linux BBR + `fq` + socket limits, and start on every node:**
   ```sh
   sudo nebula -test -config /etc/nebula/config.yml
   sudo sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr \
     net.core.rmem_max=16777216 net.core.wmem_max=16777216
   sudo install -m 0644 examples/service_scripts/nebula.service /etc/systemd/system/nebula.service
   sudo systemctl daemon-reload && sudo systemctl enable --now nebula
   ```

5. **Verify tunnels and anti-DPI 32 KB bulk probes:**
   ```sh
   ping -c 4 10.100.0.1
   ping -c 4 10.100.0.12
   curl -s -X POST http://127.0.0.1:4280/bulk-test | jq .
   curl -s http://127.0.0.1:4280/status.json | jq '.uplinks, .peers[] | {ip, path, rttMs, bulk}'
   ```

---

### Recipe B — Full Control Plane + Sub-CA + 1-Command Bootstrap Cluster

Use this for fleet-wide declarative management (`topology.yaml`), offline Root CA via 2-level Sub-CA, `sync_agent` with 45s Dead Man's Switch rollback, `auto_renew`, and `mesh_dns`.

1. **Generate offline Root CA + 2-level Sub-CA + Control Plane node cert:**
   ```sh
   mkdir -p pki && cd pki
   nebula-cert ca -name "example-mesh Root CA" -duration 43800h -out-crt ca.crt -out-key ca.key
   nebula-cert sign-subca -ca-crt ca.crt -ca-key ca.key \
     -name "fleet-subca" -networks "10.100.0.0/24" -unsafe-networks "0.0.0.0/0,::/0" \
     -groups "mesh,lighthouses,exits,workstations,ops" -duration 17520h \
     -out-crt subca.crt -out-key subca.key
   cat ca.crt subca.crt > ca-bundle.crt
   nebula-cert sign -ca-crt subca.crt -ca-key subca.key \
     -name "eu-fi-1" -ip "10.100.0.1/24" -groups "mesh,lighthouses,ops" \
     -out-crt eu-fi-1.crt -out-key eu-fi-1.key
   chmod 0600 *.key
   # Move ca.key to offline storage; copy ca.crt, ca-bundle.crt, subca.crt, subca.key, eu-fi-1.{crt,key} to eu-fi-1:/etc/nebula/
   ```

2. **Create `/etc/nebula/config.yml` and `/etc/dabula/topology.yaml` on `eu-fi-1`:**
   - `/etc/nebula/config.yml`:
     ```yaml
     pki:
       ca: /etc/nebula/ca-bundle.crt
       cert: /etc/nebula/eu-fi-1.crt
       key: /etc/nebula/eu-fi-1.key
       issuer_cert: /etc/nebula/subca.crt
     static_host_map: {}
     lighthouse:
       am_lighthouse: true
       interval: 60
       link_report_interval: 15s
       map_push_interval: 15s
     listen:
       host: 0.0.0.0
       port: 4242
       read_buffer: 4194304
       write_buffer: 4194304
     punchy: {punch: true, respond: true}
     tun: {disabled: false, dev: nebula0, mtu: 1400, tx_queue: 5000}
     control_plane:
       enabled: true
       listen: "10.100.0.1:4299"
       bootstrap_listen: "0.0.0.0:4300"
       public_base_url: "https://cp.example.com"
       topology_path: "/etc/dabula/topology.yaml"
       signing_key_path: "/etc/dabula/cp-ed25519.key"
       admin_token: "<32-byte-random-hex-token>"   # or omit to auto-generate at startup
       ca_cert: "/etc/nebula/subca.crt"
       ca_key: "/etc/nebula/subca.key"
       root_ca_cert: "/etc/nebula/ca.crt"
       releases_dir: "/var/lib/dabula/releases"
     mesh_dns:
       enabled: true
       listen: "127.0.0.1:5353"
       domain: "mesh"
       upstreams: ["1.1.1.1:53", "8.8.8.8:53"]
     status: {listen: 127.0.0.1:4280}
     firewall:
       outbound_action: drop
       inbound_action: drop
       outbound: [{port: any, proto: any, host: any}]
       inbound:
         - {port: any, proto: icmp, host: any}
         - {port: 4299, proto: tcp, group: mesh}
     ```
   - `/etc/dabula/topology.yaml`:
     ```yaml
     version: 1
     rev: 1
     network:
       name: "example-mesh"
       cidr: "10.100.0.0/24"
       dns_domain: "mesh"
       default_mtu: 1400
       cipher: "aes"
       cert_duration: "8760h"
       control_plane:
         mesh_url: "http://10.100.0.1:4299"
         bootstrap_url: "https://cp.example.com"
     defaults:
       pki_layout: "linux"
       pki_dir: "/etc/nebula"
       tun_dev: "nebula0"
       listen: {read_buffer: 4194304, write_buffer: 4194304, routines: 1}
       timers: {path_probe_interval: "20s", path_probe_margin: "10ms", bulk_probe_interval: "5m", bulk_probe_gate: true}
       mesh_dns: {enabled: true, listen: "127.0.0.1:5353", domain: "mesh", upstreams: ["1.1.1.1:53", "8.8.8.8:53"], min_ttl: "60s", max_ttl: "1h"}
     firewall_policies:
       base-mesh:
         outbound_action: "drop"
         inbound_action: "drop"
         inbound:
           - {proto: "icmp", host: "any"}
           - {proto: "tcp", port: "22", group: "ops"}
         outbound:
           - {proto: "any", port: "any", host: "any"}
     profiles:
       worker:
         role: "worker"
         groups: ["mesh", "ops"]
         firewall_policies: ["base-mesh"]
     nodes:
       - id: "eu-fi-1"
         name: "eu-fi-1"
         vpn_ip: "10.100.0.1"
         role: "lighthouse"
         am_lighthouse: true
         am_relay: true
         port: 4242
         groups: ["mesh", "lighthouses", "ops"]
         public_endpoints: ["198.51.100.10:4242"]
         firewall_policies: ["base-mesh"]
       - id: "ru-msk-1"
         name: "ru-msk-1"
         vpn_ip: "10.100.0.11"
         profile: "worker"
     ```

3. **Validate and start the Control Plane node (expose `:4300` behind TLS at `https://cp.example.com`):**
   ```sh
   sudo nebula -test -config /etc/nebula/config.yml
   sudo systemctl enable --now nebula
   ```

4. **Create a one-time enrollment token (`POST /api/cp/bootstrap/token`):**
   ```sh
   curl -fsS -X POST http://10.100.0.1:4299/api/cp/bootstrap/token \
     -H "X-Dabula-Admin-Token: <admin_token>" \
     -H "Content-Type: application/json" \
     -d '{"node_id":"ru-msk-1","platform":"linux","ttl":"30m"}' | jq .
   ```

5. **Run the 1-command bootstrap on the worker node (`ru-msk-1`):**
   ```sh
   curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
   ```
   This verifies binary `SHA256SUMS`, generates the private key locally via `nebula -keygen`, sends only the public key to `POST /api/cp/enroll`, applies the signed bundle via `nebula -enroll-apply`, and starts `nebula` with `sync_agent` + `mesh_dns`.

6. **Verify fleet sync and Split-DNS (`mesh_dns`):**
   ```sh
   curl -fsS -H "X-Dabula-Admin-Token: <admin_token>" http://10.100.0.1:4299/api/cp/fleet | jq '.nodes[] | {id, online, rev, rollback_reason}'
   dig @127.0.0.1 -p 5353 eu-fi-1.mesh +short
   ```

---

### Recipe C — Exit VPN Gateway + Isolated Clients

Use this to run an embedded gVisor `exit_nat` gateway with zero host `ip_forward`/`iptables` rules and strict lateral isolation for untrusted/guest clients.

1. **Sign exit cert with `-subnets "0.0.0.0/0,::/0"` and client cert in isolated pool `10.100.0.128/25`:**
   ```sh
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "de-fra-1" \
     -ip "10.100.0.21/24" -subnets "0.0.0.0/0,::/0" -groups "mesh,exits" \
     -out-crt de-fra-1.crt -out-key de-fra-1.key
   nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "guest-1" \
     -ip "10.100.0.129/24" -groups "exit-guests" \
     -out-crt guest-1.crt -out-key guest-1.key
   ```

2. **Configure `isolated_exit_cidrs` identically on both Lighthouse and Exit Node (`de-fra-1`):**
   ```yaml
   isolated_exit_cidrs:
     - "10.100.0.128/25"
   isolated_exit_allowed_targets:
     - "10.100.0.1"    # lighthouse
     - "10.100.0.21"   # exit node
   ```

3. **Enable `exit_nat` + `exit_nat_only: true` on Exit Node (`de-fra-1`, `10.100.0.21`):**
   ```yaml
   exit_nat:
     enabled: true
     mtu: 0
     allow_cidrs: []          # Omit deny_cidrs to block RFC1918/CGNAT/link-local/ULA behind exit
     max_tcp_conns: 4096
     max_udp_sessions: 4096
     icmp_enabled: true
   status: {listen: 127.0.0.1:4280}
   firewall:
     outbound_action: drop
     inbound_action: drop
     outbound:
       - {port: any, proto: any, host: any}
     inbound:
       - {port: any, proto: icmp, group: mesh}
       - {port: any, proto: any, group: exit-guests, local_cidr: 0.0.0.0/0, exit_nat_only: true}
   ```
   `exit_nat_only: true` guarantees `exit-guests` can reach external destinations through `exit_nat` but can **never** reach the exit node's own overlay IP/services (e.g. SSH/API) or other isolated peers.

4. **Configure `exit_client` (and optional loopback `vpn_panel`) on Client (`guest-1`, `10.100.0.129`):**
   ```yaml
   exit_client:
     default_enabled: true
     exits: ["10.100.0.21"]
     auto_failover: true
     standby_warmup_interval: 20s
     standby_warmup_count: 2
     split_routes:
       - {cidr: "192.168.0.0/16", direct: true, comment: "keep local LAN direct"}
   vpn_panel:
     enabled: true
     always_on: true
     listen: 127.0.0.1:4288
     state_dir: /var/run/nebula-vpn-panel
     dns: ["1.1.1.1", "8.8.8.8"]
   ```

5. **Validate, start, and verify:**
   ```sh
   sudo nebula -test -config /etc/nebula/config.yml
   sudo nebula ctl vpn-status -pretty
   sudo nebula ctl vpn-external-ip -json
   curl -s http://127.0.0.1:4280/status.json | jq '.exitNat, .exitClient'
   ```

---

## 4. Verification & Rollback Matrix

### Health Checks & Expected Healthy Output

| Check | Exact Command | Healthy Signals |
| --- | --- | --- |
| Pre-flight validation | `sudo nebula -test -config /etc/nebula/config.yml` | Exit code `0`, no validation errors. |
| Node status & uplinks | `curl -fsS http://127.0.0.1:4280/status.json` | `uplinks[]` bound, `peers[]` show `path: "direct"` (or expected relay), low `lossPct`, `exitNat.enabled: true` / `exitClient.activeExit` when configured. |
| Mesh link matrix | `curl -fsS http://127.0.0.1:4280/map.json` | Expected peer nodes present in graph and `detours`. |
| 32 KB anti-DPI probe | `curl -fsS -X POST http://127.0.0.1:4280/bulk-test` | Each active peer reports **`bulk: "ok"`** (`>= 26/30` packets; `"cut"` or `"fail"` indicates stateful DPI drop or MTU blackhole). |
| Control Plane fleet | `curl -fsS -H "X-Dabula-Admin-Token: <tok>" http://10.100.0.1:4299/api/cp/fleet` | Target `rev` matches network head, **`online: true`**, `rollback_reason: ""`. |
| Single-stream TCP (BBR) | `iperf3 -c 10.100.0.12 -t 10 -C bbr` | Approaches `-P 5` / UDP link capacity (if CUBIC without `-C bbr` is 5x slower, enable `fq` + `bbr`). |
| Tunnel UDP headroom | `iperf3 -c 10.100.0.12 -u -b 100M -l 1200 -t 10` | `< 0.5%` packet loss and zero MTU fragmentation stalls. |

### Rollback & Emergency Recovery

| Failure Scenario | Recovery Mechanism / Exact Command |
| --- | --- |
| Bad Control Plane topology revision pushed | `curl -fsS -X POST -H "X-Dabula-Admin-Token: <tok>" http://10.100.0.1:4299/api/cp/rollback/<rev>` (re-validates and commits historical `rev` as new head). |
| Managed node loses CP reachability or crashes after structural config update | **Automatic 45s Dead Man's Switch:** `sync_agent` arms `<state_dir>/pending_rollback.json` (`0600`) for `rollback_timeout` (`45s`). On timeout or crash-restart (Docker/systemd/launchd), `nebula` pre-boot recovery restores `<state_dir>/last_known_good.yml` and records `failed_rev`. |
| macOS host left with active PF killswitch / DNS override after `SIGKILL` | Start `nebula` normally (auto-recovers if `always_on: false`), or release while stopped: **`sudo nebula -vpn-restore -config /etc/nebula/config.yml`**. |
