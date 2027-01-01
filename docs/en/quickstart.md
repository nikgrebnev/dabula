# 5-Minute Quickstart

**Dabula** is a high-resilience fork of [Slack's Nebula](https://github.com/slackhq/nebula) overlay network (`https://github.com/nikgrebnev/dabula`, mirror branch `dabula/v1.12` on `nikgrebnev/nebula`), adding active multi-uplink failover, 32 KB anti-DPI probing, 2-hop relay chains, embedded gVisor exit NAT, SOCKS5/HTTP CONNECT egress proxy + proxy router, a zero-DB Control Plane with 45s Dead Man's Switch rollback, local desktop VPN panel, Sub-CA mobile provisioning, and post-quantum hybrid handshakes—all inside the single `nebula` binary.

This guide brings up a working 3-node encrypted mesh (`10.100.0.0/24`) with one lighthouse (`eu-fi-1`) and two peers (`ru-msk-1`, `de-fra-1`) in five minutes.

---

## 1. Install Dabula

### Prebuilt Binaries (Linux, macOS, Windows)

Download the static binary for your OS/architecture and `SHA256SUMS` from [GitHub Releases](https://github.com/nikgrebnev/dabula/releases/latest) (`dabula-linux-amd64`, `dabula-linux-arm64`, `dabula-darwin-amd64`, `dabula-darwin-arm64`, `dabula-windows-amd64.exe`), verify the checksum, and install it on your `PATH` (for example `/usr/local/bin/nebula`):

```sh
curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/dabula-linux-amd64
curl -fsSLO https://github.com/nikgrebnev/dabula/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo install -m 0755 dabula-linux-amd64 /usr/local/bin/nebula
nebula -version
```

### Build from Source (Go, `CGO_ENABLED=0`)

Dabula compiles statically with zero C dependencies:

```sh
git clone https://github.com/nikgrebnev/dabula.git
cd dabula
CGO_ENABLED=0 make bin
# Produces ./nebula and ./nebula-cert (or use `make all` / `make bin-darwin` / `make bin-windows`)
sudo install -m 0755 nebula nebula-cert /usr/local/bin/
```

### Docker

Pull the multi-arch container image from GHCR (`ghcr.io/nikgrebnev/dabula:latest`, shipping `/nebula` and `/nebula-cert`) or build locally (`make docker`), and mount `/etc/nebula` with `NET_ADMIN` and `/dev/net/tun` enabled:

```sh
docker run --rm --cap-add=NET_ADMIN --device=/dev/net/tun \
  -v /etc/nebula:/etc/nebula:ro \
  -p 4242:4242/udp \
  ghcr.io/nikgrebnev/dabula:latest -config /etc/nebula/config.yml
```

> **Note:** On container platforms where `ip_forward` or `iptables` cannot be modified, Dabula's embedded [`exit_nat`](scenarios.md#5-personalteam-exit-vpn-gateway) and [`egress_proxy`](scenarios.md#8-application-level-egress-proxy-without-changing-host-routes) still work out of the box without host NAT rules.

### Android (`dabula-android`)

For Android phones and tablets, install the companion multi-network client from [nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android) ([Latest APK Releases](https://github.com/nikgrebnev/dabula-android/releases/latest)) and scan a `dabula1:` QR code or `dabula://import?p=...` link issued by `vpn_panel` (see [Scenario 7](scenarios.md#7-mobile-phones--android-phone_vpn--sub-ca)).

---

## 2. Generate the CA and Node Certificates

Create a Certificate Authority on a trusted offline or admin machine. **Never copy `ca.key` to mesh nodes.**

```sh
mkdir -p pki && cd pki

# 1. Root Certificate Authority (valid for 5 years)
nebula-cert ca -name "example-mesh" -duration 43800h -out-crt ca.crt -out-key ca.key

# 2. Sign the lighthouse and two mesh peers
nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "eu-fi-1" -ip "10.100.0.1/24" -groups "mesh,lighthouses" \
  -out-crt eu-fi-1.crt -out-key eu-fi-1.key

nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops" \
  -out-crt ru-msk-1.crt -out-key ru-msk-1.key

nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "de-fra-1" -ip "10.100.0.12/24" -groups "mesh,ops" \
  -out-crt de-fra-1.crt -out-key de-fra-1.key
```

If you prefer generating private keys locally on each target host so private keys never cross the network, use the built-in `-keygen` flag on `nebula` itself (no separate `nebula-cert` binary needed on the target node):

```sh
# On the target host:
nebula -keygen -out-key /etc/nebula/ru-msk-1.key -out-pub /etc/nebula/ru-msk-1.pub

# On the CA host, sign the public key:
nebula-cert sign -ca-crt ca.crt -ca-key ca.key \
  -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops" \
  -in-pub ru-msk-1.pub -out-crt ru-msk-1.crt
```

---

## 3. Minimal Configurations

Copy `/etc/nebula/ca.crt`, `<node>.crt`, and `<node>.key` (`chmod 0600`) to each host. Ready-to-run files live in [`examples/scenarios/01-minimal-mesh/`](../../examples/scenarios/01-minimal-mesh/).

### Lighthouse (`eu-fi-1` — `10.100.0.1`, public `198.51.100.10:4242`)

```yaml
# /etc/nebula/config.yml (eu-fi-1)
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

listen:
  host: 0.0.0.0
  port: 4242

punchy:
  punch: true
  respond: true

tun:
  disabled: false
  dev: nebula0
  mtu: 1380

timers:
  path_probe_interval: 30s

status:
  listen: 127.0.0.1:4280

firewall:
  outbound_action: drop
  inbound_action: drop
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: any
      proto: icmp
      host: any
```

### Peer A (`ru-msk-1` — `10.100.0.11`) and Peer B (`de-fra-1` — `10.100.0.12`)

Both peers point `static_host_map` and `lighthouse.hosts` to `10.100.0.1` (full files: [`node-a.yml`](../../examples/scenarios/01-minimal-mesh/node-a.yml) and [`node-b.yml`](../../examples/scenarios/01-minimal-mesh/node-b.yml)):

```yaml
# /etc/nebula/config.yml (ru-msk-1; swap cert/key for de-fra-1)
pki:
  ca: /etc/nebula/ca.crt
  cert: /etc/nebula/ru-msk-1.crt
  key: /etc/nebula/ru-msk-1.key

static_host_map:
  "10.100.0.1": ["198.51.100.10:4242"]

lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - "10.100.0.1"
  link_report_interval: 15s

listen:
  host: 0.0.0.0
  port: 4242

punchy:
  punch: true
  respond: true

tun:
  disabled: false
  dev: nebula0
  mtu: 1380

timers:
  path_probe_interval: 30s

status:
  listen: 127.0.0.1:4280

firewall:
  outbound_action: drop
  inbound_action: drop
  outbound:
    - port: any
      proto: any
      host: any
  inbound:
    - port: any
      proto: icmp
      host: any
    - port: 22
      proto: tcp
      group: ops
```

---

## 4. Validate and Run

Always validate configuration syntax, PKI bindings, and listener constraints before starting:

```sh
sudo nebula -test -config /etc/nebula/config.yml
```

Start Dabula in the foreground to inspect initial handshakes:

```sh
sudo nebula -config /etc/nebula/config.yml
```

---

## 5. Verify Connectivity & Diagnostics

1. **Overlay ICMP ping** from `ru-msk-1` (`10.100.0.11`) to `eu-fi-1` and `de-fra-1`:
   ```sh
   ping -c 4 10.100.0.1
   ping -c 4 10.100.0.12
   ```
2. **CLI control socket inspection:**
   ```sh
   sudo nebula ctl list-hostmap
   sudo nebula ctl print-tunnel -vpn-ip 10.100.0.12
   ```
3. **Built-in Web Diagnostics (`/status` and `/map`):**
   Open `http://127.0.0.1:4280/status` (or query `http://127.0.0.1:4280/status.json`) for live peer RTT, packet loss, active path (`direct` vs `relay`), and uplinks. On lighthouses or nodes with `lighthouse.map_push_interval` enabled, open `http://127.0.0.1:4280/map` for the interactive mesh graph and matrix.

![Dabula /status overview showing live peers, paths, RTT/loss, and subsystem cards](../assets/status-overview.png)

![Dabula /map interactive mesh topology graph](../assets/mesh-map-graph.png)

---

## 6. Run as a System Service

Ready-to-use service definitions ship in [`examples/service_scripts/`](../../examples/service_scripts/).

### Linux (`systemd`)

```sh
sudo install -m 0644 examples/service_scripts/nebula.service /etc/systemd/system/nebula.service
sudo systemctl daemon-reload
sudo systemctl enable --now nebula
sudo systemctl status nebula
```

`nebula.service` sets `Type=notify`, `Nice=-10` (keeps keepalives and path probes responsive under CPU saturation), and `ExecReload=/bin/kill -HUP $MAINPID`.

### macOS (`LaunchDaemon`)

Install [`examples/service_scripts/nebula.plist`](../../examples/service_scripts/nebula.plist) to `/Library/LaunchDaemons/net.defined.nebula.plist`:

```sh
sudo chown root:wheel /Library/LaunchDaemons/net.defined.nebula.plist
sudo chmod 644 /Library/LaunchDaemons/net.defined.nebula.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/net.defined.nebula.plist

# Verify priority (must NOT be Background QoS / PRI 4T):
ps -eo pid,ni,pri,comm | grep '[n]ebula'
```

> **macOS Critical Warning (`ProcessType=Interactive`, `Nice=-10`):**
> Never run Dabula under `<key>ProcessType</key><string>Background</string>` on macOS (especially Apple Silicon). Background QoS (`PRI 4T`) pins the daemon to Efficiency cores and throttles goroutine scheduling under host load, causing multi-second stalls, UDP receive drops, `path_probe`/`bulk_probe` timeouts, and false `exit_client` failovers. Always keep `ProcessType=Interactive` and `Nice=-10`.

### Windows Service

Use the dedicated `nebula-service` wrapper (`make service`) to install and manage the Windows Service:

```powershell
nebula-service.exe -service install -config C:\nebula\config.yml
nebula-service.exe -service start
```

---

## 7. Next Steps

- **[Architecture Overview](architecture.md):** Understand multi-uplink sockets, 2-hop relay chains, gVisor `exit_nat`, dual-contour Control Plane, and PQC FEC handshakes.
- **[10 Real-World Scenarios](scenarios.md):** Copy-paste production setups for anti-DPI multi-port, dual-WAN Linux, exit gateways, macOS VPN Panel, Android phones, proxy router, Control Plane fleet, and PQC.
- **[Config Constructors](constructor.md):** Visually design your topology and export validated configs via the embedded Control Plane UI or the standalone browser constructor.
- **[Troubleshooting](troubleshooting.md):** Diagnose single-stream vs `-P 5` BBR throughput, 16 KB DPI cutoffs, relay stickiness, and macOS PF recovery.
