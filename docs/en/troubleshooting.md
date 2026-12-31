# Troubleshooting & Field Diagnostics

This guide covers Dabula's built-in diagnostic endpoints, step-by-step throughput debugging (especially single-stream vs multi-stream BBR differences), and the most common deployment pitfalls with exact fixes.

---

## 1. Built-In Diagnostics

### Web Status & Mesh Map (`status.listen`)

Enable `status.listen: 127.0.0.1:4280` (never bind publicly):

- **`GET /status` & `GET /status.json`:** Live view of `self`, `uplinks` (including NAT-observed endpoints), `peers` (`path`, `rttMs`, `lossPct`, `bulk`, `pinnedRelay`, `pinnedChainNext`), `lighthouses`, `detours`, `exitNat`, `egressProxy`, `proxyRouter`, and `exitClient`.
- **`GET /map` & `GET /map.json`:** Interactive mesh graph + path matrix built from `lighthouse.link_report_interval` and `map_push_interval`.
- **`POST /bulk-test`:** Triggers an immediate 32 KB `TestRequest` sweep across active peers (30s cooldown) to catch mid-stream DPI drops right away.

![Dabula /status overview](../assets/status-overview.png)

![Dabula /map matrix with 32 KB bulk probe results](../assets/mesh-map-matrix-bulk.png)

### CLI Validation & Live Inspection

```sh
# Validate syntax, PKI, uplinks, and loopback/overlay bind invariants without starting:
sudo nebula -test -config /etc/nebula/config.yml

# Inspect live daemon state via local control socket (/var/run/nebula/ctl.sock):
sudo nebula ctl list-hostmap
sudo nebula ctl list-pending-hostmap
sudo nebula ctl print-tunnel -vpn-ip 10.100.0.12
sudo nebula ctl print-relays
sudo nebula ctl vpn-status -pretty
```

### Prometheus Metrics (`stats:`)

Enable `stats: { type: prometheus, listen: 127.0.0.1:9100, path: /metrics, message_metrics: true }` to observe `exit_nat.*`, `egress_proxy.*`, `proxy_router.*`, `hostinfo.cached_packets.dropped`, and `messages.{tx,rx}.handshake_ix1mlkem`.

---

## 2. Throughput & Asymmetric Speed Diagnosis

### Symptom: Single-stream `iperf3` gets ~20–30 Mbit/s while `iperf3 -P 5` gets 100–150+ Mbit/s

This is one of the most frequently misdiagnosed behaviors on cross-border WAN links (and often blamed on "per-flow ISP UDP shaping").

#### Root Cause

Inside a single encrypted Nebula UDP tunnel, **all inner TCP flows share the exact same outer UDP 5-tuple**. An ISP or middlebox cannot tell one inner TCP stream from `-P 5` streams—so per-flow UDP shaping is physically impossible inside one encrypted tunnel!

Instead, the real culprit is **~0.1% background packet loss + RTT under Linux's default TCP `CUBIC`** (Mathis / CUBIC throughput equation):
- On a 30–60 ms RTT path, **even 0.1% packet loss** causes CUBIC to slash `cwnd` repeatedly on every single packet drop, capping a single TCP stream around ~20–30 Mbit/s.
- With `-P 5`, five independent TCP state machines each sustain ~25–30 Mbit/s, summing to 125–150 Mbit/s.

#### Why Naive Per-Packet Multi-Port UDP Striping Hurts TCP

Splitting packets of one tunnel round-robin across multiple UDP ports (`port_a`, `port_b`, `port_c`) destroys single-stream TCP throughput even further:
1. Different paths/queues introduce jitter and **packet reordering**; TCP interprets 3 out-of-order packets as loss and triggers false **Fast Retransmit**, collapsing `cwnd`.
2. Head-of-line blocking and **anti-replay window** pressure increase drops.
3. Dabula's `listen.uplinks` intentionally **pins each peer to one winning uplink** via `path_probe` + `bulk_probe_gate` rather than striping packets across ports.

#### Step-by-Step Proof (`iperf3 -C bbr` & `iperf3 -u`)

Run these three checks across the tunnel (`10.100.0.11` -> `10.100.0.12`):

```sh
# 1. Baseline single-stream (typically CUBIC): ~20-30 Mbit/s
iperf3 -c 10.100.0.12 -t 10

# 2. Multi-stream CUBIC: jumps to ~100-150+ Mbit/s (proves tunnel capacity exists)
iperf3 -c 10.100.0.12 -t 10 -P 5

# 3. Single-stream with BBR + UDP test:
iperf3 -c 10.100.0.12 -t 10 -C bbr
iperf3 -c 10.100.0.12 -u -b 150M -t 10
```

If `iperf3 -C bbr` jumps single-stream speed close to `-P 5` / UDP throughput, ~0.1% loss + CUBIC was the sole cause.

#### Permanent Fix

Enable **`bbr` + `fq`** on both endpoints, raise kernel/Nebula UDP buffers, and ensure MTU isn't fragmenting:

```sh
sudo sysctl -w net.core.default_qdisc=fq
sudo sysctl -w net.ipv4.tcp_congestion_control=bbr
sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

In `config.yml`:

```yaml
listen:
  read_buffer: 4194304
  write_buffer: 4194304
tun:
  tx_queue: 5000
  mtu: 1380   # lower to 1280–1300 if underlay is PPPoE/LTE or relayed
```

---

## 3. Common Failure Modes & Exact Fixes

| Symptom / Error | Root Cause | Exact Fix |
| --- | --- | --- |
| Small pings work, SSH/HTTP hangs after ~16 KB (`bulk=cut` in `/status`) | Stateful DPI/TSPU cuts UDP 5-tuples after ~16 KB. | Move lighthouse off `:4242`, configure `listen.uplinks` with 2–4 `port: 0` sockets (`routines: 1`), set `timers.bulk_probe_gate: true`, and verify with `POST /bulk-test`. See [Scenario 2](scenarios.md#2-bypassing-per-5-tuple-16-kb-dpitspu-udp-cuts). |
| Tunnel stays on relay even after direct UDP recovers | Standard re-handshake absent or blocked; stale relay stickiness. | Enable `timers.path_probe_interval: 20s` and `timers.relay_direct_retry_interval: 3m` (coordinated `"PNCH"` without dropping the relay). Ensure `rehandshake_interval` is unset unless needed. |
| Peers behind symmetric NAT never establish direct P2P | Hole punching one-sided or relay/chain not enabled. | Set `punchy.punch: true` and `punchy.respond: true`; configure `relay.relays`, `relay.use_map: true`, and symmetric `chain_peers` + `use_chains: true` on fallback paths. |
| `listen.uplinks needs routines: 1, got N` | Multi-uplink per-socket send batches require single-routine TUN mode. | Set top-level `routines: 1` whenever `listen.uplinks` is non-empty. |
| `listen.uplinks[0] "...": primary uplink must set a fixed port on a lighthouse` | `uplinks[0].port: 0` configured on `am_lighthouse: true`. | Set an explicit non-zero port on `listen.uplinks[0].port` (for example `51821`) on lighthouses. |
| `vpn_panel.listen "..." must be loopback-only` | `vpn_panel.listen` set to `0.0.0.0`, `::`, or LAN/mesh IP. | Bind strictly to `127.0.0.1:4288`, `[::1]:4288`, or `localhost:4288`. |
| `egress_proxy.listen` rejected at startup | Wildcard (`0.0.0.0`) or non-overlay IP configured. | Bind strictly to one of the node's own certificate overlay VPN IPs (e.g. `10.100.0.21:4289`). |
| macOS multi-second stalls, UDP drops, false `exit_client` failovers | LaunchDaemon running under `ProcessType=Background` (`PRI 4T` on Apple Silicon E-cores). | Set `<key>ProcessType</key><string>Interactive</string>` and `<key>Nice</key><integer>-10</integer>` in `/Library/LaunchDaemons/net.defined.nebula.plist`, `bootout`/`bootstrap`, and verify with `ps -eo pid,ni,pri,comm \| grep '[n]ebula'`. |
| macOS stuck with no internet after `SIGKILL`/crash with PF Killswitch on | Leftover `<state_dir>/pf.token` / `desired.json` / modified DNS. | Start Nebula normally (auto-recovers if `always_on: false`), or release manually while stopped: `sudo nebula -vpn-restore -config /etc/nebula/config.yml`. |
| Control Plane update reverted after ~45 seconds | `sync_agent` Dead Man's Switch rolled back to `last_known_good.yml` because node lost reachability to `control_plane_url` or crashed on startup. | Check `nebula -config ... -test`, verify `sync_agent.control_plane_url` matches the mesh/admin listener and `firewall.inbound` allows TCP `4299`, and inspect logs around `pending_rollback.json`. |
| Sub-CA / phone cert rejected (`certificate signature` or `ca` mismatch) | Peers/lighthouses only have `ca.crt` in `pki.ca`, missing the Sub-CA cert, or Sub-CA constraints (`-networks`, `-groups`, `-unsafe-networks`) were exceeded. | Concatenate root CA + Sub-CA into `pki.ca` (`cat ca.crt subca.crt > ca-bundle.crt`) on all verifying peers, and inspect certs with `nebula-cert verify -ca ca-bundle.crt -crt node.crt` and `nebula-cert print -path subca.crt`. |
