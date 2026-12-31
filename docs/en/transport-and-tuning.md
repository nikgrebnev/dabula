# Transport, Multi-WAN, Relay Chains, Post-Quantum Handshakes & Linux Tuning

Dabula extends Nebula's transport layer with multi-uplink failover, active path & 32 KB DPI/PMTUD bulk probing, lighthouse-coordinated 2-hop relay chains, Reed-Solomon GF(2^8) fragmented post-quantum handshakes, and Linux high-throughput offload/CPU-pinning tuning.

![Mesh Map Graph](../assets/mesh-map-graph.png)

---

## 1. Multi-Port & Multi-WAN (`listen.uplinks`)

Configure `listen.uplinks` (maximum **4** uplinks, `maxUplinks = 4`) to give a multi-homed host one UDP socket per ISP/provider or port:

```yaml
routines: 1                     # Hard constraint: listen.uplinks requires routines: 1
listen:
  batch: 64
  read_buffer: 3412512
  write_buffer: 3412512
  so_mark: 0
  uplinks:
    - name: wan1
      host: 0.0.0.0
      port: 4242                # Required non-zero on lighthouses (uplinks[0].port != 0)
      mark: 0                   # Inherits global listen.so_mark when 0
    - name: wan2
      host: 0.0.0.0
      port: 0                   # Ephemeral port OK on non-primary / roaming uplinks
      mark: "0x5b"              # Linux SO_MARK (decimal or 0x hex; needs CAP_NET_ADMIN)
```

### Constraints & Behavior

- **Hard constraint (`routines: 1`):** `listen.uplinks` is rejected unless `routines: 1` (not reloadable).
- **Lighthouse primary port:** On a lighthouse (`lighthouse.am_lighthouse: true`), `listen.uplinks[0].port` **must be non-zero**; secondary uplinks (`u1..u3`) may use `port: 0`. When `listen.uplinks` is set, top-level `listen.host` and `listen.port` are ignored.
- **`SO_MARK` & policy routing:** Each uplink binds its own socket and sets its own Linux `SO_MARK` so `ip rule fwmark ... lookup <table>` routes each uplink cleanly through its ISP gateway.
- **`HostWhoami` NAT discovery:** Secondary uplinks discover and advertise their NAT-mapped public `ip:port` via lighthouse `HostWhoami`.
- **Early migration off `:4242` (`u0`):** On multi-uplink lighthouses, new tunnels may start on primary uplink `u0` (`:4242`), then `connection_manager` probes non-primary uplinks (`u1..u3`) and migrates data traffic onto a healthy secondary uplink so `:4242` stays uncluttered and unaffected by single-port throttling.
- **Active-single failover vs per-packet spraying:** Nebula always pins a peer tunnel to **one active uplink** at a time (switching only on health/RTT failover), rather than spraying packets of a single TCP flow across multiple UDP ports/uplinks. Per-packet multi-port spraying causes severe out-of-order delivery across heterogeneous ISP RTTs, triggering duplicate ACKs, spurious TCP fast retransmits, cwnd collapse, and GRO/GSO coalescing breakdown.

---

## 2. Active Path Probing & 32 KB DPI/PMTUD Bulk Probing

```yaml
timers:
  connection_alive_interval: 5
  pending_deletion_interval: 10
  path_probe_interval: 60s          # Probe direct + relay legs; pin lowest rolling median RTT
  path_probe_margin: 10ms           # Minimum RTT advantage before switching paths
  path_probe_spread: 0              # % behind fastest path to spread relayed pairs by hash (e.g. 15)
  bulk_probe_interval: 5m           # Defaults to 5m when path_probe_interval > 0
  bulk_probe_gate: false            # When true, excludes cut/fail legs from selection & promotion
  relay_direct_retry_interval: 3m   # Defaults to 3m when path_probe_interval > 0 (0s disables)
  rehandshake_interval: 0s          # Optional periodic re-handshake (only lower VPN IP initiates)
```

![Mesh Map Matrix & Bulk Probe Telemetry](../assets/mesh-map-matrix-bulk.png)

### How 32 KB Bulk Probing Works

Tiny 16-byte keepalive/path probes pass through DPI shapers that drop connections after ~16–24 KB, and pass through low-MTU links where larger packets blackhole. Dabula runs staggered background bulk probes (at most one peer every `15s`, ~2.3 KB/s average across the node):

- **Wire burst:** Sends **30 × 1152-byte** `TestRequest` packets (`34,560 bytes`, ~33.75 KB) carrying `[4B magic "BPRB"][8B round][2B seq][2B total][4B reserved]` (`1152B` payload + up to `64B` AEAD/relay overhead = `1216B`, safely inside `1300B` and IPv6/PPPoE `1280B` while catching lower MTU blackholes).
- **Pacing & timeout:** Packets are paced at `1500µs` (~45 ms burst) with `1200ms` wait for echoed replies.
- **State classification:**
  - **`"ok"`:** `>= 26` echoed packets (~30 KB, `86.7%`).
  - **`"cut"`:** `3..25` echoed packets (head packets pass, tail drops — classic stateful DPI cutoff).
  - **`"fail"`:** `< 3` echoed packets (MTU blackhole or dead leg).
- **Gating (`timers.bulk_probe_gate: true`):** Excludes `"cut"` / `"fail"` legs from `path_probe` selection for `15m` (`bulkProbeBlockTTL`) and holds direct-path promotion over a working relay until the direct path passes a 32 KB check. On `exit_client`, a `"cut"`/`"fail"` result on the active exit immediately calls `NotifyPeerDegraded` to trigger fast failover.
- **On-demand probe:** Trigger an immediate sweep via `POST /bulk-test` (or read cached results via `GET /bulk-test`) on `status.listen`.

---

## 3. Relay Networks & 2-Hop Chains

```yaml
lighthouse:
  link_report_interval: 30s         # Report measured path-probe RTT/loss to lighthouses
  sync_with:                        # Lighthouses only: exchange LinkReport rows across lighthouses
    - "10.100.0.2"
  map_push_interval: 5m             # Lighthouses only: re-push unchanged link-map rows (changes push within 1s)

relay:
  am_relay: true                    # Permit peers to relay through this node
  low_mtu: false                    # Mark relay as narrow-MTU so automatic map detours skip it
  use_relays: true                  # Allow relaying through configured/discovered relays
  use_map: true                     # Try single-relay detours from lighthouse-pushed link map
  chain_peers:                      # Peer relays permitted for 2-hop chains (both must list each other & am_relay: true)
    - "10.100.0.2"
  use_chains: true                  # Allow 2-hop relay chains as last resort when direct & 1-hop fail
```

- **Coordinated hole punching (`"PNCH"`) & direct recovery:** When `timers.relay_direct_retry_interval` is active (default `3m` when `path_probe_interval > 0`, ignored if `rehandshake_interval > 0`), relay-only tunnels use exponential backoff (`1x, 2x, 5x, 10x`, capped at `30m`), coordinate `"PNCH"` UDP hole punching over the live relayed tunnel, and run a direct-only handshake so the working relayed tunnel is never disrupted if direct remains unreachable.
- **`path_probe_spread`:** Setting e.g. `path_probe_spread: 15` distributes relayed pairs across equivalent relays within 15% of the fastest RTT using a stable per-pair hash while still preferring direct paths within the cutoff.

---

## 4. Linux Throughput Tuning

### TCP Congestion Control: BBR + `fq` vs CUBIC Under Loss

On lossy WAN/VPN links (e.g. `p ≈ 0.1% = 0.001`), loss-based **CUBIC** cuts its congestion window on every loss event, bounding throughput by the Mathis/CUBIC loss limit even when bandwidth is available:
- At `RTT = 50 ms`, `MSS = 1360 B`, and `p = 0.001`, classic AIMD/Reno yields roughly:
  $$\text{BW} \approx \frac{\text{MSS}}{\text{RTT}} \cdot \frac{1.22}{\sqrt{p}} \approx \frac{1360 \times 8}{0.05} \cdot \frac{1.22}{\sqrt{0.001}} \approx 8.4\text{ Mbps}$$
  (CUBIC does better than Reno on long pipes via cubic window growth, yet still throttles sharply on random 0.1% packet loss or jitter).
- **BBR + `fq`** models bottleneck bandwidth and minimum RTT rather than treating isolated packet drops as congestion, maintaining near-line-rate throughput under `0.1%` loss while avoiding bufferbloat:
  ```sh
  sysctl -w net.core.default_qdisc=fq
  sysctl -w net.ipv4.tcp_congestion_control=bbr
  ```

### Socket Buffers, Batching, MTU & Offloads

- **Socket buffers (`listen.read_buffer` / `write_buffer`):** Raising buffers (e.g. `3412512` bytes or higher; kernel doubles `SO_RCVBUF`/`SO_SNDBUF`) prevents UDP receive drops during bursts. Nebula uses `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` (requires `CAP_NET_ADMIN`) to bypass `net.core.rmem_max`/`wmem_max`, or raise sysctls directly:
  ```sh
  sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
  ```
- **Syscall batching (`listen.batch`):** Default `64` packets per `recvmmsg` / `sendmmsg` syscall (startup-only). With Linux UDP GRO (kernel 5.10+), each receive slot reserves `64 KiB` (`batch * 64 KiB ≈ 4 MiB` per listening socket at default `64`).
- **TUN TX queue & MTU (`tun.tx_queue`, `tun.mtu`, `advmss`):** Default `tx_queue: 5000`, default `mtu: 1300` (capped at `8937`). Raise `tun.mtu` / `tun.routes[].mtu` on jumbo-capable paths, or lower on PPPoE/mobile paths; on Linux `ip route ... advmss <mtu - 40>` caps TCP MSS directly on kernel routes when not using `exit_nat`.
- **UDP GSO/GRO (`listen.udp_offloads: true`):** Linux-only, startup-only. Enables kernel UDP segmentation offload (TX) and generic receive offload (RX) on Nebula's outer UDP sockets.
- **TUN virtio offloads (`tun.use_offloads: true`) & `MultiCoalescer`:** Linux-only, startup-only. Enables `IFF_VNET_HDR` / virtio GSO+GRO on the TUN device and routes outbound TUN writes through `batch.MultiCoalescer` (`UDPCoalescer` + `TCPCoalescer`), which coalesces adjacent in-flow packets into up to 64-segment / 65,535-byte superpackets and repairs per-batch packet reordering before passing frames to the kernel TUN.
- **CPU pinning (`tun.pin_threads`, `pin_threads_key`, `cpu_affinity`):** Linux-only, startup-only (requires `routines > 1`; coerced to `false` when `routines <= 1`). Pins each TUN reader/encrypt OS thread to one CPU so batched sends stay on a single XPS-selected NIC TX ring without out-of-order spraying. When `cpu_affinity` is unset, auto-placement prefers performance cores on hybrid CPUs, stays on one NUMA node and distinct physical cores (SMT siblings last), avoids CPU 0 last-resort, and rotates starting core by `pid` or bound UDP `port` (`pin_threads_key: "port"` for deterministic benchmarks).

---

## 5. Post-Quantum Hybrid Curves & Fragmented Handshakes

### Supported Curves (`nebula-cert` & `nebula -keygen`)

Classical curves: `25519` (default), `P256`.  
Post-quantum / hybrid curves (v2 certificates only):
- `Ed25519-MLKEM768-MLDSA65` (CA key `32 + 32` B)
- `P384-MLKEM1024-MLDSA87` (CA key `32 + 48` B)
- `MLKEM1024-MLDSA87` (pure PQ, CA key `32` B)

### Why Handshakes Are Fragmented

A handshake message carries the sender's certificate; certificates with many groups/names/subnets—and all post-quantum hybrid KEM handshakes—exceed one UDP datagram. Relying on IP fragmentation causes silent handshake timeouts because firewalls drop IP fragments, NATs fail to map them, and IPv6 forbids mid-path fragmentation.

Nebula encodes oversized or hybrid KEM handshake messages into **Reed-Solomon coded symbols**, each fitting safely inside the IPv6 minimum MTU even when relayed (`<= 1200 B` direct, `<= 1232 B` relayed). The receiver reassembles any `K` distinct symbols and hands `[header | message]` to the handshake `Machine`.

### When Messages Fragment & `handshakes:` Tuning

- Hybrid KEM handshakes (`header.HandshakeIX1MLKEM` = `3`, `ix1_mlkem`) **always** send `msg1`, `msg2`, and `msg3` as fragments regardless of size, and send the fixed `32 B` `msg4` confirmation as a single unframed packet. Classical `HandshakeIXPSK0` remains single-packet.
- `handshakes.repair_delay` (reloadable; defaults to `try_interval / 10` = `10ms` when unset): delay before sending trailing repair symbols after data symbols so a tail drop on the data burst does not also drop the repairs.
- `handshakes.max_pending_responders` (default `1024`, startup-only): bounds total concurrent inbound KEM handshakes awaiting `msg3`.
- `handshakes.max_responders_per_peer` (default `8`, startup-only): bounds concurrent inbound KEM handshakes awaiting `msg3` per CA-verified peer.
- With `stats.message_metrics: true`, packets count under `messages.{tx,rx}.handshake_ix1mlkem` and `messages.{tx,rx}.handshake_ixpsk0`.

### Wire Format (`HandshakeIX1MLKEM`)

- `Counter = 0`: bare `32 B` cookie reply (`Nebula header (16 B, RemoteIndex=FragID, Counter=0)` + `Cookie (16 B)`).
- `Counter = 1..3`: fragment packet (`Counter` = handshake message number; `RemoteIndex = 0` for `msg1`):
  ```text
  Nebula header (16)   Version | Type=Handshake | Subtype=HandshakeIX1MLKEM | Reserved=0 | RemoteIndex | Counter
  Fragment header (8)  FragID u32 | MsgLen u16 | Index u8 | Flags u8
  Cookie (16)          only when Flags & 0x01 != 0
  Symbol               SymbolSize bytes
  ```
- **Deterministic layout:** `FragID` is the sender's non-zero local index. `MsgLen` (`u16`, max `65535 B`) fixes `K = ceil(MsgLen / 1160)` and `SymbolSize = ceil(MsgLen / K)`. Room for a 16 B cookie is always reserved (`16 + 8 + 16 + 1160 = 1200 B`, `1232 B` relayed with `16 B` header + `16 B` AEAD tag). `Index < K` is a data symbol (last padded with zeros); `Index >= K` is a repair symbol.

### Reed-Solomon GF(2^8) Cauchy FEC

Implemented in `handshake/fec`:
- Repair rows use a **Cauchy matrix** `coefficient(row, col) = 1 / (row XOR col)` (`row >= K > col`), guaranteeing MDS reconstruction from **any `K` distinct symbols** (avoiding the non-MDS Vandermonde flaw) with up to 256 symbols per message.
- Repair count per attempt: `m = max(2, ceil(K / 3))`. Attempt `0` sends indexes `0 .. K+m-1`; each retry sends the next `K+m` unused indexes. The receiver merges distinct symbols across attempts so no received fragment is wasted, and the responder caches `msg2` to regenerate fresh symbols idempotently.

### Receiver Caps, Amplification Budget & Cookie-Under-Load DoS Defense

- **Zero pre-allocation & strict limits (`handshake/fragment`):** Nothing is allocated from claimed `MsgLen`; a `MsgLen` mismatch drops the entry; at most `K` symbols are stored per entry.
- **`msg1` table bounds:** Keyed by `(source addr or relay index, FragID)`, capped at **4 MiB** and **1024 entries**, per-source quota **32** (`/32` IPv4, `/64` IPv6, or 1 relay channel; cookie-validated senders move to their own `(ip, port)` quota), sliding **3s TTL**, random eviction under pressure. `msg2` attaches to the pending handshake via two slots keyed by responder `FragID` so stale-address races do not wipe each other out.
- **Per-path copy retransmission & 3x amplification guard:** Once `msg1` completes, its tunnel keeps `msg1` by `FragID`; every `K` duplicate fragments arriving on a path trigger a fresh `msg2` symbol batch on that path. Before an address is validated, a responder never sends more than **3x** the bytes received from it as fragments—holding oversized `msg2` behind a 32 B cookie reply (`HMAC-SHA-512(secret, srcAddrPort, relayChannel, FragID)` truncated to 16 B; secret rotates every `2m`, previous accepted for `2..4m`).
- **Cookie-under-load triggers:** Enforced when the `msg1` table reaches half capacity (by bytes or entries) or when a source prefix's quota is full. Cookie replies are <= 32 B (anti-amplification against 1200 B fragments) and are never rate-limited. Note: an on-path attacker who can race a forged symbol into every attempt's first `K` symbols can spoil decode; setting `send_recv_error` or avoiding fragmentation (`25519` classical handshakes) applies where active on-path injection is the threat model.
