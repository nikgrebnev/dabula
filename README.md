**English** | **[Русский](README.ru.md)** | **[Desktop & Mobile Clients](#desktop--mobile-clients)** | **[Documentation (`docs/en/`)](#documentation-map)** ([folder](docs/en/)) | **[Docs Portal](https://nikgrebnev.github.io/dabula/)** | **[Interactive Constructor](https://nikgrebnev.github.io/dabula/constructor/)** | **[For LLMs (`llms.txt`)](llms.txt)**

# Dabula

**Dabula** is a production-hardened, high-resilience fork of [Slack Nebula](https://github.com/slackhq/nebula) (`github.com/nikgrebnev/dabula`, branch `main` == `dabula/v1.12` tracking upstream `slackhq/nebula`). It keeps Nebula's zero-trust PKI identity, Noise `IX` encryption, and identity-based firewall inside a single zero-C static `nebula` binary—while adding everything needed to survive DPI/TSPU cuts, multi-WAN links, zero-root container exits, desktop killswitches, mobile fleets, and post-quantum migration.

---

## Desktop & Mobile Clients

All Dabula client apps are **100% free & open-source (MIT)** with **no paid tiers**—both desktop clients (`dabula-osx` and `dabula-desktop`) include built-in **Lite** (simple one-switch VPN) and **Pro** (power-user telemetry, split routing, killswitch, and Sub-CA phone QR) interface views switchable in one click:

- **macOS (Apple Silicon & Intel):** **[`dabula-osx`](https://github.com/nikgrebnev/dabula-osx)** ([Releases](https://github.com/nikgrebnev/dabula-osx/releases/latest)) — native SwiftUI menu bar & desktop app (100% free & open-source MIT, built-in Lite & Pro views)
- **Windows & Linux (`x86_64` & `arm64`):** **[`dabula-desktop`](https://github.com/nikgrebnev/dabula-desktop)** ([Releases](https://github.com/nikgrebnev/dabula-desktop/releases/latest)) — Tauri v2 desktop app & installers (`.exe`/`.msi`, `.deb`/`.rpm`/`.AppImage`; 100% free & open-source MIT, built-in Lite & Pro views)
- **Android:** **[`dabula-android`](https://github.com/nikgrebnev/dabula-android)** ([Releases APK](https://github.com/nikgrebnev/dabula-android/releases/latest)) — companion mobile VPN client (APK) with `dabula1:` QR onboarding
- **Built-in Web Panel:** `http://127.0.0.1:4288` ([`vpn_panel`](docs/en/exit-and-vpn-panel.md), zero extra install)

---

## Why Dabula (Additions Over Upstream Nebula)

- **Embedded Zero-DB Control Plane & 4-Tab Web Constructor (`control_plane:`):** Manages fleet topology in `topology.yaml` (`defaults -> profiles -> nodes`) with pre-save `nebula -test` validation, structural YAML diff, atomic `history/rev-NNNN.yaml` rollback, loopback/mesh-isolated Admin API (`X-Dabula-Admin-Token`), and a separate token-gated `bootstrap_listen` enrollment contour (`install.sh` / `install.ps1` / `docker-compose.yml`).
- **45s Dead Man's Switch Live Sync (`sync_agent:`):** Polls `Ed25519`-signed config bundles and guards structural updates with `last_known_good.yml` + `pending_rollback.json`—automatically rolling back if Control Plane reachability fails within 45 seconds or on crash-restart across Docker, `systemd`, and `launchd`.
- **In-Mesh Sub-CA Auto-Renewal:** Rotates node keys locally and renews certificates in-mesh via `X25519` or `ECDSA P-256` Proof-of-Possession, keeping Root CA private keys completely offline.
- **Multi-Uplink Failover & 32 KB Anti-DPI Probing (`listen.uplinks`, `bulk_probe_gate`):** Opens up to 4 independent UDP sockets (`port: 0` anti-DPI 5-tuples or Linux `SO_MARK` multi-WAN routing), discovers external NAT mappings via `HostWhoami`, measures RTT/loss continuously, and runs staggered 32 KB `TestRequest` bursts (`30 x 1152B`) to exclude 5-tuples cut at ~16 KB by DPI/TSPU.
- **2-Hop Relay Chains & `"PNCH"` Direct Recovery:** Lighthouses collect `link_report_interval` metrics and push compact link maps (`map_push_interval`) for 1-hop (`use_map`) and 2-hop (`chain_peers` + `use_chains`) detours, while `relay_direct_retry_interval` coordinates non-disruptive `"PNCH"` hole punching back to direct UDP.
- **Embedded gVisor Exit NAT & Peer Isolation (`exit_nat`, `exit_client`, `isolated_exit_cidrs`):** Userspace L3/L4 NAT inside unprivileged/distroless containers (zero `ip_forward` or `iptables`), bidirectional MSS clamping, honest TCP `RST`, strict Active-Standby `exit_client` failover with standby tunnel warm-up, `isolated_exit_cidrs` lateral isolation, and `exit_nat_only` inbound rules.
- **Cross-Platform Desktop VPN Panel & OS Killswitch (`vpn_panel`, `phone_vpn`):** Loopback-hardened UI + `nebula ctl vpn-*` CLI with CSRF protection and full OS-driver parity across macOS (PF killswitch, `ProcessType=Interactive`, `Nice=-10`), Linux (`netlink` + `nftables` + `systemd-resolved`), and Windows (`winipcfg` + WFP `fwpuclnt.dll`), including fail-closed killswitch, Always-On zero-leak restart, `-vpn-restore` recovery, split routing, Sub-CA phone QR issuance, and `dabula1:` / `dabula://` profile import.
- **Egress Proxy & Proxy Router (`egress_proxy`, `proxy_router`):** Overlay-bound SOCKS5 TCP CONNECT + HTTP CONNECT server with double SSRF protection paired with a local domain-suffix router supporting `lowest_rtt`/`ordered` pools and `warm_standby`.
- **Opt-in Split-DNS (`mesh_dns:`):** Local `*.mesh` resolver that never edits `/etc/resolv.conf` and injects TTL-bounded `/32`/`/128` dynamic `domain_routes` into `exit_client`.
- **Post-Quantum Hybrid KEM & FEC Handshakes:** v2 hybrid and pure-PQ suites (`Ed25519-MLKEM768-MLDSA65`, `P384-MLKEM1024-MLDSA87`, `MLKEM1024-MLDSA87`) fragmented into `<= 1200 B` packets protected by systematic Cauchy Reed-Solomon FEC over `GF(2^8)`.
- **Bilingual Web UIs (EN / RU):** Built-in Control Plane, `vpn_panel`, `/map`, `/status`, and the standalone constructor include an **EN / RU** language switcher in the header (`?lang=ru|en`, persisted in `localStorage`).
- **Companion Android Client:** Multi-network mobile VPN client at **[nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android)** ([Latest Releases](https://github.com/nikgrebnev/dabula-android/releases/latest)) with `dabula1:` QR onboarding.

---

## Visual Preview

| Control Plane — Topology & Fleet | Interactive Mesh Map (`/map`) |
| --- | --- |
| [![Control Plane Topology & Fleet](docs/assets/cp-topology-fleet.png)](docs/en/control-plane.md) | [![Mesh Map Graph](docs/assets/mesh-map-graph.png)](docs/en/transport-and-tuning.md) |
| **Desktop VPN Panel (`vpn_panel`)** | **Standalone Config Constructor (EN)** |
| [![Desktop VPN Panel](docs/assets/vpn-panel-main.png)](docs/en/exit-and-vpn-panel.md) | [![Standalone Interactive Config Constructor](docs/assets/constructor-en.png)](docs/en/constructor.md) |

---

## 60-Second Quickstart

```sh
# 1. Build statically (Go, CGO_ENABLED=0) or download from GitHub Releases
git clone https://github.com/nikgrebnev/dabula.git && cd dabula
CGO_ENABLED=0 make bin

# 2. Generate offline Root CA + node certificates (never copy ca.key to nodes)
./nebula-cert ca -name "example-mesh" -out-crt ca.crt -out-key ca.key
./nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "eu-fi-1" -ip "10.100.0.1/24" -groups "mesh,lighthouses"
./nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name "ru-msk-1" -ip "10.100.0.11/24" -groups "mesh,ops"

# 3. Validate and run using a scenario config (see examples/scenarios/01-minimal-mesh/)
sudo ./nebula -test -config examples/scenarios/01-minimal-mesh/node-a.yml
sudo ./nebula -config examples/scenarios/01-minimal-mesh/node-a.yml
```

For full step-by-step setup, `systemd`/`LaunchDaemon` units, and diagnostics, read the **[5-Minute Quickstart](docs/en/quickstart.md)**.

---

## Documentation Map

### Core & Feature Guides (`docs/en/`)

| Guide | Covers |
| --- | --- |
| [5-Minute Quickstart](docs/en/quickstart.md) | Install/build, PKI, 3-node mesh, `/status` & `/map`, `systemd` & macOS `LaunchDaemon` (`ProcessType=Interactive`). |
| [Architecture Overview](docs/en/architecture.md) | `listen.uplinks`, 32 KB `bulk_probe_gate`, 2-hop relay chains, gVisor `exit_nat`, dual-contour Control Plane, PQC FEC. |
| [10 Real-World Scenarios](docs/en/scenarios.md) | Complete copy-paste architectures from minimal BBR mesh to Control Plane fleets and PQC. |
| [Config Constructors](docs/en/constructor.md) | Embedded 4-tab Control Plane Web UI + offline browser generator ([`docs/constructor/index.html`](docs/constructor/index.html)). |
| [Control Plane, Live Sync & Split-DNS](docs/en/control-plane.md) | `topology.yaml` 3-layer inheritance, 45s Dead Man's Switch, Sub-CA in-mesh renewal, `mesh_dns`, 1-command bootstrap. |
| [Exit NAT, Isolated Exits & VPN Panel](docs/en/exit-and-vpn-panel.md) | gVisor `exit_nat`, `exit_client`, `isolated_exit_cidrs`, `vpn_panel`, macOS PF killswitch, `phone_vpn` QR + `dabula-android`. |
| [Egress Proxy & Proxy Router](docs/en/egress-proxy.md) | Overlay-only SOCKS5/HTTP CONNECT `egress_proxy` + local domain-suffix `proxy_router` with standby pools. |
| [Transport, Multi-WAN, PQC & Tuning](docs/en/transport-and-tuning.md) | Multi-uplink failover, `HostWhoami`, 2-hop `chain_peers`, Reed-Solomon `GF(2^8)` FEC, Linux BBR/offload tuning. |
| [Configuration Reference](docs/en/config-reference.md) | Exhaustive YAML stanza reference, `SIGHUP` hot-reload matrix, and startup validation invariants (also see [`examples/config.yml`](examples/config.yml)). |
| [CLI & HTTP / Metrics API](docs/en/cli-and-api.md) | `nebula`, `nebula ctl`, `nebula-cert`, `nebula-service`, `/status`, `/map`, `/api/cp/*`, `/api/vpn/*`, Prometheus metrics. |
| [Troubleshooting & Diagnostics](docs/en/troubleshooting.md) | Single-stream CUBIC vs `-P 5`/BBR diagnosis, 16 KB DPI cutoffs, relay stickiness, macOS PF `-vpn-restore`. |

### Copy-Paste Scenarios (`examples/scenarios/`) & Tools

| Resource | Purpose |
| --- | --- |
| [`01-minimal-mesh`](examples/scenarios/01-minimal-mesh/) | 3-node cross-region mesh with BBR + `fq` and socket buffer tuning |
| [`02-anti-dpi-multiport`](examples/scenarios/02-anti-dpi-multiport/) | Multi-port lighthouse + 3x `port: 0` uplinks + 32 KB `bulk_probe_gate` |
| [`03-multi-wan-linux`](examples/scenarios/03-multi-wan-linux/) | Dual-ISP Linux gateway using `SO_MARK` + `ip rule fwmark` policy routing |
| [`04-relays-and-chains`](examples/scenarios/04-relays-and-chains/) | Mutual 2-hop `chain_peers`, link maps, `nodirect`, and `"PNCH"` direct recovery |
| [`05-exit-vpn-gateway`](examples/scenarios/05-exit-vpn-gateway/) | gVisor `exit_nat` gateway + `isolated_exit_cidrs` + `exit_nat_only` + Active-Standby client |
| [`06-desktop-vpn-panel`](examples/scenarios/06-desktop-vpn-panel/) | macOS/Linux workstation with `vpn_panel`, PF killswitch, Always-On, and split routes |
| [`07-phone-vpn-subca`](examples/scenarios/07-phone-vpn-subca/) | Constrained Sub-CA (`sign-subca`) + `phone_vpn` QR issuance for `dabula-android` |
| [`08-egress-proxy-router`](examples/scenarios/08-egress-proxy-router/) | Overlay SOCKS5/HTTP `egress_proxy` + local domain-suffix `proxy_router` |
| [`09-control-plane-cluster`](examples/scenarios/09-control-plane-cluster/) | Embedded `control_plane`, `topology.yaml` inheritance, `sync_agent`, `mesh_dns` |
| [`10-pqc-fec-handshakes`](examples/scenarios/10-pqc-fec-handshakes/) | `Ed25519-MLKEM768-MLDSA65` hybrid certs + Cauchy Reed-Solomon FEC handshakes |
| [`examples/config.yml`](examples/config.yml) | Annotated full reference configuration file |
| [`docs/constructor/index.html`](docs/constructor/index.html) | Standalone offline/online interactive Config & Topology Constructor |

### For LLM Agents & Automation

- [`llms.txt`](llms.txt) — Concise machine-readable index of Dabula capabilities, invariants, and docs.
- [`llms-full.txt`](llms-full.txt) — Full-context specification bundle for coding and ops agents.
- [`docs/llm/cluster-deployment.md`](docs/llm/cluster-deployment.md) — Step-by-step LLM deployment playbook (Russian mirror: [`docs/llm/cluster-deployment.ru.md`](docs/llm/cluster-deployment.ru.md)).
- [`docs/llm/config-schema.json`](docs/llm/config-schema.json) — Machine-readable JSON schema for Dabula configuration validation.

---

## Supported Platforms & Build Targets

- **Desktop & Server:** Linux (x86_64, arm64, arm, 32-bit), macOS (Apple Silicon & Intel), Windows (`nebula-service` via `make service`), FreeBSD.
- **Build targets:** `CGO_ENABLED=0 make bin` (current host), `make all` (all platforms), `make bin-darwin`, `make bin-windows`, `make fips140` / `make fips140 test` (Go FIPS 140-3 mode with `P256`).
- **Mobile:** [nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android) (based on `mobile/`).

---

## Repository Layout, Upstream Sync & License Heritage

- **Repository layout:** Primary repository at `https://github.com/nikgrebnev/dabula` (`main` branch), synced with the `dabula/v1.12` fork branch tracking upstream [`slackhq/nebula`](https://github.com/slackhq/nebula).
- **Credits & License Heritage:** Dabula builds directly on [Slack Nebula](https://github.com/slackhq/nebula) (originally created at Slack Technologies, Inc. by Nate Brown, Ryan Huber, and contributors) under the [MIT License](LICENSE), alongside MIT/Apache-2.0/MPL-heritage Go networking components (including gVisor netstack).
