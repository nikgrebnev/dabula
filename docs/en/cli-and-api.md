# CLI & HTTP / Metrics API Reference

Complete reference for `nebula`, `nebula ctl`, `nebula-cert`, `nebula-service`, embedded HTTP endpoints, and Prometheus metrics.

---

## 1. `nebula` Daemon & Utility Flags

```text
nebula [flags]
nebula ctl <subcommand> [args...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-config <path>` | OS default | Path to a YAML config file or directory of config files. |
| `-test` | `false` | Validate config and exit (`0` = valid, non-zero = error). |
| `-version` | `false` | Print build version and exit. |
| `-help` | `false` | Print CLI usage and exit. |
| `-keygen` | `false` | Generate a Nebula keypair locally (without `nebula-cert`) and exit. |
| `-out-key <path>` | `""` | Private key output path (required with `-keygen`). |
| `-out-pub <path>` | `""` | Public key output path (with `-keygen`). |
| `-curve <name>` | `25519` | Curve for `-keygen` (`25519`, `P256`, or enabled PQ/hybrid curves). |
| `-enroll-apply <file\|->` | `""` | Atomically apply an `EnrollResponse` JSON file (or `-` for stdin) into `-config-dir`, validate config, and exit. |
| `-config-dir <dir>` | `/etc/nebula` | Target config directory for `-enroll-apply` (alias `-out-dir`, input alias `-in` when `-enroll-apply=true`). |
| `-vpn-restore` | `false` | Release macOS PF killswitch, revert saved routes/DNS, clear `desired.json`, and exit. |

On normal startup (without `-test`), `nebula` runs `recoverPendingRollbackIfBootFails` before loading config so a crash during a `sync_agent` structural update automatically restores `last_known_good.yml`.

---

## 2. `nebula ctl` Subcommands

Communicates with the running daemon over `local_api.control.socket` (default `/var/run/nebula/ctl.sock`, or Windows named pipe). Most commands support `-json` and `-pretty` (defined in `commands/names.go`).

### Core & Diagnostics

| Subcommand | Description |
| --- | --- |
| `help` | List registered control commands. |
| `version` | Print running daemon version. |
| `identity` | Print this node's identity and certificate info. |
| `device-info` | Print TUN device and network details. |
| `reload` | Trigger live configuration reload (equivalent to `SIGHUP`). |
| `log-level` / `log-format` | Inspect or dynamically change logging level / format. |
| `list-hostmap` | List active established peer tunnels in `HostMap`. |
| `list-pending-hostmap` | List pending handshakes. |
| `list-lighthouse-addrmap` | List lighthouse address mappings. |
| `query-lighthouse` | Query a lighthouse for a peer VPN IP. |
| `print-cert` | Print certificate details for a peer tunnel. |
| `print-tunnel` | Print detailed tunnel state for a peer VPN IP. |
| `print-relays` | Print active relay mappings and peers relayed through this node. |
| `create-tunnel` | Proactively initiate a tunnel to a peer VPN IP. |
| `close-tunnel` | Close an active tunnel to a peer VPN IP. |
| `change-remote` | Override the active remote underlay address for a peer tunnel. |
| `logout` | Close the control session. |

### VPN & Exit Client (`vpn_panel_ctl.go`)

Falls back directly to userspace `exit_client` when `vpn_panel.enabled: false` (macOS PF/DNS flags require `vpn_panel.enabled: true`):

| Subcommand | Flags / Arguments |
| --- | --- |
| `vpn-status` | No args. Shows VPN state, active exit, `default_action`, exit queue, protection flags, DNS, physical gateway, split routes, `route_sets`, `pending_sync` / `direct_suppressed` / `blocking_route_sets`, `exit_nat`, and available exits. |
| `vpn-on` | `-exit`, `-exits`, `-default-action` (`exit`\|`direct`), `-killswitch`, `-always-on`, `-ipv6-block`, `-dns`, `-dns-servers`, `-bypass`, `-auto-failover`, `-auto-failback`. Only passed flags overwrite existing settings. |
| `vpn-off` | `[-clear-split]`. Disables default VPN, killswitch, always-on, IPv6 block, and managed DNS; keeps split routes unless `-clear-split` is passed. |
| `vpn-exit` | `<vpn_ip>`. Switches active exit in userspace without disturbing OS routes/PF/DNS. |
| `vpn-exit-block` | `<vpn_ip>`. Locally blocks an exit from Active-Standby selection and `route_sets` (`split_routes` unaffected), failing over immediately if active. |
| `vpn-exit-unblock` | `<vpn_ip>`. Removes a local exit block (rejected if blocked by config/Control Plane `blocked_exits`). |
| `vpn-split-add` | `-cidr <cidr> [-via <vpn_ip> \| -direct] [-comment <text>]`. Upserts a split-route rule. |
| `vpn-split-del` | `<cidr>`. Removes a split-route rule. |
| `vpn-external-ip` | Probes external egress IP and latency (4s timeout). |

---

## 3. `nebula-cert` & `nebula-service`

### `nebula-cert`

```text
nebula-cert [-version] [-h|-help] <mode> [flags]
```

| Mode | Purpose |
| --- | --- |
| `ca` | Create a root CA certificate and key (`-name`, `-curve`, `-duration`, `-groups`, `-ips`, `-subnets`, `-out-crt`, `-out-key`, `-encrypt`). |
| `keygen` | Generate a host public/private keypair (`-curve`, `-out-key`, `-out-pub`). |
| `sign` | Sign a host certificate (`-ca-crt`, `-ca-key`, `-name`, `-ip`, `-networks`, `-groups`, `-subnets`, `-duration`, `-in-pub`, `-out-crt`, `-out-key`, `-out-qr`, `-version`). |
| `sign-subca` | Sign a subordinate CA (`-ca-crt`, `-ca-key`, `-name`, `-networks`, `-unsafe-networks`, `-groups`, `-duration`, `-out-crt`, `-out-key`, `-out-qr`, `-version`). Cannot sign a Sub-CA with another Sub-CA. |
| `print` | Print certificate fields and SHA-256 fingerprint (`-path`, `-json`, `-out-qr`). |
| `verify` | Verify a certificate chain against a CA (`-ca`, `-crt`). |

**Supported `-curve` values:** `25519` (default), `P256`, and v2-only PQ/hybrid curves `Ed25519-MLKEM768-MLDSA65`, `P384-MLKEM1024-MLDSA87`, `MLKEM1024-MLDSA87`.

### `nebula-service`

Runs Nebula as a native OS system service (`kardianos/service`):
```sh
nebula-service -config /etc/nebula/config.yml -service <install|uninstall|start|stop|restart>
```
(`-test` cannot be combined with `-service`.)

---

## 4. Diagnostic Status & Map HTTP API (`status.listen`)

| Endpoint | Method | Response |
| --- | --- | --- |
| `/` | `GET` | Redirects `302` to `/status`. |
| `/status` | `GET` | HTML peer table, path (`direct` vs `relayed`, active uplink), RTT, loss, and relay counts. |
| `/status.json` | `GET` | JSON `statusReport` including `peers`, `counts`, `uplinks`, `exitNat` (when enabled), `egressProxy` (when enabled), and `proxyRouter` (when enabled). |
| `/map` | `GET` | Interactive mesh topology & link-matrix HTML UI. |
| `/map.json` | `GET` | JSON link-map graph and per-pair RTT/loss/bulk-probe matrix. |
| `/bulk-test` | `GET`, `HEAD`, `POST` | `GET` returns last 32 KB bulk test report; `POST` triggers an immediate bulk-probe sweep (`409` if already running, `429` with `Retry-After` during cooldown). |

---

## 5. Control Plane & Bootstrap HTTP API

### Admin & Mesh Sync Contour (`control_plane.listen`, default `127.0.0.1:4299`)

Admin endpoints require `X-Dabula-Admin-Token` (and matching `Origin`/`Host` when `Origin` is sent):

| Endpoint | Method | Auth / Scope | Purpose |
| --- | --- | --- | --- |
| `/` | `GET` | Admin UI | 4-tab Constructor Web UI. |
| `/api/cp/topology` | `GET` | Admin token | Returns `rev`, `topology`, `raw_yaml`, and `public_key`. |
| `/api/cp/topology/validate` | `POST` | Admin token | Validates candidate YAML/JSON and returns structural diff + `affected_nodes`. |
| `/api/cp/topology` | `PUT` | Admin token | Optimistically saves (`expected_rev`), compiles all nodes, and archives `history/rev-NNNN.yaml`. |
| `/api/cp/history` | `GET` | Admin token | Lists saved revision history entries. |
| `/api/cp/history/{rev}` | `GET` | Admin token | Fetches a historical revision YAML. |
| `/api/cp/rollback/{rev}` | `POST` | Admin token | Re-validates and commits a historical revision as the new head. |
| `/api/cp/nodes/{id}/compile` | `GET` | Admin token | Compiles and returns a node's YAML, signed bundle, and metadata. |
| `/api/cp/fleet` | `GET` | Admin token | Merges `topology.yaml` nodes with live `last_seen`, `rev`, `cert_not_after`, `rollback_reason`, and `force_rotate`. |
| `/api/cp/nodes/{id}/force-rotate` | `POST` | Admin token | Flags a node for immediate certificate rotation on next sync ack. |
| `/api/cp/bootstrap/token` | `POST` | Admin token | Creates a short-lived one-time enrollment token (`node_id`, `platform`, `ttl`/`ttl_seconds`). |
| `/api/cp/bootstrap/tokens` | `GET` | Admin token | Lists active non-expired token summaries (secrets omitted). |
| `/api/cp/bootstrap/tokens/{id}` | `DELETE` | Admin token | Revokes a pending bootstrap token. |
| `/api/cp/sync/bundle` | `GET` | Mesh peer IP | `?node_id=<id>&current_rev=<rev>` -> `200` signed bundle or `304 Not Modified`. |
| `/api/cp/sync/ack` | `POST` | Mesh peer IP | Reports applied `rev`, `binary_version`, `cert_not_after`, `rollback_reason`; returns `current_rev` and `force_rotate`. |
| `/api/cp/sync/route-sets/manifest` | `GET` | Mesh peer IP | Returns Ed25519-signed `SignedRouteSetManifest` (`"dabula-routeset-manifest-v1\n"`), supporting ETag / `304 Not Modified`. |
| `/api/cp/sync/route-sets/files/{name}` | `GET` | Mesh peer IP | Streams gzip-compressed content-addressed route-set asset (`?node_id=<id>`). |
| `/api/cp/route-sets/status` | `GET` | Admin token | Returns `RouteSetMirror` manifest revision, asset digests, and refresh status. |
| `/api/cp/route-sets/refresh` | `POST` | Admin token | Triggers an immediate upstream fetch, sanity check, and manifest re-sign. |
| `/api/cp/renew/key` | `GET`, `HEAD` | Mesh sync | Returns Ed25519-signed Control Plane X25519 DH public key (`dh_public_key`, `signature`). |
| `/api/cp/renew` | `POST` | Mesh sync | Verifies PoP (`X25519+HMAC-SHA256` or `P-256` ECDSA), nonce, and clock skew; mints renewed leaf cert. |

### External Bootstrap Contour (`control_plane.bootstrap_listen`)

Admin routes are **never** mounted on this listener:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/cp/enroll` | `POST` | Consumes one-time token + node's `public_key_pem`; returns signed cert, CA/Sub-CA PEMs, initial YAML, and signed bundle. |
| `/bootstrap/install.sh` | `GET` | Linux/macOS 1-command installer script. |
| `/bootstrap/install.ps1` | `GET` | Windows PowerShell installer script. |
| `/bootstrap/docker-compose.yml` | `GET` | Docker Compose enrollment template. |
| `/bootstrap/bin/SHA256SUMS` | `GET`, `HEAD` | SHA-256 checksum manifest for cached/mirrored binaries. |
| `/bootstrap/bin/{os}/{arch}` | `GET`, `HEAD` | Verified binary download (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`). |

---

## 6. Local VPN Panel HTTP API (`vpn_panel.listen`, default `127.0.0.1:4288`)

Enforces loopback-only binding, loopback `Host` validation, and `X-Nebula-Token` + matching `Origin` on all `POST` requests:

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Embedded offline-capable Web UI. |
| `/api/state` | `GET` | Full live `vpnPanelState` snapshot (including `exitClient.{default_action,route_sets,pending_sync,direct_suppressed,blocking_route_sets}`). |
| `/api/vpn` | `POST` | Atomic update of `defaultEnabled`/`defaultAction`, `exits`, `activeExit`, `autoFailover`, `autoFailback`, `alwaysOn`, `killswitch`, `blockIPv6`, `manageDNS`, `dnsServers`, `bypassCIDRs`. |
| `/api/exit/select` | `POST` | Instant userspace exit switch (`{"exit": "<vpn_ip>"}`). |
| `/api/exit/block` | `POST` | Locally blocks or unblocks an exit (`{"exit": "<vpn_ip>", "blocked": true\|false}`). |
| `/api/exit/explain` | `GET`, `HEAD` | Explains routing for `?ip=<addr>` without DNS (`layer`, `decision`, `target`, `rule`, `pending_sync`, `skipped_layers`). |
| `/api/split` | `POST` | Replaces `splitRoutes` (`[{"cidr", "via", "direct", "comment"}]`). |
| `/api/external-ip` | `POST` | Probes external egress IP and latency (`4s` timeout). |
| `/api/load-test` | `POST` | Triggers an exit throughput/latency load test. |
| `/api/phones` | `GET` | Lists phone registry entries, `poolCIDR`, `canIssue`, `revokeAllBefore`. |
| `/api/phones/issue` | `POST` | Issues a phone certificate and QR `dabula1:`/`dabula://` payload. |
| `/api/phones/reissue` | `POST` | Reissues credentials for an existing phone. |
| `/api/phones/rename` | `POST` | Renames a phone entry. |
| `/api/phones/revoke` | `POST` | Revokes a phone certificate / entry. |
| `/api/phones/sync` | `POST` | Triggers peer phone-registry sync. |
| `/api/desktop/import/inspect` | `POST` | Parses and previews a `dabula1:` or `dabula://import?p=...` payload. |
| `/api/desktop/import/save` | `POST` | Validates and writes an imported `0600` desktop configuration. |

---

## 7. Key Prometheus & `go-metrics` Metrics (`stats.type: prometheus`)

When `stats.type: prometheus` is enabled (with `namespace` and `subsystem`, e.g. `nebula` / `host` -> `nebula_host_*`):

- **Packet window & replay counters (`bits.go`):**
  - `network.packets.lost`, `network.packets.duplicate`, `network.packets.out_of_window` (with `prometheus` export under `<namespace>_<subsystem>_network_packets_lost`, etc.)
- **Handshake message counters (when `stats.message_metrics: true`):**
  - `messages.tx.handshake_ix1mlkem`, `messages.rx.handshake_ix1mlkem`
  - `messages.tx.handshake_ixpsk0`, `messages.rx.handshake_ixpsk0`
- **Firewall gauges/counters (`firewall.go`):**
  - `firewall.conntrack.count`, `firewall.rules.version`, `firewall.rules.hash`, `firewall.outgoing.dropped.{local_addr,remote_addr,no_rule}`
- **`exit_nat` counters/gauges + per-client Prometheus collector:**
  - `exit_nat.rx.packets`, `exit_nat.tx.packets`, `exit_nat.rx.bytes`, `exit_nat.tx.bytes`, `exit_nat.dropped.denied`, `exit_nat.dropped.mtu`, `exit_nat.tcp.active`, `exit_nat.tcp.rejected`, `exit_nat.tcp.dial_errors`, `exit_nat.udp.active`, `exit_nat.udp.rejected`
  - Per-client (`client_ip`, `client_kind`, `client_name`): `nebula_host_exit_nat_client_rx_bytes_total`, `nebula_host_exit_nat_client_tx_bytes_total`, `nebula_host_exit_nat_client_rx_packets_total`, `nebula_host_exit_nat_client_tx_packets_total`, `nebula_host_exit_nat_client_tcp_active`, `nebula_host_exit_nat_client_udp_active`, `nebula_host_exit_nat_client_info`
- **`egress_proxy` & `proxy_router` counters/gauges:**
  - `egress_proxy.conns.{active,total,socks5,http_connect}`, `egress_proxy.{denied,rejected,dial_errors,protocol_errors}`
  - `proxy_router.conns.{active,total,socks5,http_connect,direct,pool,self_short_circuit}`, `proxy_router.{failovers,denied,rejected,dial_errors,protocol_errors}`
