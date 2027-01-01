# Exhaustive Configuration Reference

This reference covers every top-level YAML stanza and key supported by Dabula (`nebula`), including reloadability on `SIGHUP` / `nebula ctl reload` and hard validation constraints.

> **Legend:** **Reloadable = Yes** applies live via `SIGHUP` / `nebula ctl reload` / `sync_agent` hot-apply without dropping tunnels. **Reloadable = Restart** flags `RestartRequired` and requires restarting the `nebula` process.

---

## 1. `pki:`

```yaml
pki:
  ca: /etc/nebula/ca.crt
  cert: /etc/nebula/host.crt
  key: /etc/nebula/host.key
  issuer_cert: /etc/nebula/subca.crt
  disconnect_invalid: true
  initiating_version: 2
  blocklist:
    - c99d4e650533b92061b09918e838a5a0a6aaee21eed1d12fd937682865936c72
```

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `ca` | — | Yes | File path or inline PEM of trusted root CA(s). |
| `cert` | — | Yes | File path or inline PEM of this node's certificate. |
| `key` | — | Yes | File path or inline PEM of this node's private key. |
| `issuer_cert` | `""` | Yes | Optional Sub-CA certificate (path or inline PEM) sent alongside `cert` to validate 2-level chains against `ca`. |
| `blocklist` | `[]` | Yes | Hex certificate fingerprints (from `nebula-cert print`) rejected on handshake; invalid hex fails startup/reload. |
| `disconnect_invalid` | `false` | Yes | Disconnects active tunnels if peer cert expires or becomes blocklisted. |
| `initiating_version` | `1` | Yes | Cert version (`1` or `2`) used when both v1 and v2 certs are configured. |

---

## 2. `static_host_map:` & `static_map:`

```yaml
static_host_map:
  "10.100.0.1": ["198.51.100.10:4242"]
static_map:
  cadence: 30s
  network: ip4
  lookup_timeout: 5s
```

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `static_host_map` | `{}` | Yes | Map of `<nebula_ip>: ["<host_or_ip>:<port>", ...]`. |
| `static_map.cadence` | `30s` | Restart | DNS re-query interval for DNS hostnames in `static_host_map`. |
| `static_map.network` | `ip4` | Restart | Address family (`ip4`, `ip6`, `ip`). |
| `static_map.lookup_timeout` | `5s` | Restart | DNS query timeout; failed lookups preserve last known good IPs. |

---

## 3. `lighthouse:`

```yaml
lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - "10.100.0.1"
  serve_dns: false
  dns:
    host: 0.0.0.0
    port: 53
  roster:
    - vpn: "10.100.0.1"
      addrs: ["198.51.100.10:4242"]
  roster_group: lh
  roster_cache: /etc/nebula/lighthouses.json
  link_report_interval: 30s
  sync_with: ["10.100.0.2"]
  map_push_interval: 5m
  serve_allow_list:
    "0.0.0.0/0": true
```

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `am_lighthouse` | `false` | Restart | Enables lighthouse server mode; `hosts` must be empty when `true`. |
| `interval` | `10` (example `60`) | Restart | Seconds between node updates to lighthouses. |
| `hosts` | `[]` | Yes | Overlay VPN IPs of lighthouses (must be empty on lighthouses). |
| `serve_dns` | `false` | Restart | Optional lighthouse DNS responder. |
| `dns.host` / `dns.port` | `0.0.0.0` / `53` | Restart | Listener for `serve_dns`. |
| `roster` | `[]` | Yes | Lighthouses only: list of `{vpn, addrs}` advertised in `HostUpdateNotificationAck`. |
| `roster_group` | `""` | Yes | Required cert group to promote learned roster lighthouses; clearing forgets learned lighthouses. |
| `roster_cache` | `""` | Restart | Atomic JSON cache path for learned lighthouses (requires `roster_group`). |
| `link_report_interval` | `0s` | Yes | How often nodes report path-probe RTT/loss to lighthouses (`0` disables). |
| `sync_with` | `[]` | Yes | Lighthouses only: peer lighthouse VPN IPs to exchange `LinkReport` rows with. |
| `map_push_interval` | `0s` | Yes | Lighthouses only: cadence to re-push unchanged link-map rows (`0` disables; changes push within 1s). |
| `remote_allow_list` | `{}` | Yes | CIDR allow/deny map for direct peer handshakes. |
| `remote_allow_ranges` | `{}` | Yes | Per-overlay-CIDR `remote_allow_list` overrides. |
| `serve_allow_list` | `""` | Yes | Lighthouses only: separate CIDR allow/deny map for storing/serving peer addresses (falls back to `remote_allow_list` when unset). |
| `local_allow_list` | `{}` | Yes | Filters local interfaces (`interfaces` regexes) and CIDRs advertised to lighthouses. |
| `advertise_addrs` | `[]` | Yes | Explicit `"ip:port"` entries (`port: 0` substitutes bound port). |
| `calculated_remotes` | `{}` | Yes | Deterministic underlay IP mapping hints by overlay CIDR. |

---

## 4. `listen:`, `routines:`, `punchy:`, `cipher:`, `preferred_ranges:`

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `listen.host` | `0.0.0.0` | Restart | Bind address (`"::"` for dual-stack); ignored when `listen.uplinks` is set. |
| `listen.port` | `4242` | Restart | UDP port (`0` for ephemeral on roaming clients); ignored when `listen.uplinks` is set. |
| `listen.uplinks` | `[]` | Restart | List of `{name, host, port, mark}` (max **4**). **Requires `routines: 1`**; disallowed or requires fixed `uplinks[0].port != 0` on lighthouses (`uplinks[0].port` non-zero on lighthouses). |
| `listen.batch` | `64` | Restart | Max packets per `recvmmsg`/`sendmmsg` syscall (each GRO slot is `64 KiB`). |
| `listen.read_buffer` / `write_buffer` | OS default | Yes | Socket buffers (`SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` on Linux; removing leaves old size until restart). |
| `listen.so_mark` | `0` | Yes | Linux `SO_MARK` for outer Nebula UDP packets. |
| `listen.udp_offloads` | `false` | Restart | Linux-only UDP GSO/GRO on outside UDP sockets. |
| `listen.send_recv_error` / `accept_recv_error` | `always` | Yes | `always`, `never`, or `private`. |
| `listen.windows_bypass_wdf` | `true` | Restart | Windows WFP permit filter on outside UDP port. |
| `listen.rebind_on_network_change` | `true` | Restart | macOS routing-socket auto-rebind. |
| `routines` | `1` | Restart | Linux TUN/UDP multi-queue pairs (`IFF_MULTI_QUEUE` + `SO_REUSEPORT`). **Must be `1`** if `listen.uplinks` is set. |
| `punchy.punch` / `respond` | `true` / `false` | Yes | Periodic NAT keepalive punching and symmetric-NAT reverse punching. |
| `punchy.delay` / `respond_delay` | `1s` / `5s` | Yes | Delays before outbound punch / reverse punch. |
| `cipher` | `aes` | Restart | `aes` or `chachapoly`. Must match on **all** nodes/lighthouses in the mesh. |
| `preferred_ranges` | `[]` | Yes | Underlay CIDR hints prioritized during path selection. |

---

## 5. `relay:`

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `relay.relays` | `[]` | Yes | Overlay VPN IPs of relays peers may use to reach this node. |
| `relay.am_relay` | `false` | Restart | Permits this node to forward relay traffic for peers. |
| `relay.low_mtu` | `false` | Yes | Marks this relay as narrow-MTU so automatic `use_map` detours skip it. |
| `relay.use_relays` | `true` | Yes | Allows initiating/accepting relayed connections. |
| `relay.use_map` | `false` | Yes | Enables single-relay detours computed from lighthouse-pushed link maps. |
| `relay.chain_peers` | `[]` | Yes | Peer relay VPN IPs permitted for 2-hop chains (requires mutual `am_relay: true`). |
| `relay.use_chains` | `false` | Yes | Allows requesting 2-hop relay chains as last resort. |

---

## 6. `tun:`

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `tun.disabled` | `false` | Restart | Disables TUN creation (for unprivileged lighthouses). |
| `tun.dev` | OS-chosen | Restart | Device name (`utun[0-9]+` on macOS, `tun[0-9]+` on OpenBSD/NetBSD). |
| `tun.drop_local_broadcast` / `drop_multicast` | `false` | Restart | Drops broadcast / multicast overlay packets. |
| `tun.tx_queue` | `5000` | Restart | TUN transmit queue length. |
| `tun.mtu` | `1300` | Linux: Yes / Others: Restart | Overlay MTU (capped at `8937`). |
| `tun.use_offloads` | `false` | Restart | Linux-only virtio GSO/GRO + `MultiCoalescer` batch repair. |
| `tun.pin_threads` | `true` | Restart | Linux-only; pins TUN reader threads to CPUs (coerced to `false` if `routines <= 1`). |
| `tun.pin_threads_key` | `pid` | Restart | Auto-pin shuffle seed: `pid` or `port`. |
| `tun.cpu_affinity` | `[]` | Restart | Explicit CPU ID list per routine (must fall within allowed cpuset). |
| `tun.routes` | `[]` | Yes | Per-CIDR overlay `mtu` overrides (`{mtu, route}`). |
| `tun.unsafe_routes` | `[]` | Yes | `{route, via, mtu, metric, install}` (weighted ECMP supported on Linux). |
| `tun.network_category` | `private` | Restart | Windows interface category (`private`, `public`, `domain`, `unset`). |
| `tun.windows_bypass_wdf` | `true` | Restart | Windows WFP permit filter on TUN adapter LUID. |
| `tun.use_system_route_table` / `_buffer_size` | `false` / `0` | Restart | Linux system routing table integration. |

---

## 7. `handshakes:`, `tunnels:`, `timers:`

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `handshakes.try_interval` | `100ms` | Restart | Base linear-backoff interval between handshake attempts. |
| `handshakes.retries` | `10` (example `20`) | Restart | Max retry attempts. |
| `handshakes.query_buffer` / `trigger_buffer` | `1024` / `64` | Restart | Channel sizes for lighthouse queries and handshake triggers. |
| `handshakes.cached_packets` | `100` | Restart | Outbound packets buffered per pending tunnel (`<= 0` falls back to `100`). |
| `handshakes.repair_delay` | `try_interval / 10` (`10ms`) | Yes | Delay before trailing Reed-Solomon repair symbols are sent. |
| `handshakes.max_pending_responders` | `1024` | Restart | Cap on concurrent inbound KEM handshakes awaiting `msg3`. |
| `handshakes.max_responders_per_peer` | `8` | Restart | Per-verified-peer cap on concurrent inbound KEM handshakes awaiting `msg3`. |
| `tunnels.drop_inactive` / `inactivity_timeout` | `false` / `10m` | Yes | Drops idle tunnels after `inactivity_timeout`. |
| `timers.connection_alive_interval` | `5` (sec) | Yes | Keepalive check cadence in seconds. |
| `timers.pending_deletion_interval` | `10` (sec) | Yes | Wait before deleting unresponsive tunnels. |
| `timers.rehandshake_interval` | `0s` | Yes | Go duration string; only lower VPN IP initiates periodic re-handshakes. |
| `timers.path_probe_interval` | `0s` | Yes | Active probing cadence across direct + relay legs. |
| `timers.path_probe_margin` | `10ms` | Yes | Minimum RTT gain before switching legs. |
| `timers.path_probe_spread` | `0` | Yes | Percentage tolerance for hash-spreading across near-equal relays. |
| `timers.relay_direct_retry_interval` | `3m` (if path probe on) | Yes | Base backoff for `"PNCH"` direct-path recovery (`0s` disables; ignored if `rehandshake_interval > 0`). |
| `timers.bulk_probe_interval` | `5m` (if path probe on) | Yes | Staggered 32 KB bulk transfer check cadence (`0s` disables). |
| `timers.bulk_probe_gate` | `false` | Yes | Excludes `cut`/`fail` legs and holds direct promotion until bulk passes. |

---

## 8. `local_api:`, `sshd:`, `status:`, `logging:`, `stats:`, `dns:`, `mesh_dns:`

| Key | Default | Reloadable | Notes / Constraints |
| --- | --- | --- | --- |
| `local_api.control.{enabled,socket,group}` | `true`, `/var/run/nebula/ctl.sock` | `enabled`: Yes / socket,group: Restart (Windows group add requires restart) | Control socket for `nebula ctl`. |
| `local_api.info.{enabled,socket,group,socket_mode}` | `false`, `/var/run/nebula/info.sock`, `"0600"` | Socket/mode: Restart | Read-only `/v1/identity` HTTP Unix socket / named pipe. |
| `sshd.{enabled,listen,host_key,authorized_users,trusted_cas}` | `false` | Restart (`listen` cannot be port `22`) | Built-in debug SSH console. |
| `status.listen` | `""` | Restart | HTTP diagnostics (`/status`, `/status.json`, `/map`, `/map.json`, `/bulk-test`). Bind loopback or overlay IP. |
| `logging.{level,format,disable_timestamp}` | `info`, `text`, `false` | Yes | Levels: `trace`, `debug`, `info`, `warn`, `error`; formats: `text`, `json`. |
| `stats.{type,listen,path,namespace,subsystem,interval,host,protocol,prefix}` | disabled | Yes (except `message_metrics` / `lighthouse_metrics`: Restart) | `type: prometheus` or `type: graphite`. |
| `dns.{enabled,nameservers,match_domains,search_domains,identity}` | `false` | Restart | OS host resolver config (macOS/Windows elevated). |
| `mesh_dns.{enabled,listen,domain,upstreams,hosts,exit_groups,domain_routes,min_ttl,max_ttl,host_ttl}` | `false`, `127.0.0.1:5353`, `mesh`, `["1.1.1.1:53","8.8.8.8:53"]`, `60s`, `1h`, `30s` | Yes (runtime via `ReloadConfig` / `sync_agent`; `listen`/`enabled` changes apply on restart or reload depending on runtime wiring) | Embedded `miekg/dns` split-DNS; never modifies `/etc/resolv.conf`. |

---

## 9. Exit, Proxy, Panel, Control Plane & Firewall Extensions

| Stanza | Restart-Required Keys | Reloadable Keys | Hard Validation Constraints |
| --- | --- | --- | --- |
| `exit_nat` | `enabled` | `mtu`, `mark`, `allow_cidrs`, `deny_cidrs`, `max_tcp_conns`, `max_udp_sessions`, `tcp_dial_timeout`, `tcp_idle_timeout`, `udp_idle_timeout`, `icmp_enabled` | Effective MTU clamped `>= 576` (IPv4) / `>= 1280` (IPv6); loopback/unspecified/multicast/own-overlay always denied. |
| `exit_client` | `direct_mode` (`userspace`\|`os`) | `default_enabled`, `default_action` (`exit`\|`direct`\|`drop`), `exits`, `blocked_exits`, `exit_groups`, `pin_manual_exit`, `auto_failover`, `auto_failback`, `failover_interval`, `failover_threshold`, `standby_warmup_interval`, `standby_warmup_count`, `split_routes`, `route_sets` | `default_enabled` and `default_action` are mutually exclusive; `blocked_exits` must be valid non-self overlay IPs; `standby_warmup_count` default `2`, max `3`; each `split_routes[]` requires `cidr` + (`direct: true` OR `via`); each `route_sets[]` requires `name`, `type` (`cidr`\|`mmdb`), `path` XOR `asset`, `action` (`via`\|`direct`\|`drop`). |
| `isolated_exit_cidrs` / `isolated_exit_allowed_targets` | — (all reloadable) | Both slices | Valid CIDR prefixes (`isolated_exit_cidrs`) / IPs or CIDRs (`allowed_targets`); IPv4-mapped IPv6 rejected. |
| `egress_proxy` | `enabled`, `listen` | `allow_socks5`, `allow_http_connect`, `allow_cidrs`, `deny_cidrs`, `mark`, `max_conns`, `dial_timeout`, `idle_timeout` | `listen` **must** be one of this node's own overlay cert IPs; at least one protocol toggle must be `true`. |
| `proxy_router` | `enabled`, `listeners[].listen` | `pools`, `route_sets`, `listeners[].{rules,default_pool,default_action}`, `allow_cidrs`, `deny_cidrs`, `mark`, `max_conns`, `dial_timeout`, `idle_timeout`, `failure_cooldown` | `listeners[].listen` must be loopback, RFC1918, ULA, or own overlay IP (no `0.0.0.0`/port `0`/duplicates); cannot set both `default_pool` and `default_action`; rule `domains` cannot combine with `cidrs`/`route_sets`/`match_resolved_ip`. |
| `vpn_panel` | `enabled`, `listen`, `state_dir` | `always_on`, `dns`, `bypass_cidrs` | `listen` **must** resolve strictly to loopback (`127.0.0.0/8`, `::1`, or loopback `localhost`). |
| `phone_vpn` | `enabled`, `state_file` | `pool_cidr`, `default_ttl`, `admin_groups`, `exits`, `issuer_cert`, `issuer_key`, `root_ca_cert`, `peer_ca_cert` | `pool_cidr` must be `<= /30` (IPv4) or `<= /126` (IPv6), never `/0`; `default_ttl > 0`. |
| `control_plane` | All (`enabled`, `listen`, `bootstrap_listen`, `public_base_url`, `topology_path`, `signing_key_path`, `admin_token`, `allow_non_loopback_admin`, `releases_dir`, `upstream_releases_url`, `ca_cert`, `ca_key`, `root_ca_cert`) | — | `listen` must be loopback or inside mesh CIDR unless `allow_non_loopback_admin: true`; `public_base_url` requires `bootstrap_listen`; `ca_cert` & `ca_key` must pair; `root_ca_cert` requires both. |
| `sync_agent` | All (`enabled`, `control_plane_url`, `network_id`, `node_id`, `control_plane_public_key`, `config_path`, `state_dir`, `poll_interval`, `rollback_timeout`, `auto_apply`, `auto_renew`, `renew_before`, `renew_check_interval`) | — | `control_plane_url` must be `http`/`https`; `control_plane_public_key` valid Ed25519 key; `poll_interval > 0`; `rollback_timeout > 0`; `renew_before > 0` & `renew_check_interval > 0` when `auto_renew: true`. |
| `firewall` | `conntrack.*` (example defaults: `12m`/`3m`/`10m`) | `outbound_action`, `inbound_action`, `default_local_cidr_any`, `inbound`, `outbound` | `inbound[].exit_nat_only` must be boolean and is **only** valid on `firewall.inbound` rules (never `outbound`). |
