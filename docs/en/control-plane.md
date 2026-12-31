# Declarative Control Plane, Live Sync & Split-DNS

Dabula embeds an optional, zero-database Control Plane (`control_plane:`), an Ed25519-verified live configuration sync & certificate auto-renewal agent (`sync_agent:`), an opt-in Split-DNS resolver (`mesh_dns:`), and 1-command node enrollment directly into the single `nebula` binary.

![Control Plane Topology & Fleet UI](../assets/cp-topology-fleet.png)

## 1. Control Plane (`control_plane:`)

Enable `control_plane:` on a lighthouse or dedicated management node to compile and distribute per-node configurations across the fleet from a single declarative `topology.yaml` file.

```yaml
control_plane:
  enabled: true
  listen: "127.0.0.1:4299"            # Loopback or mesh IP; Admin UI + Mesh Sync
  bootstrap_listen: "0.0.0.0:4300"    # Optional isolated external enrollment contour
  public_base_url: "https://cp.example.com"
  topology_path: "/etc/dabula/topology.yaml"
  signing_key_path: "/etc/dabula/cp-ed25519.key"
  # admin_token: ""                   # Optional static bearer; auto-generates 32-byte random hex if omitted
  # allow_non_loopback_admin: false   # Required only if listen is a non-loopback, non-mesh IP
  ca_cert: "/etc/nebula/subca.crt"    # Optional Sub-CA (keeps root CA key offline)
  ca_key: "/etc/nebula/subca.key"
  root_ca_cert: "/etc/nebula/ca.crt"
  releases_dir: "/var/lib/dabula/releases" # Optional local BinaryMirror directory
  # upstream_releases_url: "https://releases.example.com/dabula" # Optional HTTPS mirror fallback
```

### Runtime Configuration Keys

| Key | Default | Reloadable | Constraints / Notes |
| --- | --- | --- | --- |
| `enabled` | `false` | Restart | Starts/stops the Control Plane server. |
| `listen` | `127.0.0.1:4299` | Restart | Must be loopback or an IP within `network.cidr` unless `allow_non_loopback_admin: true`. |
| `bootstrap_listen` | `""` | Restart | Optional separate listener for enrollment and binary mirror routes only. |
| `public_base_url` | `""` | Restart | Required for generating `install.sh` / `install.ps1` / `docker-compose.yml` URLs; requires `bootstrap_listen`. |
| `topology_path` | `/etc/dabula/topology.yaml` | Restart | Path to the authoritative YAML topology file (history stored alongside in `history/`). |
| `signing_key_path` | `/etc/dabula/cp-ed25519.key` | Restart | Ed25519 private key (`0600`) used to sign bundles and renewal DH keys; auto-generated if missing. |
| `admin_token` | `""` | Restart | Static `X-Dabula-Admin-Token` value. If omitted, a random 32-byte hex token is generated at startup. |
| `allow_non_loopback_admin` | `false` | Restart | Permits binding `listen` outside loopback and the mesh CIDR. |
| `releases_dir` | `""` | Restart | Local directory serving `/bootstrap/bin/{os}/{arch}` and `SHA256SUMS`. |
| `upstream_releases_url` | `""` | Restart | HTTPS-only upstream base URL for on-demand SHA-256-verified binary caching into `releases_dir`. |
| `ca_cert` | `""` | Restart | CA or Sub-CA certificate used to sign node certificates during enrollment and renewal (must pair with `ca_key`). |
| `ca_key` | `""` | Restart | CA or Sub-CA private key (must pair with `ca_cert`). |
| `root_ca_cert` | `""` | Restart | Root CA cert distributed alongside `ca_cert` when `ca_cert` is a Sub-CA (keeps root key offline). |

---

## 2. Three-Layer `topology.yaml` Schema

The compiler merges configuration in three layers: **`network` / `defaults` → `profiles` (in order) → `nodes`**.

Top-level keys in `topology.yaml`:

| Key | Type | Purpose |
| --- | --- | --- |
| `version` | `int` | Schema version (currently `1`). |
| `rev` | `uint64` | Monotonic revision counter managed atomically by the store on every save/rollback. |
| `network` | `NetworkConfig` | Fleet-wide identity, CIDR, PKI/Sub-CA, MTU, cipher, isolation, phone VPN, and control-plane endpoints. |
| `defaults` | `DefaultsConfig` | Network-wide defaults inherited by all profiles and nodes (`pki_layout`, `tun_dev`, `tx_queue`, `listen`, `lighthouse`, `relay`, `punchy`, `handshakes`, `timers`, `firewall_conntrack`, `status_port`, `stats`, `logging`, `mesh_dns`, `raw_overrides`). |
| `profiles` | `map[string]NodeProfile` | Reusable role/platform templates applied via `profile` or `profiles: [...]`. |
| `exit_groups` | `map[string]ExitGroup` | Named ordered pools of exit nodes (`label`, `exits` by node ID or VPN IP). |
| `domain_routes` | `[]DomainRoute` | Global domain suffix rules (`pattern`, `exit_group`, `exit_ip`, `action`) compiled into `mesh_dns`. |
| `firewall_policies` | `map[string]FirewallPolicy` | Reusable inbound/outbound firewall rule sets (`outbound_action`, `inbound_action`, `exit_nat_only_default`, `inbound`, `outbound`). |
| `proxy_routers` | `map[string]ProxyRouterProfile` | Named `proxy_router` templates with static `upstreams` or dynamic DC/group resolution (`dc`, `node_groups`, `port`), `route_sets`, and rule `cidrs`/`route_sets`/`match_resolved_ip`. |
| `route_set_sources` | `map[string]RouteSetSourceSpec` | Control-plane-managed CIDR/MMDB upstream sources (`type`, `url`/`url_env`, `auth_env`, `format`, `archive_member`, `refresh_interval`, sanity gates). |
| `pair_mtu` | `[]PairMTUSpec` | Symmetric `/32` `tun.routes` MTU overrides between node pairs (`nodes: [idA, idB]`, `mtu`). |
| `relay_chains` | `[][]string` | 2-hop relay chain pairs (`[r1, r2]`) compiled into bidirectional `relay.chain_peers`. |
| `nodes` | `[]NodeSpec` | Per-node declarations (`id`, `name`, `vpn_ip`, `role`, `profile`/`profiles`, `platform`, `dc`, `groups`, `cert_subnets`, endpoints, and overrides). |

### Minimal `topology.yaml` Example (`10.100.0.0/24`)

```yaml
version: 1
rev: 1
network:
  name: "example-mesh"
  cidr: "10.100.0.0/24"
  dns_domain: "mesh"
  default_mtu: 1380
  low_mtu: 1200
  mobile_mtu: 1280
  cipher: "aes"
  control_plane:
    mesh_url: "http://10.100.0.1:4299"
    bootstrap_url: "https://cp.example.com"
defaults:
  mesh_dns:
    enabled: true
    listen: "127.0.0.1:5353"
    domain: "mesh"
  timers:
    path_probe_interval: "60s"
    bulk_probe_interval: "5m"
    bulk_probe_gate: false
profiles:
  workstation:
    role: "client"
    groups: ["workstations"]
    exit_client:
      exit_group: "eu-exits"
      auto_failover: true
exit_groups:
  eu-exits:
    label: "EU Exit Pool"
    exits: ["eu-fi-1", "de-fra-1"]
domain_routes:
  - pattern: "*.internal.example.com"
    action: "direct"
  - pattern: "*.egress.example.com"
    exit_group: "eu-exits"
firewall_policies:
  base:
    outbound_action: "drop"
    inbound_action: "drop"
    inbound:
      - proto: "icmp"
        host: "any"
nodes:
  - id: "eu-fi-1"
    name: "eu-fi-1"
    vpn_ip: "10.100.0.1"
    role: "lighthouse"
    dc: "fi"
    am_lighthouse: true
    am_relay: true
    public_endpoints: ["198.51.100.10:4242"]
    cert_subnets: ["0.0.0.0/0"]
    exit_nat:
      mode: "internet"
  - id: "de-fra-1"
    name: "de-fra-1"
    vpn_ip: "10.100.0.2"
    role: "exit"
    dc: "de"
    am_relay: true
    public_endpoints: ["203.0.113.20:4242"]
    cert_subnets: ["0.0.0.0/0"]
    exit_nat:
      mode: "internet"
  - id: "laptop-1"
    name: "laptop-1"
    vpn_ip: "10.100.0.10"
    profile: "workstation"
    firewall_policies: ["base"]
```

### Detailed Field Reference (`network`, `defaults`/`profiles`/`nodes`)

- **`network`:** `name`, `cidr`, `dns_domain`, `default_mtu`, `low_mtu`, `mobile_mtu`, `cipher`, `cert_duration`, `ca_cert`, `extra_ca_certs`, `sub_ca_cert`, `sub_ca_key`, `signing_key`, `revoked_fingerprints`, `ipv6_disabled`, `preferred_ranges`, `serve_deny_cidrs`, `isolated_exit_cidrs`, `isolated_exit_allowed_targets`, `isolated_exit_deny_cidrs`, `phone_vpn` (`pool_cidr`, `admin_groups`, `default_ttl`, `state_file`, `exit_group`, `exits`, `issuer_cert`, `issuer_key`, `root_ca_cert`, `peer_ca_cert`), `control_plane` (`mesh_url`, `bootstrap_url`, `public_key`).
- **Node & Profile fields:** `role`, `platform`, `dc`, `groups`, `cert_subnets`, `pki_layout`, `pki_dir`, `cert_file_prefix`, `use_extra_cas`, `issuer_cert`, `tun_dev`, `mtu`, `low_mtu`, `tx_queue`, `drop_local_broadcast`, `drop_multicast`, `listen` (`read_buffer`, `write_buffer`, `routines`), `bind_host`, `port`, `uplinks` (`name`, `host`, `port`, `mark`), `hide_private`, `nodirect_cidrs`, `nodirect_hide_local`, `am_lighthouse`, `nobootstrap`, `lighthouse` (`interval`, `roster_group`, `roster_cache`, `link_report_interval`, `map_push_interval`), `am_relay`, `use_relays`, `relays`, `use_map`, `use_chains`, `timers`, `handshakes`, `punchy`, `firewall_conntrack`, `exit_nat`, `egress_proxy`, `proxy_router`, `proxy_router_override`, `exit_client`, `vpn_panel`, `phone_issuer`, `phone_vpn`, `mesh_dns`, `firewall_policies`, `firewall_inbound`, `firewall_outbound`, `firewall_replace_outbound`, `status_port`, `stats`, `logging`, `raw_overrides`.
- **Node-only fields:** `id`, `name`, `vpn_ip`, `profile`, `profiles`, `offline`, `revoked`, `revoked_cert_sha`, `public_endpoints`, `lan_endpoints`, `advertise_addrs`, `sync_with`.

---

## 3. Atomic Store, Revision History & Embedded Constructor UI

- **Zero database:** `Store` persists `topology.yaml` atomically via temp-file write + `fsync` + rename, using optimistic concurrency (`expected_rev`) to reject concurrent conflicting edits with `409 Conflict`.
- **Compile validation before write:** Every `PUT /api/cp/topology` or rollback validates the schema, compiles every active node config, and runs `ConfigValidator` (matching `nebula -test`) before committing `topology.yaml` and archiving `history/rev-NNNN.yaml`.
- **4-tab embedded Web Constructor UI (`GET /` on `control_plane.listen`):**
  1. **Topology & Fleet** — live node online status (3-minute freshness window), current vs target revision, rollback reasons, `force-rotate` certificate trigger, and one-time bootstrap token generator.
  2. **Nodes & Profiles** — visual editor for defaults, profiles, nodes, and per-node compiled YAML preview.
  3. **Groups, Domains & Policies** — visual management of `exit_groups`, `domain_routes`, and reusable `firewall_policies`.
  4. **Raw YAML, Diff & History** — full YAML editor, structural diff preview (`affected_nodes`, hot vs restart classification), revision history browser, and 1-click rollback.

![Raw YAML, Diff & Revision History](../assets/cp-yaml-diff-history.png)

---

## 4. Dual-Contour Security Model

1. **Contour separation:**
   - **Admin & Mesh Sync contour (`control_plane.listen`):** Serves `GET /`, `/api/cp/topology*`, `/api/cp/history*`, `/api/cp/rollback/*`, `/api/cp/nodes/*`, `/api/cp/fleet`, `/api/cp/bootstrap/token*`, `/api/cp/route-sets/{status,refresh}` (admin-authenticated) and `/api/cp/sync/*`, `/api/cp/renew*` (mesh-peer verified). Refuses non-loopback, non-mesh addresses unless `allow_non_loopback_admin: true`.
   - **External Bootstrap contour (`control_plane.bootstrap_listen`):** Optional separate HTTP listener mounting **only** `POST /api/cp/enroll`, `GET /bootstrap/install.sh`, `GET /bootstrap/install.ps1`, `GET /bootstrap/docker-compose.yml`, and `GET/HEAD /bootstrap/bin/*`. Admin endpoints are never mounted here.
2. **Admin authentication & CSRF:** All admin `/api/cp/*` endpoints require `X-Dabula-Admin-Token` (constant-time comparison). State-changing requests with an `Origin` header must also match `Host`.
3. **Mesh Sync peer verification:** `/api/cp/sync/bundle` and `/api/cp/sync/ack` verify that the HTTP client source IP matches the node's declared `vpn_ip` in `topology.yaml` (and reject `offline` or `revoked` nodes with `403`).
4. **Hardened enrollment & binary mirror:**
   - One-time enrollment tokens are 256-bit random secrets stored **only as SHA-256 hashes** in memory, short-lived (default `30m`, clamped to `1m..24h`), and burned atomically under lock on first use.
   - `BinaryMirror` serves `/bootstrap/bin/SHA256SUMS` and `/bootstrap/bin/{os}/{arch}` (strict allowlist: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`), enforces HTTPS-only upstreams + redirects, and verifies SHA-256 digests before caching or executing.

---

## 5. Live Config Sync & 45s Dead Man's Switch (`sync_agent:`)

Managed nodes poll `GET /api/cp/sync/bundle?node_id=<id>&current_rev=<rev>`, verify the bundle's `Ed25519` signature against `control_plane_public_key`, validate the compiled YAML locally, and apply updates:

```yaml
sync_agent:
  enabled: true
  control_plane_url: "http://10.100.0.1:4299"
  network_id: "example-mesh"
  node_id: "laptop-1"
  control_plane_public_key: "<base64-ed25519-pubkey>"
  config_path: "/etc/nebula/config.yaml"
  state_dir: "/var/lib/dabula/sync"
  poll_interval: 30s
  rollback_timeout: 45s
  auto_apply: true
```

### Hot Reload vs Dead Man's Switch Rollback

- **Hot-reloadable changes** (e.g., firewall rules, `exit_client` exits/`exit_groups`/`default_action`/`route_sets`, `proxy_router` `route_sets`/rules, `mesh_dns`, `timers`, `pki.blocklist`) are applied in-process without dropping active tunnels. (`exit_client.direct_mode` remains structural.) Note that `exit_groups` with all members filtered out by self-IP preserve non-nil empty `[]` (never `null`) to prevent accidental fallback.
- **Structural changes** (listener ports, `tun`, cipher, `uplinks`, `exit_client.direct_mode`) trigger the Dead Man's Switch:
  1. `sync_agent` saves the working config to `<state_dir>/last_known_good.yml` and writes `<state_dir>/pending_rollback.json` (`0600`) **before** applying the new config.
  2. During `rollback_timeout` (default `45s`), a connectivity probe polls Control Plane reachability every `3s`.
  3. If reachability succeeds, `pending_rollback.json` is cleared and `last_good_rev` advances in `sync_state.json`.
  4. If the timer expires without reachability—or if the process crash-restarts under **Docker**, **systemd**, or **launchd**—the Dead Man's Switch and `nebula` pre-boot startup recovery automatically restore `last_known_good.yml` and mark `failed_rev` so the node does not boot-loop on a broken revision.
- When `auto_apply: false`, verified bundles are buffered until approved manually (e.g. via `ApprovePendingSync` on mobile).

### Route-Set Mirror, Ed25519 Manifest & Content-Addressed `RouteSetBlobStore`

For large GeoIP/CIDR routing tables (`exit_client.route_sets` and `proxy_router.route_sets` referencing `asset: <name>`), the Control Plane acts as a single SSRF-hardened mirror and signer so managed nodes never fetch untrusted external URLs directly:

1. **Secret-free `route_set_sources` in `topology.yaml`:** Declare sources with `type: cidr|mmdb`, `format: raw|gz|tar.gz` (plus optional `archive_member`), `refresh_interval`, and sanity gates (`min_prefixes`, `max_prefixes`, `must_match`, `must_not_match`). Raw credentials/userinfo or secret query parameters in `url` are rejected—use `url_env` / `auth_env` backed by environment variables or a `0600` credentials file (`RouteSetCredsPath`).
2. **Signed manifest & mesh distribution (`:4299`):** `RouteSetMirror` validates upstream fetches against CIDR/MMDB bounds, stores content-addressed `.gz`/raw blobs, and signs a strictly monotonic `SignedRouteSetManifest` with Ed25519 domain prefix `"dabula-routeset-manifest-v1\n"`. Nodes poll `GET /api/cp/sync/route-sets/manifest` (with ETag/`304`) and stream only referenced assets via `GET /api/cp/sync/route-sets/files/{name}`. Admins inspect or trigger updates via `GET /api/cp/route-sets/status` and `POST /api/cp/route-sets/refresh`.
3. **Decoupled `SyncAgent` reconciler & `RouteSetBlobStore`:** `sync_agent` runs asset reconciliation asynchronously outside config locks, verifies SHA-256 digests and monotonic `manifest_rev` anti-replay, and writes into `<state_dir>/route_sets/` (`blobs/<sha256>` + `owners/<ownerID>.json`). On cold boot and Android `MultiNode` startup, `VerifyOfflineOwner` verifies cached blobs before `Start()` so previously synced route sets load offline while cross-owner refcount GC safely cleans up unreferenced blobs.

---

## 6. In-Mesh Certificate Auto-Renewal

Enable `auto_renew: true` under `sync_agent:` to rotate node keys and certificates in-mesh without manual intervention or exposing private keys:

```yaml
sync_agent:
  auto_renew: true
  renew_before: 336h          # Renew 14 days before certificate expiry
  renew_check_interval: 6h
```

1. **Local keygen:** When `time.Until(cert.NotAfter) <= renew_before` (or the Control Plane sets `force_rotate: true` in `POST /api/cp/sync/ack`), the node generates a fresh keypair locally. The new private key **never** leaves the node.
2. **Proof-of-Possession (`POST /api/cp/renew`):** The node builds a domain-separated canonical payload (`"dabula-renew-v1\n" + JSON{node_id, new_public_key_pem, timestamp, nonce}`) and proves possession of its **current** private key:
   - **Curve25519:** Fetches the Control Plane's Ed25519-signed X25519 DH public key (`GET /api/cp/renew/key`), derives a shared secret via X25519 ECDH, and computes `HMAC-SHA256(shared, canonicalPayload)`.
   - **Curve P-256:** Signs `canonicalPayload` directly with ECDSA P-256.
3. **Replay & skew defense:** Requests enforce bounded clock skew (`±5m`) and single-use nonces (TTL `11m`, max 64 per node).
4. **Offline root CA via Sub-CA:** Configuring `control_plane.ca_cert`, `control_plane.ca_key`, and `control_plane.root_ca_cert` lets the Control Plane mint renewed leaf certs with a subordinate CA while keeping the root CA private key completely offline.
5. **Atomic activation:** The node persists the renewed private key + leaf certificate (+ `issuer_cert` when Sub-CA is used) atomically (`0600`) and reloads PKI via `SIGHUP` without dropping existing tunnels.

---

## 7. Opt-in Split-DNS (`mesh_dns:`)

`mesh_dns` embeds a `miekg/dns` UDP+TCP resolver inside Nebula without modifying host `/etc/resolv.conf` (disabled by default):

```yaml
mesh_dns:
  enabled: true
  listen: "127.0.0.1:5353"
  domain: "mesh"
  upstreams: ["1.1.1.1:53", "8.8.8.8:53"]
  min_ttl: 60s
  max_ttl: 1h
  host_ttl: 30s
  # hosts:
  #   eu-fi-1: ["10.100.0.1"]
  # exit_groups:
  #   eu-exits: ["10.100.0.1", "10.100.0.2"]
  domain_routes:
    - pattern: "*.internal.example.com"
      action: "direct"
    - pattern: "*.egress.example.com"
      exit_group: "eu-exits"
    - pattern: "specific.example.org"
      exit_ip: "10.100.0.2"
```

- **Zero-leak `*.mesh` resolution:** Queries matching `*.<domain>` (e.g. `eu-fi-1.mesh`) answer locally from `hosts` / compiled node tables with `host_ttl` (default `30s`) and never leak to upstream resolvers.
- **Dynamic split-route injection:** Matched `domain_routes` are resolved upstream (through the target exit when `exit_group`/`exit_ip` is set, or directly when `action: direct`) and inject TTL-clamped (`min_ttl..max_ttl`) `/32` and `/128` entries directly into `exit_client`'s dynamic split-route table.

---

## 8. 1-Command Node Bootstrap & Desktop Import

1. **Standalone local keygen** (no `nebula-cert` binary required):
   ```sh
   nebula -keygen -out-key /etc/nebula/node.key -out-pub /etc/nebula/node.pub
   ```
2. **One-time enrollment command** (Linux/macOS `install.sh`, Windows `install.ps1`, or `docker-compose.yml` from `bootstrap_listen`):
   ```sh
   curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
   ```
   The script downloads the verified binary from `/bootstrap/bin/{os}/{arch}` (checking `SHA256SUMS`), generates the keypair locally via `nebula -keygen`, sends only the public key to `POST /api/cp/enroll`, writes certificates and initial config atomically via `nebula -enroll-apply - -config-dir /etc/nebula`, and installs a `systemd` or `launchd` service.
3. **Desktop profile import (`vpn_panel`):** Paste a `dabula1:...` payload or `dabula://import?p=...` deep link into **Import Desktop Profile** in `vpn_panel` (`/api/desktop/import/inspect` -> `/api/desktop/import/save`) to inspect endpoints and save a `0600` desktop config.
