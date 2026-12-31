# Config Constructors Guide

Dabula ships with **two complementary visual constructors**:

1. **Part A — Embedded 4-Tab Control Plane Web Constructor (`control_plane`):** Live fleet orchestrator embedded directly inside `nebula`, compiling `topology.yaml` (`defaults -> profiles -> nodes`) with real config validation, structural YAML diff, atomic revision rollback, live fleet status, and 1-command node bootstrap.
2. **Part B — Standalone Interactive Config Constructor (`docs/constructor/index.html`):** Zero-backend browser tool (online at [GitHub Pages](https://nikgrebnev.github.io/dabula/constructor/) or opened locally offline) for generating standalone `config.yml`, `topology.yaml`, PKI commands, and Linux BBR/Multi-WAN scripts.

---

## Part A: Embedded 4-Tab Control Plane Web Constructor

### Enabling & Securing the Control Plane UI

Enable `control_plane:` on your lighthouse or management node (see [`examples/scenarios/09-control-plane-cluster/cp-node.yml`](../../examples/scenarios/09-control-plane-cluster/cp-node.yml)):

```yaml
control_plane:
  enabled: true
  listen: "127.0.0.1:4299"          # Loopback or mesh IP (e.g. 10.100.0.1:4299)
  bootstrap_listen: "0.0.0.0:4300"  # Optional isolated enrollment contour
  public_base_url: "https://cp.example.com"
  topology_path: "/etc/dabula/topology.yaml"
  signing_key_path: "/etc/dabula/cp-ed25519.key"
  # Optional Sub-CA (keeps Root CA key completely offline):
  ca_cert: "/etc/nebula/subca.crt"
  ca_key: "/etc/nebula/subca.key"
  root_ca_cert: "/etc/nebula/ca.crt"
```

Security safeguards enforced automatically:

- **Loopback / mesh isolation:** `control_plane.listen` refuses non-loopback non-mesh binds unless `allow_non_loopback_admin: true` is explicitly set. Never expose `control_plane.listen` to the public internet; use SSH port forwarding (`ssh -L 4299:127.0.0.1:4299 eu-fi-1`) or access it over the Nebula mesh (`http://10.100.0.1:4299/`).
- **Admin authentication (`X-Dabula-Admin-Token`):** All `/api/cp/*` admin mutations and reads require `X-Dabula-Admin-Token` (automatically generated as a random 32-byte hex secret on first boot if `admin_token` is omitted, and printed/saved securely).
- **Origin check:** State-changing admin requests validate the `Origin` header against `Host`.
- **Dual-contour isolation:** Public enrollment (`bootstrap_listen`) only exposes `/bootstrap/*` and single-use SHA-256 token-gated `POST /api/cp/enroll`—never Admin or Topology APIs.

---

### Walkthrough of the 4 Tabs

#### Tab 1 — `1. Topology & Fleet`

Shows fleet-wide health at a glance: network CIDR, active revision (`rev`), Control Plane Ed25519 public key, every managed node's online/sync status, applied revision, certificate expiry, **Force Rotate** action (triggers immediate in-mesh certificate rotation), and **Bootstrap Tokens** generator.

![Control Plane Tab 1 — Topology & Fleet](../assets/cp-topology-fleet.png)

**1-Command Bootstrap Token Workflow:**
1. Click **Create Bootstrap Token** for a target node ID (for example `laptop-alice`).
2. Copy the generated single-use command and run it on the target machine:
   ```sh
   curl -fsSL 'https://cp.example.com/bootstrap/install.sh' | sudo sh -s -- --token '<one-time-token>'
   ```
3. The script verifies binary `SHA256SUMS`, generates the node's private key locally via `nebula -keygen`, posts only the public key to `POST /api/cp/enroll`, applies the signed bundle atomically with `nebula -enroll-apply - -config-dir /etc/nebula`, and installs the `systemd`/`launchd` service.

#### Tab 2 — `2. Nodes & Profiles`

Visual editor for the **3-layer inheritance model** (`defaults -> profiles -> nodes`):

```
defaults (network-wide listen, timers, mesh_dns, logging)
  └─▶ profiles (role templates: workstation, exit-gateway, relay, multi-wan)
        └─▶ nodes (per-node vpn_ip, public_endpoints, uplinks, overrides)
```

Selecting any node lets you edit its role, groups, `public_endpoints`, `uplinks`, `nodirect_cidrs`, `exit_nat`, `exit_client`, `vpn_panel`, or `proxy_router`, and immediately inspect the **compiled per-node `config.yaml`** (`GET /api/cp/nodes/{id}/compile`) before saving.

![Control Plane Tab 2 — Nodes & Profiles](../assets/cp-nodes-profiles.png)

#### Tab 3 — `3. Groups, Domains & Policies`

Declaratively manage shared fleet building blocks referenced across profiles and nodes:

- **Exit Groups (`exit_groups`):** Named ordered failover lists (e.g., `eu-exits: [de-fra-1, eu-fi-1]`) consumed by `exit_client.exit_group` and `domain_routes`.
- **Domain Routes (`domain_routes`):** Split-DNS steering rules mapping wildcard suffixes (e.g., `*.internal.example.com -> direct`, `*.egress.example.com -> exit_group: eu-exits`) into `mesh_dns` and `exit_client`.
- **Firewall Policies (`firewall_policies`):** Reusable inbound/outbound rule sets supporting `exit_nat_only: true`, `local_cidr`, `group`/`groups`, and `ca_name`.
- **Network Isolation:** `isolated_exit_cidrs`, `isolated_exit_allowed_targets`, and `revoked_fingerprints`.

![Control Plane Tab 3 — Groups, Domains & Policies](../assets/cp-policies-domains.png)

#### Tab 4 — `4. Raw YAML, Diff & History`

Full-document `topology.yaml` editor with three built-in safety nets:

1. **Pre-save validation (`POST /api/cp/topology/validate`):** Compiles every node in the fleet and runs `nebula -test` validation across all compiled YAML configs before any file is modified.
2. **Structural Diff Preview:** Shows exact per-node and network-level changes prior to committing.
3. **Atomic History & 1-Click Rollback:** Every `PUT /api/cp/topology` increments `rev` atomically and archives `history/rev-NNNN.yaml`. Any prior revision can be inspected or restored in one click (`POST /api/cp/rollback/{rev}`), propagating safely to nodes guarded by the 45s Dead Man's Switch.

![Control Plane Tab 4 — Raw YAML, Diff & History](../assets/cp-yaml-diff-history.png)

---

## Part B: Standalone Interactive Config Constructor

If you are bootstrapping a new mesh without running the Control Plane yet—or generating one-off node configs offline—use the standalone browser constructor:

- **Online (GitHub Pages):** `https://nikgrebnev.github.io/dabula/constructor/`
- **Offline / Local:** Open [`docs/constructor/index.html`](../constructor/index.html) directly in any modern browser (`file://` or `python3 -m http.server` inside `docs/`). Everything runs 100% client-side with zero external API calls.

![Standalone Interactive Config Constructor](../assets/constructor-en.png)

### What You Can Do in the Standalone Constructor

1. **Start from Presets:** Pick ready baselines (Minimal Cross-Region Mesh, Anti-DPI 3-Port Mesh, Dual-WAN Linux Gateway, Exit VPN + Isolated Pool, Desktop macOS `vpn_panel`, PQC Hybrid Mesh) and customize IPs, domains, and ports.
2. **Live Invariant Checks:** Catches invalid combinations in real time before you copy anything—such as `listen.uplinks` paired with `routines > 1`, lighthouse `uplinks[0].port: 0`, non-loopback `vpn_panel.listen`, or `exit_nat_only` without `exit_nat`.
3. **Export Everything Needed to Deploy:**
   - Per-node **`config.yml`** files ready for `nebula -test -config ...`
   - Full **`topology.yaml`** for upgrading later into the embedded Control Plane
   - Exact **`nebula-cert`** PKI commands (`ca`, `sign`, `sign-subca`, hybrid PQC curves)
   - Linux **BBR + `fq` sysctl** and **Dual-WAN `ip rule` / `ip route`** helper scripts
