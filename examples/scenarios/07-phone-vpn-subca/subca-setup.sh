#!/usr/bin/env sh
# Scenario 07: Generate Root CA + Constrained Phone Sub-CA for phone_vpn
# Keeps ca.key offline; only phone-subca.crt / phone-subca.key sit on the issuer node.
set -eu

OUT_DIR="${OUT_DIR:-./pki-demo}"
mkdir -p "$OUT_DIR"

# 1. Root CA (keep ca.key offline after signing Sub-CA and server certs)
nebula-cert ca \
  -name "example-mesh Root CA" \
  -duration 43800h \
  -out-crt "$OUT_DIR/ca.crt" \
  -out-key "$OUT_DIR/ca.key"

# 2. Subordinate CA strictly scoped to phone pool 10.100.0.128/26 and exits 0.0.0.0/0
nebula-cert sign-subca \
  -ca-crt "$OUT_DIR/ca.crt" \
  -ca-key "$OUT_DIR/ca.key" \
  -name "phone-subca" \
  -networks "10.100.0.128/26" \
  -unsafe-networks "0.0.0.0/0" \
  -groups "phones,exit-guests" \
  -duration 17520h \
  -out-crt "$OUT_DIR/phone-subca.crt" \
  -out-key "$OUT_DIR/phone-subca.key"

# 3. Combined CA trust bundle for peers/lighthouses/exit nodes
cat "$OUT_DIR/ca.crt" "$OUT_DIR/phone-subca.crt" > "$OUT_DIR/ca-bundle.crt"

# 4. Sign issuer workstation certificate (must match admin_groups if remote, or local UI)
nebula-cert sign \
  -ca-crt "$OUT_DIR/ca.crt" \
  -ca-key "$OUT_DIR/ca.key" \
  -name "issuer-workstation" \
  -ip "10.100.0.11/24" \
  -groups "phone-admins,team" \
  -out-crt "$OUT_DIR/issuer-workstation.crt" \
  -out-key "$OUT_DIR/issuer-workstation.key"

chmod 600 "$OUT_DIR"/*.key
echo "Generated PKI in $OUT_DIR (move $OUT_DIR/ca.key offline before deploying)."
