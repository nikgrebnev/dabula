#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

cp llms.txt docs/llms.txt

CORE_FILES=(
  "llms.txt"
  "docs/llm/cluster-deployment.md"
  "docs/en/quickstart.md"
  "docs/en/architecture.md"
  "docs/en/control-plane.md"
  "docs/en/exit-and-vpn-panel.md"
  "docs/en/egress-proxy.md"
  "docs/en/transport-and-tuning.md"
  "docs/en/config-reference.md"
  "docs/en/cli-and-api.md"
  "docs/en/troubleshooting.md"
)

TMP_OUT="$(mktemp "${TMPDIR:-/tmp}/llms-full.XXXXXX")"
trap 'rm -f "$TMP_OUT"' EXIT

for rel in "${CORE_FILES[@]}"; do
  if [ ! -f "$rel" ]; then
    echo "error: missing required file: $rel" >&2
    exit 1
  fi
  printf '=== FILE: %s ===\n\n' "$rel" >> "$TMP_OUT"
  cat "$rel" >> "$TMP_OUT"
  printf '\n\n' >> "$TMP_OUT"
done

mv "$TMP_OUT" llms-full.txt
cp llms-full.txt docs/llms-full.txt

echo "Generated docs/llms.txt, llms-full.txt, and docs/llms-full.txt:"
wc -l -c llms.txt docs/llms.txt llms-full.txt docs/llms-full.txt
