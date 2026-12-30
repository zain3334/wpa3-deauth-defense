#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
sudo -v
require_monitor
OUT="$(new_capture sniffer)"
printf 'Saving capture: %s\n' "$OUT"
sudo ip netns exec "$NAMESPACE" dumpcap -q -i "$INTERFACE" -w - > "$OUT"
