#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
[[ $# -eq 0 || ( $# -eq 1 && "$1" == --prepare-only ) ]] || fail 'Usage: start_attacker.sh [--prepare-only]'
load_attacker
sudo ip netns exec "$NAMESPACE" ip link set "$INTERFACE" down
sudo ip netns exec "$NAMESPACE" iw dev "$INTERFACE" set type "$MODE"
sudo ip netns exec "$NAMESPACE" ip link set "$INTERFACE" up
sudo ip netns exec "$NAMESPACE" iw dev "$INTERFACE" set channel "$CHANNEL"
sudo ip netns exec "$NAMESPACE" iw dev "$INTERFACE" info
echo 'Passive monitor ready.'
if [[ $# -eq 0 ]]; then
    exec "$ROOT/src/start_wireshark.sh" attacker
fi
