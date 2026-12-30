#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
for pair in 'ap wlan0' 'client wlan1' 'attacker wlan2'; do
    read -r ns iface <<< "$pair"
    require_simulated "$ns" "$iface"
    sudo ip netns exec "$ns" iw dev "$iface" info
done
sudo ip netns exec client wpa_cli -p /run/wpa_supplicant-idr -i wlan1 status
