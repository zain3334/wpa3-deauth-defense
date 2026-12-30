#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
require_simulated client wlan1
mkdir -p "$ROOT/logs"
sudo ip netns exec client wpa_supplicant -D nl80211 \
    -i wlan1 -c "$ROOT/config/wpa_supplicant.conf" \
    2>&1 | tee -a "$ROOT/logs/client.log"
