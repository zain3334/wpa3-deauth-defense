#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
require_simulated ap wlan0
mkdir -p "$ROOT/logs"
sudo ip netns exec ap hostapd "$ROOT/config/hostapd.conf" \
    2>&1 | tee -a "$ROOT/logs/ap.log"
