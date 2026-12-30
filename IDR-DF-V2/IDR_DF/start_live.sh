#!/usr/bin/env bash
set -euo pipefail
BASE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -ne 0 ]] || { echo 'Run as your regular desktop user, not root.' >&2; exit 1; }
source "$BASE/lab/src/common.sh"
require_monitor
DURATION="${1:-60}"
[[ "$DURATION" =~ ^[1-9][0-9]*$ ]] || fail 'Duration must be a positive integer.'
exec sudo ip netns exec attacker runuser -u "$USER" -- python3 "$BASE/src/live_detection.py" --interface wlan2 --duration "$DURATION"
