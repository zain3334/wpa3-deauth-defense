#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
[[ $EUID -ne 0 ]] || fail 'Run as your desktop user, not root.'
FILTER="$(cat "$ROOT/config/wireshark_filter.conf")"
sudo -v
case "${1:-attacker}" in
    attacker)
        require_monitor
        OUT="$(new_capture sniffer)"
        CAPTURE=(sudo ip netns exec "$NAMESPACE" dumpcap -q -i "$INTERFACE" -w -)
        ;;
    global)
        ip link show hwsim0 >/dev/null 2>&1 || fail 'hwsim0 is missing.'
        OUT="$(new_capture global)"
        CAPTURE=(sudo dumpcap -q -i hwsim0 -w -)
        ;;
    *) fail 'Usage: start_wireshark.sh [attacker|global]' ;;
esac
printf 'Saving capture: %s\n' "$OUT"
"${CAPTURE[@]}" | wireshark -i - -k -S -Y "$FILTER" -w "$OUT"
