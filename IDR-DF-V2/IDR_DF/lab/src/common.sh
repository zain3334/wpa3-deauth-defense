#!/usr/bin/env bash
# Shared helpers. Source from other scripts; do not run directly.
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '%s\n' "$*" >&2; exit 1; }

# Refuse to operate on a physical Wi-Fi interface.
is_simulated() {
    local ns="$1" iface="$2" p
    if [[ "$ns" == host ]]; then
        p="$(readlink -e "/sys/class/net/$iface/phy80211")" || return 1
    else
        p="$(sudo ip netns exec "$ns" readlink -e "/sys/class/net/$iface/phy80211")" || return 1
    fi
    [[ "$p" == */mac80211_hwsim/* ]]
}
require_simulated() {
    is_simulated "$1" "$2" || fail "Missing or non-simulated interface: $1/$2. Run setup_lab.sh."
}
load_attacker() {
    source "$ROOT/config/attacker.conf"
    [[ "$NAMESPACE" == attacker && "$INTERFACE" == wlan2 && "$MODE" == monitor ]] || fail 'Unexpected attacker configuration.'
    local ap_channel
    ap_channel="$(awk -F= '$1=="channel" {print $2}' "$ROOT/config/hostapd.conf")"
    [[ "$CHANNEL" =~ ^([1-9]|1[0-3])$ && "$CHANNEL" == "$ap_channel" ]] || fail 'AP and monitor channels must match (2.4 GHz).'
    require_simulated "$NAMESPACE" "$INTERFACE"
}
require_monitor() {
    load_attacker
    local info
    info="$(sudo ip netns exec "$NAMESPACE" iw dev "$INTERFACE" info)"
    grep -Eq '^[[:space:]]*type monitor$' <<< "$info" || fail 'Run start_attacker.sh --prepare-only first.'
    grep -Eq "^[[:space:]]*channel ${CHANNEL} \(" <<< "$info" || fail 'Monitor channel mismatch.'
}
new_capture() {
    mkdir -p "$ROOT/data"
    printf '%s/data/%s_%s.pcapng\n' "$ROOT" "$1" "$(date +%Y%m%d_%H%M%S_%N)"
}
