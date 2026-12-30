#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
sudo -v
sudo modprobe mac80211_hwsim radios=3

namespace_exists() {
    sudo ip netns list | awk '{print $1}' | grep -Fx "$1" >/dev/null
}
prepare_interface() {
    local ns="$1" target="$2" iface='' candidate phy path
    if namespace_exists "$ns"; then
        if sudo ip netns exec "$ns" iw dev "$target" info >/dev/null 2>&1; then
            require_simulated "$ns" "$target"
            echo "$ns/$target already configured"
            return
        fi
        # Do not change an existing namespace with other interfaces.
        if [[ -n "$(sudo ip netns exec "$ns" ip -o link show | awk -F': ' '$2!="lo" {print $2}')" ]]; then
            fail "Namespace $ns is already in use. Inspect it before proceeding."
        fi
    fi
    # Prefer the original name; otherwise select only a simulated radio.
    if is_simulated host "$target"; then
        iface="$target"
    else
        while IFS= read -r candidate; do
            if is_simulated host "$candidate"; then iface="$candidate"; break; fi
        done < <(iw dev | awk '$1=="Interface" {print $2}')
    fi
    [[ -n "$iface" ]] || fail 'Not enough unused simulated radios. Stop the old lab; restart Ubuntu or reload the module only after checking no other lab uses it.'
    path="$(readlink -e "/sys/class/net/$iface/phy80211")"
    phy="$(basename "$path")"
    if ! namespace_exists "$ns"; then sudo ip netns add "$ns"; fi
    sudo ip link set "$iface" down
    sudo iw phy "$phy" set netns name "$ns"
    if [[ "$iface" != "$target" ]]; then
        sudo ip netns exec "$ns" ip link set "$iface" name "$target"
    fi
    require_simulated "$ns" "$target"
    sudo ip netns exec "$ns" ip link set lo up
    # hostapd/wpa_supplicant will activate the respective interface.
    echo "$ns/$target ready"
}
prepare_interface ap wlan0
prepare_interface client wlan1
prepare_interface attacker wlan2
if ip link show hwsim0 >/dev/null 2>&1; then
    sudo ip link set hwsim0 up
fi
echo 'Virtual lab ready. Start AP, then Attacker, then Client.'
