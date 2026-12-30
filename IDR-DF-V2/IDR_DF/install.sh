#!/usr/bin/env bash
set -euo pipefail
BASE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
sudo apt update
sudo apt install -y python3 hostapd wpasupplicant iw iproute2 wireshark tshark kmod zip unzip
if ! modinfo mac80211_hwsim >/dev/null 2>&1; then
  sudo apt install -y "linux-modules-extra-$(uname -r)"
fi
modinfo mac80211_hwsim >/dev/null
mkdir -p "$BASE/results" "$BASE/lab/data" "$BASE/lab/logs"
chmod +x "$BASE"/lab/src/*.sh "$BASE"/start_live.sh
printf '\nReady. Read START_HERE_AR.txt for the next steps.\n'
