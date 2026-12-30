#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
[[ $# -eq 1 && -r "$1" ]] || fail 'Usage: open_capture.sh path/to/file.pcapng'
FILTER="$(cat "$ROOT/config/wireshark_filter.conf")"
exec wireshark -r "$1" -Y "$FILTER"
