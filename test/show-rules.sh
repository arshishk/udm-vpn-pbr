#!/bin/bash
# Preview what vpn-pbr would do, using its real --dry-run mode against stubbed
# `ip`/`iptables` so it can run on a laptop. On the gateway itself you would just
# run `vpn-pbr --dry-run apply` directly — this wrapper only supplies the fake
# gateway. Optional argument: the VPN interface (default wgclt4, the fixture that
# carries the operator's real mark).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
IFACE=${1:-wgclt4}

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
export STUBSTATE="$W/ss" CALLS="$W/calls" CALLS_Q="$W/calls_q"
export VPN_PBR_BASE="$W/base" VPN_PBR_SERVICE="$W/u.service"
mkdir -p "$STUBSTATE" "$VPN_PBR_BASE" "$W/stubs"
: > "$CALLS"; : > "$CALLS_Q"
cp "$HERE"/stubs/* "$W/stubs/"
ln -sf iptables      "$W/stubs/ip6tables"
ln -sf iptables-save "$W/stubs/ip6tables-save"
chmod +x "$W/stubs"/*
export PATH="$W/stubs:$PATH"
VPNPBR="$HERE/../data/vpn-pbr/vpn-pbr.sh"

printf 'WGSRV=wgsrv1\nVPN_IFACE=%s\n' "$IFACE" > "$VPN_PBR_BASE/config"

echo "### vpn-pbr list"
"$VPNPBR" list 2>/dev/null
echo
echo "### vpn-pbr --dry-run apply   (on a gateway with nothing installed yet)"
"$VPNPBR" --dry-run apply 2>/dev/null
echo
echo "### now actually apply, then preview again"
"$VPNPBR" apply >/dev/null 2>&1
echo "--- vpn-pbr --dry-run apply (already correct) ---"
"$VPNPBR" --dry-run apply 2>/dev/null
echo "--- vpn-pbr --dry-run clear ---"
"$VPNPBR" --dry-run clear 2>/dev/null
