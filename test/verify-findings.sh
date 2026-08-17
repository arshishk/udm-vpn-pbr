#!/bin/bash
# Independent verification of the adversarial review's findings, run in the main loop
# rather than taken on trust. Each block reproduces one claim against the real script.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
VPNPBR="$HERE/../data/vpn-pbr/vpn-pbr.sh"

sandbox() {
    W=$(mktemp -d)
    export STUBSTATE="$W/ss" CALLS="$W/calls" CALLS_Q="$W/calls_q"
    export VPN_PBR_BASE="$W/base" VPN_PBR_SERVICE="$W/u.service" VPN_PBR_HOOK="$W/hook.sh"
    mkdir -p "$STUBSTATE" "$VPN_PBR_BASE" "$W/stubs"
    : > "$CALLS"; : > "$CALLS_Q"
    cp "$HERE"/stubs/* "$W/stubs/"
    ln -sf iptables "$W/stubs/ip6tables"; ln -sf iptables-save "$W/stubs/ip6tables-save"
    chmod +x "$W/stubs"/*
    export PATH="$W/stubs:$PATH"
}
say() { printf '\n=== %s\n' "$*"; }

# ---------------------------------------------------------------- finding 1
say "F1: does apply remove the guard/marking hooks BEFORE rebuilding them?"
sandbox
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\n' > "$VPN_PBR_BASE/config"
"$VPNPBR" apply >/dev/null 2>&1
: > "$CALLS_Q"
"$VPNPBR" --force apply >/dev/null 2>&1
grep -n -- '-D FORWARD -i wgsrv1' "$CALLS_Q" | head -1 | sed 's/^/  del guard jump at line /'
grep -n -- '-I FORWARD 1 -i wgsrv1' "$CALLS_Q" | head -1 | sed 's/^/  add guard jump at line /'
grep -n -- '-D PREROUTING -i wgsrv1' "$CALLS_Q" | head -1 | sed 's/^/  del mark  jump at line /'
grep -n -- '-I PREROUTING 1 -i wgsrv1' "$CALLS_Q" | head -1 | sed 's/^/  add mark  jump at line /'
printf '  total mutations: %s\n' "$(wc -l < "$CALLS_Q")"
rm -rf "$W"

# ---------------------------------------------------------------- finding 2
say "F2: in the degraded (no-policy) state, does re-apply flush a chain the live jump points at?"
sandbox
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt5\n' > "$VPN_PBR_BASE/config"
"$VPNPBR" apply >/dev/null 2>&1
echo "  after pass 1: guard jump present? $(grep -c 'FORWARD -i wgsrv1 .*VPNPBR_FWD' "$STUBSTATE/iptables_rules_filter" 2>/dev/null)"
: > "$CALLS_Q"
"$VPNPBR" apply >/dev/null 2>&1
echo "  pass 2 mutation sequence (first 4):"
head -4 "$CALLS_Q" | sed 's/^/    /'
echo "  is the jump ever deleted in pass 2 before the flush? (expect: no, so flush hits a LIVE chain)"
grep -n -- '-D FORWARD' "$CALLS_Q" | head -2 | sed 's/^/    /'
rm -rf "$W"

# ---------------------------------------------------------------- finding 8
say "F8: does apply notice a KILLSWITCH=0 / BYPASS_NETS config change?"
sandbox
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\n' > "$VPN_PBR_BASE/config"
"$VPNPBR" apply >/dev/null 2>&1
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\nKILLSWITCH=0\n' > "$VPN_PBR_BASE/config"
: > "$CALLS_Q"
out=$("$VPNPBR" apply 2>&1)
printf '  mutations issued after setting KILLSWITCH=0: %s\n' "$(wc -l < "$CALLS_Q")"
printf '  script said: %s\n' "$(printf '%s' "$out" | tail -1)"
printf '  guard DROP still installed? %s\n' \
    "$(grep -c 'VPNPBR_FWD -j DROP' "$STUBSTATE/iptables_rules_filter" 2>/dev/null)"
rm -rf "$W"

# ---------------------------------------------------------------- finding 13
say "F13: is --dry-run honoured AFTER the subcommand?"
sandbox
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\n' > "$VPN_PBR_BASE/config"
: > "$CALLS_Q"
"$VPNPBR" apply --dry-run >/dev/null 2>&1
printf '  `apply --dry-run` issued %s real mutations (0 would be correct)\n' "$(wc -l < "$CALLS_Q")"
rm -rf "$W"

# ---------------------------------------------------------------- finding 10
say "F10: what happens when the config has a shell syntax error?"
sandbox
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\nBYPASS_NETS="10.0.0.0/8\nKILLSWITCH=1\n' > "$VPN_PBR_BASE/config"
: > "$CALLS_Q"
out=$("$VPNPBR" apply 2>&1)
printf '  exit status: %s\n' "$?"
printf '  last line said: %s\n' "$(printf '%s' "$out" | tail -1)"
printf '  masquerade installed anyway? %s\n' \
    "$(grep -c MASQUERADE "$STUBSTATE/iptables_rules_nat" 2>/dev/null)"
printf '  which iface did it use: %s\n' \
    "$(grep -o -- '-o wgclt[0-9]' "$STUBSTATE/iptables_rules_nat" 2>/dev/null | head -1)"
rm -rf "$W"

# ---------------------------------------------------------------- finding 4
say "F4: does a non-existent WGSRV fail closed?"
sandbox
printf 'WGSRV=wgsrvX\nVPN_IFACE=wgclt4\n' > "$VPN_PBR_BASE/config"
out=$("$VPNPBR" apply 2>&1); rc=$?
printf '  exit status: %s (nonzero would be fail-closed)\n' "$rc"
printf '  said: %s\n' "$(printf '%s' "$out" | tail -1)"
printf '  status reports: %s\n' "$("$VPNPBR" status 2>/dev/null | grep -E 'HEALTHY|NOT HEALTHY')"
rm -rf "$W"

# ---------------------------------------------------------------- finding 5/14
say "F5/F14: MARK_OVERRIDE with no mask -> what mask reaches the rules?"
sandbox
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\nMARK_OVERRIDE=0x6a0000\n' > "$VPN_PBR_BASE/config"
"$VPNPBR" apply >/dev/null 2>&1
grep -- 'CONNMARK --restore-mark' "$STUBSTATE/iptables_rules_mangle" 2>/dev/null | sed 's/^/  /'
grep -- 'MARK --set-xmark' "$STUBSTATE/iptables_rules_mangle" 2>/dev/null | sed 's/^/  /'
rm -rf "$W"

# ---------------------------------------------------------------- finding 3
say "F3: does healthy() check the IPv6 guard at all?"
sandbox
printf 'WGSRV=wgsrv1\nVPN_IFACE=wgclt4\n' > "$VPN_PBR_BASE/config"
"$VPNPBR" apply >/dev/null 2>&1
# Remove ONLY the IPv6 hook, as a UniFi ip6tables reload would.
ip6tables -t filter -D FORWARD -i wgsrv1 -m comment --comment vpnpbr -j VPNPBR_FWD6 2>/dev/null
printf '  IPv6 hook present after manual delete: %s\n' \
    "$(grep -c 'FORWARD -i wgsrv1' "$STUBSTATE/ip6tables_rules_filter" 2>/dev/null)"
printf '  status now says: %s\n' "$("$VPNPBR" status 2>/dev/null | grep -E 'HEALTHY|NOT HEALTHY')"
rm -rf "$W"

echo
echo "verification complete"
