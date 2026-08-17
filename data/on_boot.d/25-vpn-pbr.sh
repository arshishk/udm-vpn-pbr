#!/bin/bash
# Boot hook for vpn-pbr.
#
# WHY THIS FILE EXISTS
# --------------------
# On a UniFi gateway, only /data survives a reboot. The root filesystem —
# including /etc/systemd/system, where service units live — is rebuilt from the
# firmware image, so a systemd service you installed by hand is gone after a
# restart. The fix is a two-step chain:
#
#   1. The `udm-boot` systemd unit (from unifi-utilities/unifi-common) runs every
#      executable file in /data/on_boot.d at each boot. That unit is the ONE piece
#      that lives outside /data, which is why it must be reinstalled after a
#      firmware upgrade — see README.md.
#   2. This file, which lives in /data and therefore always survives, recreates
#      the vpn-pbr systemd unit and starts the watchdog.
#
# So the persistent artefacts are: this hook, the script, and the config — all in
# /data. Everything in /etc is treated as disposable and regenerated on demand.
set -u

SCRIPT=/data/vpn-pbr/vpn-pbr.sh

[ -f "$SCRIPT" ] || { echo "vpn-pbr: $SCRIPT missing — nothing to start" >&2; exit 0; }

DRYRUN=${VPN_PBR_DRYRUN:-0}

# Execute bits can be lost by copying the file over with some tools; cheap to redo.
# Skipped under dry-run, because a preview must not modify the filesystem — this
# hook is invoked by `vpn-pbr --dry-run simulate-reboot`, which passes the mode down
# through the environment.
[ "$DRYRUN" = 1 ] || chmod +x "$SCRIPT" 2>/dev/null

# `install` writes the unit, reloads systemd, and starts the watchdog. The
# watchdog itself waits for the interfaces and for UniFi's routing policy to
# appear, so it is safe to start this early in boot — we do not need to guess how
# long UniFi takes to converge.
#
# Under dry-run there is nothing to retry: hand over and let the child print its
# plan, so the preview covers the whole boot chain rather than stopping at this file.
if [ "$DRYRUN" = 1 ]; then exec "$SCRIPT" install; fi

# WHY THIS RETRIES, AND WHY IT IS THE MOST IMPORTANT ERROR CHECK IN THE PROJECT.
#
# udm-boot runs this at network-online.target, which is early: systemd may still be
# bringing units up, and a `systemctl restart` issued into that window can be
# refused. A single attempt that fails leaves the gateway with no unit, no watchdog
# and no leak guard — and nobody is watching a boot, so it stays that way until
# somebody notices their traffic has been leaving via the home WAN. `install` now
# verifies the service actually became active, so this loop is retrying a real
# result rather than an assumption.
attempt=0
while [ "$attempt" -lt 5 ]; do
    attempt=$((attempt + 1))
    if "$SCRIPT" install; then
        exit 0
    fi
    echo "vpn-pbr: boot install attempt $attempt did not succeed; retrying in 10s" >&2
    sleep 10
done

echo "vpn-pbr: boot install FAILED after $attempt attempts." >&2
echo "vpn-pbr: this gateway has no watchdog and no leak guard right now." >&2
command -v logger >/dev/null 2>&1 && logger -t vpn-pbr -p user.err -- \
    "boot hook: install failed after $attempt attempts; no watchdog and no leak guard"
exit 1
