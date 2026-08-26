#!/bin/bash
# Copy vpn-pbr onto a UniFi gateway. Run this from your laptop.
#
#   ./deploy.sh root@192.168.1.1
#
# WHY THIS USES A SINGLE SSH CONNECTION
# -------------------------------------
# The first version of this script ran half a dozen separate `ssh` commands, and
# with password authentication that means half a dozen password prompts — which is
# not just annoying, it is a correctness hazard: a script that asks for the same
# secret six times trains you to type it without reading what it is for.
#
# The fix is OpenSSH connection multiplexing. One "master" connection authenticates
# once and stays open on a local socket (ControlPath); every later `ssh` in this
# script attaches to that socket instead of opening a new connection, so it
# authenticates zero more times. ControlPersist keeps the master alive briefly.
# The socket is torn down on exit, including on Ctrl-C, by the trap below.
#
# WHAT IT DOES, AND WHAT IT DELIBERATELY DOES NOT DO
# --------------------------------------------------
# It copies three files into /data (the only storage that survives a reboot) and
# makes them executable. It does NOT apply any firewall rules and does NOT start
# the watchdog, because the correct outbound tunnel is something only you can
# choose — and switching it on with the wrong one selected would black-hole your
# remote internet access until you noticed. So deployment is inert; you then run
# `vpn-pbr list` and `vpn-pbr use <iface>` yourself.
#
# It also does not install the `udm-boot` helper for you. That means fetching and
# executing a third-party script on your router, which is your decision to make,
# not something a deploy script should do quietly. It checks whether it is present
# and prints the official command if it is not.
set -euo pipefail

HOST=${1:-}
[ -n "$HOST" ] || { echo "usage: $0 <user@gateway>   e.g. $0 root@192.168.1.1" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)

# ---- one connection, one authentication ----------------------------------------
CTL="${TMPDIR:-/tmp}/vpn-pbr-ssh-$$"
MUX=()
cleanup() {
    [ ${#MUX[@]} -gt 0 ] && ssh "${MUX[@]}" -O exit "$HOST" >/dev/null 2>&1 || true
    rm -f "$CTL"
}
trap cleanup EXIT INT TERM

echo "==> opening one SSH connection (you should be asked for the password once)"
if ssh -fN -o ControlMaster=yes -o ControlPath="$CTL" -o ControlPersist=120 "$HOST" 2>/dev/null; then
    MUX=(-o ControlPath="$CTL")
    echo "    connection multiplexed — no further password prompts"
else
    echo "    could not open a master connection; falling back to one login per step"
    echo "    (you will be asked for the password several times)"
fi

# ${MUX[@]+"${MUX[@]}"} rather than "${MUX[@]}": under `set -u`, expanding an EMPTY
# array was an unbound-variable error on bash before 4.4. MUX is empty on exactly one
# path — the fallback taken when the ControlMaster could not start — so the guard
# matters precisely when the script is already coping with a problem, and only on the
# older bash a UniFi gateway may well be running. Same guard as vpn-pbr.sh uses.
rsh() { ssh ${MUX[@]+"${MUX[@]}"} "$HOST" "$@"; }

# ---- gather facts and prepare, in as few round trips as possible ----------------
echo "==> gateway identity and prerequisites"
rsh 'sh -s' <<'REMOTE'
set -u
printf 'model            : %s\n' "$(ubnt-device-info model 2>/dev/null || echo unknown)"
printf 'firmware         : %s\n' "$(ubnt-device-info firmware 2>/dev/null || echo unknown)"
printf 'persistent /data : %s\n' "$(test -d /data && echo present || echo MISSING)"
printf 'iptables         : %s\n' "$(command -v iptables || echo MISSING)"
printf 'ip6tables        : %s\n' "$(command -v ip6tables || echo 'MISSING (BLOCK_IPV6 will be a no-op)')"
printf 'comment match    : %s\n' "$(iptables -m comment --help >/dev/null 2>&1 && echo ok || echo 'MISSING — vpn-pbr needs xt_comment')"
printf 'systemd          : %s\n' "$(command -v systemctl || echo MISSING)"
mkdir -p /data/vpn-pbr /data/on_boot.d
REMOTE

# tar over ssh rather than scp: UniFi firmware has shipped both OpenSSH and
# dropbear over the years, and dropbear has no sftp subsystem, which is what
# modern scp defaults to. Piping a tarball works on every variant.
echo "==> copying files"
tar -C "$HERE/data" -cf - vpn-pbr/vpn-pbr.sh vpn-pbr/config.example on_boot.d/25-vpn-pbr.sh |
    rsh 'tar -C /data -xf -'

echo "==> permissions, config seeding, and boot mechanism"
# `set -e` is in force, and this block deliberately exits non-zero to report that no
# running watchdog was restarted onto the new code. Capture that instead of letting it
# abort the deploy: the code IS on the gateway by this point, and the operator needs
# the closing instructions more than they need an abrupt exit.
RESTART_RC=0
rsh 'sh -s' <<'REMOTE' || RESTART_RC=$?
set -u
chmod +x /data/vpn-pbr/vpn-pbr.sh /data/on_boot.d/25-vpn-pbr.sh

if [ -f /data/vpn-pbr/config ]; then
    echo "config           : already present, left untouched:"
    sed 's/^/                   /' /data/vpn-pbr/config
else
    cp /data/vpn-pbr/config.example /data/vpn-pbr/config
    echo "config           : seeded from config.example — set WGSRV/VPN_IFACE before applying"
fi

# A REPLACED FILE DOES NOT REPLACE A RUNNING PROCESS.
#
# `tar -x` unlinks the old file and creates a new inode. A `vpn-pbr watch` that is
# already running holds the OLD inode open and has the whole loop parsed in memory, so
# it goes on executing the previous version indefinitely — on this gateway, months.
# The failure mode this produces is nasty precisely because everything looks fine: the
# operator abroad hits a bug, a fix is deployed, deploy.sh prints a success banner,
# `status` says HEALTHY (both versions install the same rules), and the watchdog
# actually protecting them still contains the bug.
#
# The header above justifies this script being inert about FIREWALL RULES, and that
# reasoning is sound — choosing the wrong tunnel would black-hole the operator's own
# remote access. It does not extend to leaving a service running code that has just
# been replaced: restarting the watchdog re-applies the configuration it already had,
# so it changes nothing except which copy of the script is executing. `install` is
# already the idempotent, self-verifying restart path.
RESTARTED=0
RESTART_FAILED=0
if systemctl is-active --quiet vpn-pbr.service 2>/dev/null; then
    echo "watchdog         : was running the PREVIOUS version — restarting it so the"
    echo "                   code you just deployed is the code that is running"
    # CHECK IT. `install` verifies the service actually became active and returns
    # non-zero when it did not — and this line used to discard that, after which the
    # banner below said "you are done: the watchdog was restarted above" whatever had
    # happened. A restart that failed leaves the OLD code running, or nothing running
    # at all, and the one message the operator reads says the opposite. An upgrade that
    # silently did not take is the failure this whole restart block exists to prevent,
    # so reporting it wrongly defeats the point of having it.
    if /data/vpn-pbr/vpn-pbr.sh install; then
        RESTARTED=1
    else
        RESTART_FAILED=1
        echo "watchdog         : RESTART FAILED — the gateway may still be running the"
        echo "                   PREVIOUS version, or no watchdog at all. Investigate with:"
        echo "                     systemctl status vpn-pbr.service"
        echo "                     journalctl -t vpn-pbr --no-pager | tail -40"
    fi
else
    echo "watchdog         : not running (nothing to restart)"
fi

if systemctl is-enabled udm-boot.service >/dev/null 2>&1; then
    echo "on-boot          : udm-boot installed and enabled — /data/on_boot.d runs at every boot"
else
    cat <<'EOF'
on-boot          : udm-boot is NOT installed.

    Without it, /data/on_boot.d/25-vpn-pbr.sh never runs, so the rules will NOT
    come back after a reboot. Everything else still works; you would just have to
    run `vpn-pbr install` by hand after each restart.

    To install it (this fetches and runs a third-party script on your gateway —
    read it first if you would rather not take that on trust):

      curl -fsL "https://raw.githubusercontent.com/unifi-utilities/unifi-common/HEAD/remote_install.sh" | /bin/bash
EOF
fi

# Hand the restart verdict back to the local half so the closing banner can tell the
# truth about it. Nothing else in this block is allowed to decide the exit status,
# which is why it is set explicitly on the last line rather than inherited from
# whatever command happened to run last (previously a `cat`, which always succeeds).
# THREE OUTCOMES NEED THREE CODES. 10 used to mean both "no watchdog was running"
# (normal, and the usual case on a first install) and "the restart FAILED" (the gateway
# now has no watchdog and no leak guard). The closing banner therefore greeted a real
# failure with the soft "normal for a first-time install" note — on an upgrade run from
# abroad, which is exactly when that difference matters.
[ "$RESTARTED" = 1 ] && exit 0
[ "$RESTART_FAILED" = 1 ] && exit 11
exit 10
REMOTE

# THE VERDICT COMES FIRST. "==> deployed, and nothing has been changed on the network
# yet." used to print unconditionally, immediately above "==> DEPLOY INCOMPLETE" — so
# the first banner an operator's eye lands on, and the one they scroll back to, said the
# opposite of the outcome. Nothing reassuring is printed until we know it is deserved.
#
# THREE OUTCOMES, BECAUSE "NOT ZERO" HIDES A TRANSPORT FAILURE.
#
# The remote block reports "nothing was restarted" by exiting 10. Treating every
# non-zero status as that case meant a genuine SSH or shell failure of the block —
# connection dropped, host key changed, /bin/sh missing — printed the reassuring
# "deployed" banner and exited 0, while the config had never been seeded and udm-boot
# had never been checked. The operator would then follow first-time instructions
# against a gateway that had not been prepared. 10 is OUR code; anything else is the
# transport telling us it failed, and those must not read alike.
if [ "$RESTART_RC" != 0 ] && [ "$RESTART_RC" != 10 ] && [ "$RESTART_RC" != 11 ]; then
    cat <<EOF

==> DEPLOY INCOMPLETE — the remote configuration step failed (status $RESTART_RC).

The files were copied, but permissions, config seeding, the watchdog restart and the
udm-boot check did NOT complete. Do not follow the steps below until this succeeds.
Re-run this script, or investigate with:
  ssh $HOST /data/vpn-pbr/vpn-pbr.sh status
EOF
    exit "$RESTART_RC"
fi

# THE HEADLINE MUST MATCH THE PATH THAT WAS ACTUALLY TAKEN.
#
# This used to print "deployed, and nothing has been changed on the network yet"
# unconditionally, which is false on the upgrade path: that path restarts the running
# watchdog, and the watchdog's first act is to apply the NEW code's rule set — the
# whole reason for restarting it. So the firewall HAD just been rewritten, two lines
# above a paragraph that says so. Of the three sentences on the screen the reassuring
# one came first, and it is the one that invites an operator abroad to stop reading
# before `status`. Each branch now states its own outcome.
FINAL_RC=0
if [ "$RESTART_RC" = 11 ]; then
    FINAL_RC=11
    cat <<EOF

==> deployed, but the watchdog restart FAILED.
EOF
    cat <<EOF

WARNING: the watchdog restart FAILED (a message above says why). This gateway may now
have NO watchdog and NO leak guard, so it is NOT protected and will not repair itself.
Fix this before relying on it:
  ssh $HOST /data/vpn-pbr/vpn-pbr.sh install
  ssh $HOST /data/vpn-pbr/vpn-pbr.sh status
EOF
elif [ "$RESTART_RC" = 0 ]; then
    cat <<EOF

==> deployed, and the running watchdog was RESTARTED onto the new code.
    It has re-checked your firewall. If the new code wants the same rules, that
    check emits nothing and your traffic was never interrupted; if it wants
    different ones, they are in place now. Either way this was not just a copy.
EOF
    cat <<EOF

If this was an UPGRADE (you had already run \`use\` and \`install\` before), you are
done: the watchdog was restarted above onto the code you just deployed, and it is
already applying the configuration it had. Confirm with:
  ssh $HOST /data/vpn-pbr/vpn-pbr.sh status
EOF
else
    cat <<EOF

==> deployed, and nothing has been changed on the network yet.
EOF
    cat <<EOF

NOTE: no running watchdog was restarted onto this code, because none was running.
That is normal for a first-time install.
If this was an UPGRADE, do NOT assume the new code is live until:
  ssh $HOST /data/vpn-pbr/vpn-pbr.sh status
EOF
fi

cat <<EOF

If this is a FIRST-TIME install, next, on the gateway:
  ssh $HOST
  /data/vpn-pbr/vpn-pbr.sh list                    # which tunnels exist and are usable
  /data/vpn-pbr/vpn-pbr.sh --dry-run use wgcltN    # preview: prints commands, changes nothing
  /data/vpn-pbr/vpn-pbr.sh use wgcltN              # pick one; applies immediately
  /data/vpn-pbr/vpn-pbr.sh install                 # start the watchdog so it survives reboots
  /data/vpn-pbr/vpn-pbr.sh status                  # confirm health and watch the counters

To undo everything:
  /data/vpn-pbr/vpn-pbr.sh uninstall

Tired of typing the password? Add your public key in the UniFi UI under
Settings -> Control Plane -> Console -> SSH Keys, then this script and every
"ssh" to the gateway becomes non-interactive.
EOF

# EXIT WITH THE VERDICT, NOT WITH THE STATUS OF THE LAST `cat`.
#
# The warning block above tells a human that the gateway may have no watchdog and no
# leak guard — and then the script ran off the end and returned 0, byte-identical to a
# fully successful deploy for anything that is not a human reading the screen. The very
# common `./deploy.sh root@gw && ssh root@gw vpn-pbr status`, a Makefile, or CI would
# all treat that failure as success. An exit status is an interface; this one now means:
#
#   0   files deployed; either nothing needed restarting, or the restart succeeded
#   11  files deployed, but the watchdog restart FAILED — the gateway may be unprotected
#   *   the remote configuration step did not complete at all (see DEPLOY INCOMPLETE)
#
# The next-steps text still prints in the 11 case, because it is useful either way.
exit "$FINAL_RC"
